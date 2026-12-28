// SPDX-License-Identifier: GPL-2.0-only
#include <stddef.h>
#include "volume.h"
#include "code-sign.h"

// Standalone transports can supply a single registry without HUB_FORK.
#ifndef HUB_BUNDLE_IO_CHANNEL
#define HUB_BUNDLE_IO_CHANNEL(path) registry
#endif

// No guest pointers on the wire. The operation selects the exact payload,
// and the source koid or the committed object number is carried in ticket.
struct bundle_change { char old[256], label[256]; };
struct volume_message {
    struct request req;
    // Nonzero only for a seal with post-commit metadata requested.
    zx_koid_t seal_source;
    union {
        struct fl_volume_enable enable;
        struct fl_sign_request sign;
        struct bundle_change change;
        // BUNDLE_STAGE with a nonzero object refreshes an existing pin only.
        // It cannot publish data, promote a deferred object, or return a VMO.
        uint64_t refresh_object;
    };
};
// Both ends require exactly the selected payload. Unused union bytes are
// absent on the wire, so the server must never inspect a different member.
static size_t volume_message_size(int bind) {
    size_t base = offsetof(struct volume_message, refresh_object);
    switch (bind) {
    case BUNDLE_PIN:
    case BUNDLE_FLAGS:
    case BUNDLE_MEASURE: return base;
    case BUNDLE_STAGE: return base + sizeof(uint64_t);
    case BUNDLE_RELABEL: return base + sizeof(struct bundle_change);
    case BUNDLE_ENABLE: return base + sizeof(struct fl_volume_enable);
    case BUNDLE_SIGN: return base + sizeof(struct fl_sign_request);
    default: return 0;
    }
}
struct volume_response {
    unsigned txid;
    int status;
    uint64_t object, ino, size, blocks, attributes, mask;
    unsigned mode, flags;
    struct fl_volume_digest digest;
    int64_t received_ns, sent_ns;
};

// Per-entry single-flight bits guarded by gate (never nested with each other).
#define BUNDLE_BUSY_RELABEL 2u
#define BUNDLE_BUSY_VERITY 4u

// Caller holds gate and returns holding gate. cnd_timedwait atomically releases
// gate while sleeping; bounded 100ms interval bounds any missed wakeup.
// All wakeups in a transaction share one monotonic contention budget.
// Leave room for a native file operation before the outer call expires.
static int bundle_wait_busy_locked(uint64_t *wait_ns_acc, int64_t deadline) {
    int64_t t0 = zx_clock_get_monotonic();
    if (t0 >= deadline)
        return -ETIMEDOUT;
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    ts.tv_nsec += deadline - t0 < 100000000L ? deadline - t0 : 100000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }
    int status = cnd_timedwait(&bundle_cv, &gate, &ts);
    int64_t now = zx_clock_get_monotonic();
    if (wait_ns_acc)
        *wait_ns_acc += (uint64_t)(now - t0);
    if (status != thrd_success && status != thrd_timedout)
        return -EIO;
    return now >= deadline ? -ETIMEDOUT : 0;
}

// Caller holds gate. gen is bumped on every slot reset/reuse, so matching gen
// at the same slot also proves the slot still holds the same path generation.
static int bundle_gen_match_locked(unsigned slot, uint64_t gen) {
    return slot && slot <= bundle_capacity && bundles[slot - 1].gen == gen;
}

static void bundle_clear_busy_locked(unsigned slot, uint64_t gen, unsigned bit) {
    if (bundle_gen_match_locked(slot, gen))
        bundles[slot - 1].busy &= ~bit;
    cnd_broadcast(&bundle_cv);
}

static void bundle_fill_resp(struct volume_response *resp, unsigned mode, uint64_t object,
                             const struct fl_volume_pin_info *info, int pin) {
    // Huawei linux-6.6 arm64 kstat. Preserve published mode for VMO grant check.
    resp->mode = mode;
    resp->object = object;
    resp->attributes = info->stat[2];
    resp->mask = info->stat[3];
    resp->ino = info->stat[4];
    resp->size = info->stat[7];
    resp->blocks = info->stat[16];
    if (pin)
        resp->flags = info->flags;
}

// Distinguish first stores from cache misses, even for equal-sized modules.
// Emit only for large files and only outside the registry lock.
static void bundle_pin_io(const char *stage, uint64_t object, uint64_t gen, uint64_t size,
                          int64_t start, long rc) {
    if (size < (8u << 20))
        return;
    char line[192];
    int n = snprintf(line, sizeof line,
                     "FL_PIN_IO stage=%s object=%llu gen=%llu size=%llu ms=%lld rc=%ld\n",
                     stage, (unsigned long long)object, (unsigned long long)gen,
                     (unsigned long long)size, (long long)((zx_clock_get_monotonic() - start) / 1000000), rc);
    if (n > 0 && (size_t)n < sizeof line)
        zx_debug_write(line, n);
}

// Distinguish rejected source tickets from a replaced inode during the
// unlocked RPC. Do not log file names, caller data or identifiers. Called
// only after releasing gate, including on failures in a busy publication.
static int bundle_stage_stale(const char *why, int pin, uint64_t expected) {
    static unsigned failures;
    unsigned n = __atomic_add_fetch(&failures, 1, __ATOMIC_RELAXED);
    if (n <= 16 || !(n & (n - 1))) {
        char msg[128];
        snprintf(msg, sizeof msg, "FL_BUNDLE_STALE cause=%s pin=%d refresh=%u n=%u\n",
                 why, pin, (unsigned)(expected != 0), n);
        zx_debug_write(msg, strlen(msg));
    }
    return -ESTALE;
}

// Ensures entry->object exists for (path, source) with all store/label/fsync
// RPCs outside gate and volume_lock. On return *info holds freshly sampled
// stat+flags for *object_out or the unchanged private publication metadata. Single-flight BUNDLE_BUSY_STORE coalesces
// concurrent first promotions of the same entry generation.
static int bundle_ensure_object(const char *path, uint64_t source, uint64_t expected, int want_cache,
                                struct fl_volume_pin_info *info, uint64_t *object_out,
                                uint64_t *gen_out, uint64_t *size_out, unsigned *mode_out, int64_t deadline) {
    for (;;) {
        mtx_lock(&gate);
        unsigned slot = *bundle_link(path);
        if (!slot) {
            mtx_unlock(&gate);
            return -ENOENT;
        }
        struct bundle_entry *entry = &bundles[slot - 1];
        if (entry->source != source || (expected && expected != entry->object)) {
            const char *why = entry->source != source ? "source" : "object";
            mtx_unlock(&gate);
            return bundle_stage_stale(why, want_cache, expected);
        }
        uint64_t size = entry->size, gen = entry->gen, object = entry->object;
        unsigned mode = entry->mode;
        if (!object) {
            if (entry->busy & BUNDLE_BUSY_STORE) {
                int wait = bundle_wait_busy_locked(NULL, deadline);
                mtx_unlock(&gate);
                if (wait)
                    return wait;
                continue;
            }
            if (!entry->vmo || size > INT64_MAX) {
                mtx_unlock(&gate);
                return bundle_stage_stale("unpublished", want_cache, expected);
            }
            entry->busy |= BUNDLE_BUSY_STORE;
            zx_handle_t src = 0;
            int dup_rc = zx_handle_duplicate(entry->vmo, ZX_RIGHT_SAME_RIGHTS, &src);
            char label[256];
            memcpy(label, entry->label, sizeof label);
            label[sizeof label - 1] = 0;
            mtx_unlock(&gate);
            if (dup_rc) {
                mtx_lock(&gate);
                bundle_clear_busy_locked(slot, gen, BUNDLE_BUSY_STORE);
                mtx_unlock(&gate);
                return -EIO;
            }
            uint64_t id = volume_alloc_id(), stored_id = id;
            zx_handle_t cache_vmo = 0;
            struct fl_volume_pin_info store_info = {0};
            int direct_info = size <= FL_VOLUME_COMBINED_MAX;
            // Installer statx stages small modules before workers open them.
            // Retain the verified ext4 readback in the bounded LRU instead
            // of issuing another full read on the subsequent pin. A stat
            // never receives this VMO. Eviction still forces a fresh read.
            int warm = !want_cache && size && size <= 512 * 1024;
            int retain = want_cache || warm;
            int64_t t0 = zx_clock_get_monotonic();
            long rc;
            if (direct_info) {
                rc = fl_volume_store_file(volume_channel, src, id, size,
                                          label[0] ? label : NULL,
                                          retain ? FL_VOLUME_STORE_CACHE : 0,
                                          &store_info, retain ? &cache_vmo : NULL);
            } else {
                int stored = 0;
                rc = volume_store(src, size, id, want_cache ? &cache_vmo : NULL);
                if (!rc) {
                    stored = 1;
                    if (label[0])
                        rc = volume_op(FL_VOLUME_FILE_SETLABEL, id, 1, label, strlen(label) + 1);
                    if (!rc && label[0])
                        rc = volume_op(4, id, 0, NULL, 0); // Persist label with committed data.
                }
                if (rc && stored)
                    volume_drop(id);
            }
            zx_handle_close(src);
            volume_slow(direct_info ? FL_VOLUME_STORE_FILE : 27,
                        direct_info ? "stage_store" : "stage_store_large", t0, 0, size);
            bundle_pin_io(want_cache ? "store_cache" : "store", stored_id, gen, size, t0, rc);
            if (rc) {
                if (cache_vmo)
                    zx_handle_close(cache_vmo);
                mtx_lock(&gate);
                bundle_clear_busy_locked(slot, gen, BUNDLE_BUSY_STORE);
                mtx_unlock(&gate);
                return rc < 0 ? (int)rc : -EIO;
            }
            mtx_lock(&gate);
            int committed = 0;
            int moved = 0;
            if (bundle_gen_match_locked(slot, gen) && bundles[slot - 1].source == source &&
                !bundles[slot - 1].object) {
                entry = &bundles[slot - 1];
                entry->object = id;
                if (direct_info && warm)
                    entry->birth = bundle_birth_info(store_info.stat, store_info.flags, store_info.reserved, size);
                id = 0;
                if (entry->vmo)
                    zx_handle_close(entry->vmo);
                entry->vmo = cache_vmo;
                cache_vmo = 0;
                if (warm)
                    cache_touch(entry);
                committed = 1;
                moved = *bundle_link(path) != slot;
            }
            bundle_clear_busy_locked(slot, gen, BUNDLE_BUSY_STORE);
            mtx_unlock(&gate);
            if (id)
                volume_drop(id);
            if (cache_vmo)
                zx_handle_close(cache_vmo);
            if (moved)
                return bundle_stage_stale("moved", want_cache, expected);
            if (!committed) {
                if (zx_clock_get_monotonic() >= deadline)
                    return -ETIMEDOUT;
                continue;
            }
            static unsigned promoted;
            volume_log("stage", 0, __atomic_add_fetch(&promoted, 1, __ATOMIC_RELAXED));
            if (direct_info) {
                if (store_info.stat[7] != size)
                    return -EIO;
                *info = store_info;
                *object_out = stored_id;
                *gen_out = gen;
                *size_out = size;
                *mode_out = mode;
                return 0;
            }
            continue; // Large fallback: loop once to fetch fresh PIN_INFO.
        }
        // A committed store already returned kstat and GETFLAGS after fsync
        // and full readback. No path, label or native seal change may race
        // this lookup: replacements reset the entry and all mutations retire
        // its snapshot before dropping gate. Explicit refreshes always sample
        // the live inode. The pin path still compares all source bytes.
        if (!expected && !entry->busy && !entry->sealed && entry->birth.ino && entry->vmo) {
            struct bundle_birth b = entry->birth;
            static unsigned hits[2];
            unsigned n = ++hits[!!want_cache];
            mtx_unlock(&gate);
            *info = (struct fl_volume_pin_info){.stat = {[2] = b.attributes, [3] = b.mask,
                [4] = b.ino, [7] = size, [16] = b.blocks}, .flags = b.flags};
            *object_out = object;
            *gen_out = gen;
            *size_out = size;
            *mode_out = mode;
            if (!(n & (n - 1)) || !(n % 1024)) {
                char line[84];
                int len = snprintf(line, sizeof line, "FL_BUNDLE_BIRTH pin=%u n=%u\n", !!want_cache, n);
                if (len > 0 && (size_t)len < sizeof line)
                    zx_debug_write(line, len);
            }
            return 0;
        }
        mtx_unlock(&gate);
        struct fl_volume_pin_info tmp = {0};
        int64_t t0 = zx_clock_get_monotonic();
        long rc = volume_op(FL_VOLUME_PIN_INFO, object, 0, &tmp, sizeof tmp);
        volume_slow(FL_VOLUME_PIN_INFO, "pin_info", t0, 0, size);
        if (rc)
            return rc < 0 ? (int)rc : -EIO;
        mtx_lock(&gate);
        int ok = *bundle_link(path) == slot && bundle_gen_match_locked(slot, gen) &&
                 bundles[slot - 1].object == object && bundles[slot - 1].source == source &&
                 bundles[slot - 1].size == size;
        mtx_unlock(&gate);
        if (!ok)
            return bundle_stage_stale("replaced", want_cache, expected);
        if (tmp.stat[7] != size)
            return -EIO;
        *info = tmp;
        *object_out = object;
        *gen_out = gen;
        *size_out = size;
        *mode_out = mode;
        return 0;
    }
}

// Materializes a verified isolated cache VMO for (object, gen) when evicted,
// then duplicates a read-only handle for the pin caller. No lock during RPCs.
static int bundle_pin_vmo(const char *path, uint64_t object, uint64_t gen, uint64_t size,
                          struct fl_volume_pin_info *info, zx_handle_t *out, int64_t deadline) {
    for (;;) {
        mtx_lock(&gate);
        unsigned slot = *bundle_link(path);
        if (!slot) {
            mtx_unlock(&gate);
            return -ENOENT;
        }
        struct bundle_entry *entry = &bundles[slot - 1];
        if (!bundle_gen_match_locked(slot, gen) || entry->object != object) {
            mtx_unlock(&gate);
            return -ESTALE;
        }
        if (entry->vmo) {
            int dup_rc = zx_handle_duplicate(entry->vmo, bundle_rights, out);
            if (!dup_rc)
                cache_touch(entry);
            mtx_unlock(&gate);
            return dup_rc ? -EIO : 0;
        }
        if (entry->busy & BUNDLE_BUSY_STORE) {
            int wait = bundle_wait_busy_locked(NULL, deadline);
            mtx_unlock(&gate);
            if (wait)
                return wait;
            continue;
        }
        entry->busy |= BUNDLE_BUSY_STORE;
        mtx_unlock(&gate);
        zx_handle_t vmo = 0;
        struct fl_volume_pin_info m_info = {0};
        int64_t t0 = zx_clock_get_monotonic();
        long rc;
        if (size <= FL_VOLUME_COMBINED_MAX) {
            rc = fl_volume_read_pin(volume_channel, object, size, &m_info, &vmo);
            if (!rc) {
                // zx_handle_replace consumes the input even on failure.
                zx_handle_t source = vmo;
                vmo = 0;
                if (zx_handle_replace(source, FL_VOLUME_CACHE_VMO_RIGHTS, &vmo))
                    rc = -EIO;
            }
        } else {
            rc = volume_readback(object, size, 0, &vmo);
            if (!rc)
                rc = volume_op(FL_VOLUME_PIN_INFO, object, 0, &m_info, sizeof m_info);
        }
        volume_slow(FL_VOLUME_READ_PIN, "pin_readback", t0, 0, size);
        bundle_pin_io("readback", object, gen, size, t0, rc);
        mtx_lock(&gate);
        bundle_clear_busy_locked(slot, gen, BUNDLE_BUSY_STORE);
        int ok_gen = bundle_gen_match_locked(slot, gen) && bundles[slot - 1].object == object;
        if (!rc && ok_gen && !bundles[slot - 1].vmo) {
            bundles[slot - 1].vmo = vmo;
            vmo = 0;
            *info = m_info;
            cache_touch(&bundles[slot - 1]);
        }
        mtx_unlock(&gate);
        if (vmo)
            zx_handle_close(vmo);
        if (rc)
            return rc < 0 ? (int)rc : -EIO;
        if (!ok_gen)
            return -ESTALE;
        // If another worker won cache installation, loop to duplicate its VMO.
    }
}

// All bundle mutations and pins serialize per-entry via gate + generation
// tokens. Only short metadata reads/writes hold gate; every volume RPC runs
// with neither gate nor volume_lock held. Older-generation handles cannot
// target a replacement inode (gen and object revalidated after each RPC).
static void reply_volume(zx_handle_t server, struct volume_message *msg) {
    const struct request *req = &msg->req;
    struct volume_response resp = {.txid = req->txid, .status = -EACCES,
                                   .received_ns = zx_clock_get_monotonic()};
    int64_t deadline = resp.received_ns + FL_VOLUME_TRANSACTION_NS - FL_VOLUME_FILE_TIMEOUT_NS;
    zx_handle_t out = 0;
    if (volume_channel && req->ticket &&
        (req->bind == BUNDLE_RELABEL || req->bind == BUNDLE_STAGE || req->bind == BUNDLE_PIN ||
         req->bind == BUNDLE_FLAGS || req->bind == BUNDLE_MEASURE || req->bind == BUNDLE_ENABLE || req->bind == BUNDLE_SIGN) &&
        bundle_allowed(req)) {
        if (req->bind == BUNDLE_RELABEL) {
            struct bundle_change *change = &msg->change;
            if (!change->old[0] || change->old[255] || !change->label[0] || change->label[255]) {
                resp.status = -ESTALE;
                goto send;
            }
            uint64_t object, gen, size;
            unsigned mode;
            struct fl_volume_pin_info info = {0};
            resp.status = bundle_ensure_object(req->path, req->ticket, 0, 0, &info,
                                               &object, &gen, &size, &mode, deadline);
            if (resp.status)
                goto send;
            uint64_t wait_ns = 0;
            unsigned owner;
            for (;;) {
                mtx_lock(&gate);
                unsigned slot = *bundle_link(req->path);
                if (!slot) {
                    resp.status = -ENOENT;
                    mtx_unlock(&gate);
                    goto send;
                }
                struct bundle_entry *entry = &bundles[slot - 1];
                if (!bundle_gen_match_locked(slot, gen) || entry->object != object ||
                    entry->source != req->ticket || strcmp(entry->label, change->old)) {
                    resp.status = -ESTALE;
                    mtx_unlock(&gate);
                    goto send;
                }
                if (entry->busy & BUNDLE_BUSY_RELABEL) {
                    resp.status = bundle_wait_busy_locked(&wait_ns, deadline);
                    mtx_unlock(&gate);
                    if (resp.status)
                        goto send;
                    continue;
                }
                owner = slot;
                entry->birth.ino = 0;
                entry->busy |= BUNDLE_BUSY_RELABEL;
                mtx_unlock(&gate);
                break;
            }
            char actual[256];
            int64_t t0 = zx_clock_get_monotonic();
            long n = volume_op(FL_VOLUME_FILE_GETLABEL, object, 0, actual, sizeof actual);
            int rc = 0;
            if (n < 0 || (size_t)n != strlen(change->old) + 1 || memcmp(actual, change->old, n))
                rc = n < 0 ? (int)n : -ESTALE;
            if (!rc)
                rc = (int)volume_op(FL_VOLUME_FILE_SETLABEL, object, 2,
                                    change->label, strlen(change->label) + 1);
            volume_slow(FL_VOLUME_FILE_SETLABEL, "relabel", t0, wait_ns / 1000000ULL, size);
            mtx_lock(&gate);
            // A subtree rename preserves the slot and object but detaches
            // the old name. Release the actual owner, never its replacement.
            bundle_clear_busy_locked(owner, gen, BUNDLE_BUSY_RELABEL);
            int ok_gen = bundle_gen_match_locked(owner, gen) &&
                         bundles[owner - 1].object == object;
            if (!rc && ok_gen) {
                strcpy(bundles[owner - 1].label, change->label);
                ok_gen = *bundle_link(req->path) == owner;
                bundle_fill_resp(&resp, mode, object, &info, 0);
            }
            mtx_unlock(&gate);
            resp.status = rc ? rc : (ok_gen ? 0 : -ESTALE);
        } else if (req->bind == BUNDLE_PIN || req->bind == BUNDLE_STAGE) {
            int pin = req->bind == BUNDLE_PIN;
            int64_t start = zx_clock_get_monotonic();
            mtx_lock(&gate);
            unsigned slot0 = *bundle_link(req->path);
            int cold = !slot0 || !bundles[slot0 - 1].object || !bundles[slot0 - 1].vmo;
            mtx_unlock(&gate);
            struct fl_volume_pin_info info = {0};
            uint64_t object = 0, gen = 0, size = 0;
            unsigned mode = 0;
            uint64_t expected = pin ? 0 : msg->refresh_object;
            int rc = bundle_ensure_object(req->path, req->ticket, expected, pin, &info,
                                          &object, &gen, &size, &mode, deadline);
            if (!rc && pin)
                rc = bundle_pin_vmo(req->path, object, gen, size, &info, &out, deadline);
            resp.status = rc;
            if (!resp.status) {
                bundle_fill_resp(&resp, mode, object, &info, pin || expected);
                bundle_io_sample(!out ? IO_KSTAT : (resp.flags & 0x100000U) ? IO_VERITY_PIN : IO_PIN,
                                 resp.size, cold && out, start);
            }
        } else {
            // FLAGS, MEASURE, ENABLE, SIGN: object ticket must match current entry.
            uint64_t object = 0, gen = 0, size = 0, wait_ns = 0;
            unsigned slot = 0;
            int is_verity = req->bind == BUNDLE_ENABLE || req->bind == BUNDLE_SIGN;
            for (;;) {
                mtx_lock(&gate);
                slot = *bundle_link(req->path);
                if (!slot)
                    resp.status = -ENOENT;
                else if (bundles[slot - 1].object != req->ticket ||
                         (is_verity && msg->seal_source && bundles[slot - 1].source != msg->seal_source))
                    resp.status = -ESTALE;
                else if (!is_verity || !(bundles[slot - 1].busy & BUNDLE_BUSY_VERITY)) {
                    object = bundles[slot - 1].object;
                    gen = bundles[slot - 1].gen;
                    size = bundles[slot - 1].size;
                    if (is_verity) {
                        bundles[slot - 1].birth.ino = 0;
                        bundles[slot - 1].busy |= BUNDLE_BUSY_VERITY;
                    }
                    resp.status = 0;
                    mtx_unlock(&gate);
                    break;
                } else {
                    resp.status = bundle_wait_busy_locked(&wait_ns, deadline);
                    mtx_unlock(&gate);
                    if (resp.status)
                        goto send;
                    continue;
                }
                mtx_unlock(&gate);
                goto send;
            }
            if (req->bind == BUNDLE_FLAGS) {
                uint32_t flags = 0;
                resp.status = (int)volume_op(9, object, 0, &flags, sizeof flags);
                if (!resp.status)
                    resp.flags = flags;
            } else if (req->bind == BUNDLE_MEASURE) {
                resp.status = (int)volume_op(7, object, 0, &resp.digest, sizeof resp.digest);
            } else {
                int64_t t0 = zx_clock_get_monotonic();
                if (req->bind == BUNDLE_SIGN) {
                    resp.status = fl_sign_validate(&msg->sign, size);
                    if (!resp.status)
                        resp.status = (int)volume_op(msg->seal_source ? FL_VOLUME_SIGN_PIN : 10,
                                                     object, 0, &msg->sign, sizeof msg->sign);
                    volume_slow(10, "code_sign", t0, wait_ns / 1000000ULL, size);
                } else {
                    resp.status = (int)volume_op(msg->seal_source ? FL_VOLUME_ENABLE_PIN : 8,
                                                 object, 0, &msg->enable, sizeof msg->enable);
                    volume_slow(8, "verity_enable", t0, wait_ns / 1000000ULL, size);
                }
                // Keep the same busy lease across the native seal and the metadata
                // sample. A failed read leaves the old explicit refresh path available.
                // Never repeat the mutation to recover from a metadata read failure.
                struct fl_volume_seal_result result = {0};
                if (!resp.status && msg->seal_source) {
                    // The private volume RPC returns metadata in the consumed
                    // request buffer. Do not access the original signature again.
                    memcpy(&result, req->bind == BUNDLE_SIGN ? (void *)&msg->sign :
                           (void *)&msg->enable, sizeof result);
                }
                int sampled = !resp.status && msg->seal_source && !result.metadata_status &&
                              !result.reserved && !result.info.reserved && result.info.stat[4] &&
                              result.info.stat[7] == size;
                // Count across lanes under the existing lock, but never print
                // while holding it. This interval excludes the guest FD gate
                // and the earlier wait for the bundle lease.
                uint64_t elapsed = (uint64_t)(zx_clock_get_monotonic() - t0) / 1000;
                unsigned sample = 0, misses = 0;
                uint64_t total = 0;
                mtx_lock(&gate);
                if (msg->seal_source && !resp.status) {
                    static unsigned count, refresh;
                    static uint64_t usec;
                    sample = ++count;
                    misses = (refresh += !sampled);
                    total = (usec += elapsed);
                }
                int ok_gen = bundle_gen_match_locked(slot, gen);
                if (ok_gen && bundles[slot - 1].object == object) {
                    struct bundle_entry *entry = &bundles[slot - 1];
                    if (!resp.status || resp.status == -EEXIST)
                        entry->sealed = 1;
                    if (sampled && entry->source == msg->seal_source && entry->size == size)
                        bundle_fill_resp(&resp, entry->mode, object, &result.info, 1);
                    // -EEXIST from native fs-verity enable means this inode is
                    // already sealed: the cached snapshot is still valid. Only
                    // real failures retire the cached VMO before re-reading.
                    if (resp.status && resp.status != -EEXIST) {
                        cache_unlink(entry);
                        if (entry->vmo)
                            zx_handle_close(entry->vmo);
                        entry->vmo = 0;
                    }
                }
                bundle_clear_busy_locked(slot, gen, BUNDLE_BUSY_VERITY);
                mtx_unlock(&gate);
                if (sample && (sample == 1 || !(sample % 512) || (!sampled && misses <= 8))) {
                    char text[160];
                    int n = snprintf(text, sizeof text,
                                     "FL_SEAL_BATCH n=%u refresh=%u total_us=%llu object=%llu us=%llu meta=%d\n",
                                     sample, misses, (unsigned long long)total,
                                     (unsigned long long)object, (unsigned long long)elapsed,
                                     result.metadata_status);
                    if (n > 0 && (size_t)n < sizeof text)
                        zx_debug_write(text, n);
                }
                if (!resp.status && !ok_gen)
                    resp.status = -ESTALE;
            }
            if (!resp.status) {
                mtx_lock(&gate);
                if (!bundle_gen_match_locked(slot, gen) || bundles[slot - 1].object != object ||
                    *bundle_link(req->path) != slot)
                    resp.status = -ESTALE;
                mtx_unlock(&gate);
            }
        }
    }
send:
    if (resp.status && out) {
        zx_handle_close(out);
        out = 0;
    }
    // Zircon consumes transferred handles even on write failure.
    resp.sent_ns = zx_clock_get_monotonic();
    zx_channel_write(server, 0, &resp, sizeof resp, &out, out ? 1 : 0);
}

// Per-process cumulative thread time, including scheduling. A shared
// Zircon monotonic clock lets us separate head-of-line delays from the RPC
// inside reply_volume and from waking the installer after the reply.
static void bundle_transit_sample(int bind, unsigned pid, int64_t start,
                                  const struct volume_response *reply) {
    unsigned index;
    if (bind == BUNDLE_PIN) index = 0;
    else if (bind == BUNDLE_STAGE) index = 1;
    else if (bind == BUNDLE_SIGN) index = 2;
    else return;
    int64_t end = zx_clock_get_monotonic();
    if (reply->received_ns < start || reply->sent_ns < reply->received_ns || end < reply->sent_ns)
        return;
    static struct transit { uint64_t inbound, service, outbound; unsigned count; } totals[3];
    struct transit *t = &totals[index];
    uint64_t in = __atomic_add_fetch(&t->inbound, reply->received_ns - start, __ATOMIC_RELAXED);
    uint64_t work = __atomic_add_fetch(&t->service, reply->sent_ns - reply->received_ns, __ATOMIC_RELAXED);
    uint64_t out = __atomic_add_fetch(&t->outbound, end - reply->sent_ns, __ATOMIC_RELAXED);
    unsigned n = __atomic_add_fetch(&t->count, 1, __ATOMIC_RELAXED);
    if (!(n % 512)) {
        char line[176];
        int len = snprintf(line, sizeof line,
                           "FL_BUNDLE_RPC pid=%u bind=%d n=%u in_us=%llu service_us=%llu out_us=%llu ms=%lld\n",
                           pid, bind, n, (unsigned long long)(in / 1000),
                           (unsigned long long)(work / 1000), (unsigned long long)(out / 1000),
                           (long long)(end / 1000000));
        if (len > 0 && (size_t)len < sizeof line)
            zx_debug_write(line, len);
    }
}

static int volume_call_source(const char *path, int bind, uint64_t ticket, struct hub_pin *pin,
                              void *data, zx_koid_t source) {
    if (!registry || !hub_bundle_path(path) || !ticket)
        return -EINVAL;
    size_t wire_size = volume_message_size(bind);
    if (!wire_size)
        return -EINVAL;
    struct volume_message msg;
    memset(&msg, 0, wire_size);
    msg.req.bind = bind;
    msg.req.ticket = ticket;
    msg.seal_source = source;
    strcpy(msg.req.path, path);
    struct peer_info *peer = &msg.req.peer;
    guest_ids(&peer->ids[0], &peer->ids[1], &peer->ids[2]);
    if (strlen(guest_domain()) >= sizeof peer->domain)
        return -EACCES;
    strcpy(peer->domain, guest_domain());
    if (!bundle_allowed(&msg.req))
        return -EACCES;
    if (bind == BUNDLE_STAGE)
        msg.refresh_object = data ? *(const uint64_t *)data : 0;
    if (bind == BUNDLE_RELABEL)
        memcpy(&msg.change, data, sizeof msg.change);
    if (bind == BUNDLE_SIGN)
        memcpy(&msg.sign, data, sizeof msg.sign);
    if (bind == BUNDLE_ENABLE)
        memcpy(&msg.enable, data, sizeof msg.enable);
    struct volume_response reply;
    unsigned bytes, n;
    zx_handle_t vmo = 0;
    zx_channel_call_args_t call = {.wr_bytes = &msg, .wr_num_bytes = wire_size,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply,
                                   .rd_handles = &vmo, .rd_num_handles = 1};
    zx_handle_t channel = HUB_BUNDLE_IO_CHANNEL(path);
    int64_t start = zx_clock_get_monotonic();
    int rc = zx_channel_call(channel, 0, zx_deadline_after(FL_VOLUME_TRANSACTION_NS), &call, &bytes, &n);
    if (rc)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (bytes != sizeof reply || n != (unsigned)(bind == BUNDLE_PIN && !reply.status) ||
        (n && (!reply.object || !bundle_valid(vmo, reply.mode, reply.size, bundle_rights)))) {
        if (n)
            zx_handle_close(vmo);
        return -EIO;
    }
    if (reply.status)
        return reply.status;
    bundle_transit_sample(bind, peer->ids[0], start, &reply);
    if (pin)
        *pin = (struct hub_pin){reply.object, reply.ino, reply.size, reply.blocks,
                                reply.attributes, reply.mask, reply.flags, vmo, 0};
    if (bind == BUNDLE_FLAGS)
        memcpy(data, &reply.flags, sizeof reply.flags);
    if (bind == BUNDLE_MEASURE)
        memcpy(data, &reply.digest, sizeof reply.digest);
    return 0;
}

static int volume_call(const char *path, int bind, uint64_t ticket, struct hub_pin *pin,
                       void *data) {
    return volume_call_source(path, bind, ticket, pin, data, 0);
}

int hub_bundle_seal(const char *path, uint64_t object, zx_koid_t source, unsigned op,
                    void *data, size_t len, struct hub_pin *after) {
    if (!source || !after || !data ||
        !((op == 10 && len == sizeof(struct fl_sign_request)) ||
          (op == 8 && len == sizeof(struct fl_volume_enable))))
        return -EINVAL;
    return volume_call_source(path, op == 10 ? BUNDLE_SIGN : BUNDLE_ENABLE, object, after, data, source);
}

static int stage_call(const char *path, zx_handle_t source, int op, struct hub_pin *pin) {
    zx_info_handle_basic_t info;
    if (zx_object_get_info(source, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        info.type != ZX_OBJ_TYPE_VMO)
        return -EINVAL;
    return volume_call(path, op, info.koid, pin, NULL);
}

int hub_bundle_stage(const char *path, zx_handle_t source) {
    return stage_call(path, source, BUNDLE_STAGE, NULL);
}

// The same lease and source koid checks as a pin. No reader handle, no LRU touch.
int hub_bundle_kstat(const char *path, zx_handle_t source, struct hub_pin *out) {
    return out ? stage_call(path, source, BUNDLE_STAGE, out) : -EINVAL;
}

// Read fresh inode metadata and flags, leaving the data handle with the
// installer. The hub validates both the publisher's koid and the exact
// committed object before the RPC, then the path generation after the RPC.
int hub_bundle_refresh(const char *path, zx_handle_t source, uint64_t object, struct hub_pin *out) {
    zx_info_handle_basic_t info;
    if (!object || !out || zx_object_get_info(source, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        info.type != ZX_OBJ_TYPE_VMO)
        return -EINVAL;
    return volume_call(path, BUNDLE_STAGE, info.koid, out, &object);
}

int hub_bundle_pin(const char *path, zx_handle_t source, struct hub_pin *out) {
    return out ? stage_call(path, source, BUNDLE_PIN, out) : -EINVAL;
}

int hub_bundle_verity(const char *path, uint64_t object, unsigned op, void *data, size_t len) {
    if (op == 9 && data && len == sizeof(uint32_t))
        return volume_call(path, BUNDLE_FLAGS, object, NULL, data);
    if (op == 10 && data && len == sizeof(struct fl_sign_request))
        return volume_call(path, BUNDLE_SIGN, object, NULL, data);
    if (!data || !((op == 7 && len == sizeof(struct fl_volume_digest)) ||
                   (op == 8 && len == sizeof(struct fl_volume_enable))))
        return -EINVAL;
    return volume_call(path, op == 7 ? BUNDLE_MEASURE : BUNDLE_ENABLE, object, NULL, data);
}

// Fixed operation and fixed path. No general procfs traversal over the hub.
enum { PROC_VERITY = -11 };
struct proc_reply { unsigned txid; int result; char line[FL_PROC_LINE]; };

static int proc_reader(const struct request *req) {
    return req->peer.ids[0] && !req->peer.ids[1] &&
           !req->peer.domain[127] && !strcmp(req->peer.domain, "u:r:key_enable:s0") &&
           !req->path[511] && !strcmp(req->path, "/proc/keys");
}

static void reply_proc(zx_handle_t server, const struct request *req) {
    struct proc_reply reply = {.txid = req->txid, .result = -EACCES};
    if (volume_channel && proc_reader(req))
        reply.result = (int)volume_op(11, 1, 0, reply.line, sizeof reply.line);
    zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
}

int hub_verity_listing(void *data, size_t size) {
    struct request req = {.bind = PROC_VERITY, .path = "/proc/keys"};
    if (!data || size < FL_PROC_LINE)
        return -EINVAL;
    if (!registry)
        return -ENODEV;
    guest_ids(&req.peer.ids[0], &req.peer.ids[1], &req.peer.ids[2]);
    if (strlen(guest_domain()) >= sizeof req.peer.domain)
        return -EACCES;
    strcpy(req.peer.domain, guest_domain());
    if (!proc_reader(&req))
        return -EACCES;
    struct proc_reply reply;
    unsigned bytes, handles;
    zx_channel_call_args_t call = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &call, &bytes, &handles);
    if (rc || bytes != sizeof reply || handles || reply.result >= (int)sizeof reply.line)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (reply.result > 0)
        memcpy(data, reply.line, reply.result);
    return reply.result;
}

// The connection, not a guest PID or an arbitrary object ID, owns these
// native opens. Each forked runner receives a fresh registry channel.
enum { SIGN_READ = -12, SIGN_WRITE = -13, SIGN_RDWR = -14, SIGN_CLOSE = -15, SIGN_PARSE = -22, SIGN_ACTIVATE = -24, SIGN_DEACTIVATE = -25,
       SIGN_ADD = -26, SIGN_REMOVE = -27, SIGN_LOCAL_ON = -28, SIGN_LOCAL_OFF = -29 };
static unsigned sign_operation(int bind) {
    switch (bind) {
    case SIGN_PARSE: return 22;
    case SIGN_ACTIVATE: return 23;
    case SIGN_DEACTIVATE: return 24;
    case SIGN_ADD: return 25;
    case SIGN_REMOVE: return 26;
    case SIGN_LOCAL_ON: return 28;
    case SIGN_LOCAL_OFF: return 29;
    default: return 0;
    }
}
struct parse_message {
    struct request req;
    uint32_t length;
    unsigned char der[FL_VOLUME_MAX_IO];
};
struct sign_session {
    struct { uint64_t fd, ticket; } opens[8];
};
static uint64_t next_sign_ticket;

static int release_sign(struct sign_session *s, unsigned i) {
    int rc = volume_op(15, s->opens[i].ticket, 0, NULL, 0);
    if (!rc || rc == -EBADF)
        memset(&s->opens[i], 0, sizeof s->opens[i]);
    return rc;
}

// sign_session is owned by one hub connection thread; volume_op uses
// thread-safe zx_channel_call on volume_channel, so no volume_lock is needed.
static void finish_sign(struct sign_session *s) {
    for (unsigned i = 0; i < sizeof s->opens / sizeof *s->opens; ++i)
        if (s->opens[i].ticket)
            release_sign(s, i);
}

static int sign_request(struct sign_session *s, const struct request *req,
                        unsigned char *der, size_t length) {
    if (!volume_channel || req->path[511] || strcmp(req->path, "/dev/code_sign") ||
        !req->ticket || req->ticket > 1024)
        return -EINVAL;
    if (req->bind != SIGN_CLOSE &&
        (!req->peer.ids[0] || req->peer.ids[1] || req->peer.domain[127] ||
         strcmp(req->peer.domain, "u:r:key_enable:s0")))
        return -EACCES;
    unsigned count = sizeof s->opens / sizeof *s->opens, slot = count;
    for (unsigned i = 0; i < count; ++i) {
        if (s->opens[i].fd == req->ticket) {
            if (sign_operation(req->bind))
                return volume_op(sign_operation(req->bind), s->opens[i].ticket, 0, der, length);
            return req->bind == SIGN_CLOSE ? release_sign(s, i) : -EEXIST;
        }
        if (!s->opens[i].ticket)
            slot = i;
    }
    if (req->bind == SIGN_CLOSE || sign_operation(req->bind))
        return -EBADF;
    if (slot == count || __atomic_load_n(&next_sign_ticket, __ATOMIC_RELAXED) == UINT64_MAX)
        return -EMFILE;
    uint64_t id = __atomic_add_fetch(&next_sign_ticket, 1, __ATOMIC_RELAXED);
    int rc = volume_op(14, id, SIGN_READ - req->bind, NULL, 0);
    if (!rc || rc == -ETIMEDOUT) {
        s->opens[slot].fd = req->ticket;
        s->opens[slot].ticket = id;
        if (rc)
            release_sign(s, slot);
    }
    return rc;
}

static void reply_sign(zx_handle_t server, struct sign_session *s, const struct request *req,
                       unsigned char *der, size_t length) {
    struct { unsigned txid; int status; } reply = {req->txid, -ENODEV};
    if (volume_channel)
        reply.status = sign_request(s, req, der, length);
    zx_channel_write(server, 0, &reply, sizeof reply, NULL, 0);
}

static int call_sign(struct request *req, size_t bytes_out) {
    if (!registry)
        return -ENODEV;
    if (req->bind != SIGN_CLOSE) {
        guest_ids(&req->peer.ids[0], &req->peer.ids[1], &req->peer.ids[2]);
        if (strlen(guest_domain()) >= sizeof req->peer.domain)
            return -EACCES;
        strcpy(req->peer.domain, guest_domain());
    }
    struct { unsigned txid; int status; } reply;
    unsigned bytes, handles;
    zx_channel_call_args_t call = {.wr_bytes = req, .wr_num_bytes = bytes_out,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(12000000000LL), &call, &bytes, &handles);
    if (rc || bytes != sizeof reply || handles || reply.status > 0)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    return reply.status;
}

int hub_sign_device(unsigned fd, int mode) {
    if (fd >= 1024 || mode < -1 || mode > 2)
        return -EINVAL;
    struct request req = {.bind = mode == -1 ? SIGN_CLOSE : SIGN_READ - mode,
                          .ticket = fd + 1, .path = "/dev/code_sign"};
    return call_sign(&req, sizeof req);
}

static int send_cert(int op, unsigned fd, const unsigned char *der, size_t length) {
    if (fd >= 1024 || !der || !length || length > FL_VOLUME_MAX_IO)
        return -EINVAL;
    struct parse_message msg = {.req = {.bind = op, .ticket = fd + 1,
                                        .path = "/dev/code_sign"}, .length = length};
    memcpy(msg.der, der, length);
    return call_sign(&msg.req, sizeof msg);
}

int hub_sign_chain(unsigned fd, int remove, const char *subject, const char *issuer,
                   unsigned type, unsigned depth) {
    struct fl_chain_request msg = {.type = type, .depth = depth};
    size_t a = strlen(subject), b = strlen(issuer);
    if (!a || !b || a > 2048 || b > 2048 || a + b > sizeof msg.names)
        return -EMSGSIZE;
    msg.subject = a;
    msg.issuer = b;
    memcpy(msg.names, subject, a);
    memcpy(msg.names + a, issuer, b);
    return send_cert(remove ? SIGN_REMOVE : SIGN_ADD, fd, (void *)&msg, sizeof msg);
}
int hub_sign_parse(unsigned fd, const unsigned char *der, size_t length) {
    return send_cert(SIGN_PARSE, fd, der, length);
}
int hub_sign_local(unsigned fd, int remove, const unsigned char *der, size_t length) {
    return send_cert(remove ? SIGN_LOCAL_OFF : SIGN_LOCAL_ON, fd, der, length);
}
int hub_sign_activate(unsigned fd, const unsigned char *der, size_t length) {
    return send_cert(SIGN_ACTIVATE, fd, der, length);
}
int hub_sign_deactivate(unsigned fd, const unsigned char *der, size_t length) {
    return send_cert(SIGN_DEACTIVATE, fd, der, length);
}

int hub_bundle_relabel(const char *path, zx_handle_t source, const char *old, const char *label) {
    struct bundle_change change = {0};
    zx_info_handle_basic_t info;
    if (!old || !*old || !label || !*label || strlen(old) >= sizeof change.old ||
        strlen(label) >= sizeof change.label ||
        zx_object_get_info(source, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        info.type != ZX_OBJ_TYPE_VMO)
        return -EINVAL;
    strcpy(change.old, old);
    strcpy(change.label, label);
    return volume_call(path, BUNDLE_RELABEL, info.koid, NULL, &change);
}
