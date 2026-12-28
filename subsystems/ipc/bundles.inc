// SPDX-License-Identifier: GPL-2.0-only
// Reuse the fixed directory request envelope. ticket carries the logical
// byte length, distinct from the page-rounded VMO size.
enum { BUNDLE_PUBLISH = -4, BUNDLE_OPEN = -5, BUNDLE_STAGE = -6,
       BUNDLE_PIN = -7, BUNDLE_MEASURE = -8, BUNDLE_ENABLE = -9, BUNDLE_SIGN = -10,
       BUNDLE_FLAGS = -18, BUNDLE_RELABEL = -38, BUNDLE_STAT = -64, BUNDLE_SET_MODE = -83, BUNDLE_MOVE = -159 };
static const zx_rights_t bundle_rights = ZX_RIGHT_READ | ZX_RIGHT_MAP | ZX_RIGHT_TRANSFER |
                                         ZX_RIGHT_GET_PROPERTY | ZX_RIGHT_INSPECT;
struct bundle_reply {
    unsigned txid;
    int status;
    uint64_t size;
    unsigned mode;
    uint64_t inode;
};
#ifdef FL_CORE_IMAGES
#include "volume.h"
#include "volume.inc"
// Under volume_lock. Count successful requests and new content VMOs,
// separately from the logical file sizes and from physical device I/O.
enum bundle_io_kind { IO_KSTAT, IO_PIN, IO_VERITY_PIN, IO_STAT, IO_OPEN };
static void bundle_io_sample(enum bundle_io_kind k, uint64_t size, int filled, int64_t start) {
    static const char *const names[] = {"kstat", "pin", "verity_pin", "stat", "open"};
    static struct io_stat { uint64_t bytes, materialized, ns, peak; unsigned n; } counters[5];
    struct io_stat *s = &counters[k];
    uint64_t ns = (uint64_t)(zx_clock_get_monotonic() - start);
    __atomic_add_fetch(&s->bytes, size, __ATOMIC_RELAXED);
    if (filled)
        __atomic_add_fetch(&s->materialized, size, __ATOMIC_RELAXED);
    __atomic_add_fetch(&s->ns, ns, __ATOMIC_RELAXED);
    uint64_t peak = __atomic_load_n(&s->peak, __ATOMIC_RELAXED);
    while (ns > peak && !__atomic_compare_exchange_n(&s->peak, &peak, ns, 1, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    unsigned n = __atomic_add_fetch(&s->n, 1, __ATOMIC_RELAXED);
    if (!(n & (n - 1)) || !(n % 256)) {
        char line[196];
        snprintf(line, sizeof line,
                 "FL_BUNDLE_IO op=%s n=%u bytes=%llu materialized=%llu us=%llu peak_us=%llu\n",
                 names[k], n, (unsigned long long)__atomic_load_n(&s->bytes, __ATOMIC_RELAXED),
                 (unsigned long long)__atomic_load_n(&s->materialized, __ATOMIC_RELAXED),
                 (unsigned long long)(__atomic_load_n(&s->ns, __ATOMIC_RELAXED) / 1000),
                 (unsigned long long)(__atomic_load_n(&s->peak, __ATOMIC_RELAXED) / 1000));
        zx_debug_write(line, strlen(line));
    }
}
#endif
#include <stdlib.h>
#include "bundle-index.inc"

#include "bundle-path.inc"

static int bundle_reader(const struct peer_info *peer) {
    return !peer->domain[127] && peer->ids[1] == 5523 &&
           !strcmp(peer->domain, "u:r:foundation:s0");
}

static int bundle_allowed(const struct request *r) {
    if (r->peer.domain[127] || r->path[511] || !hub_bundle_path(r->path))
        return 0;
    if (r->bind == BUNDLE_MOVE || r->bind == BUNDLE_PUBLISH || r->bind == BUNDLE_SET_MODE || r->bind == BUNDLE_STAGE || r->bind == BUNDLE_PIN ||
        r->bind == BUNDLE_RELABEL || r->bind == BUNDLE_FLAGS || r->bind == BUNDLE_MEASURE || r->bind == BUNDLE_ENABLE || r->bind == BUNDLE_SIGN)
        return r->peer.ids[1] == 3060 && !strcmp(r->peer.domain, "u:r:installs:s0");
    return (r->bind == BUNDLE_OPEN || r->bind == BUNDLE_STAT) && bundle_reader(&r->peer);
}

static int bundle_valid(zx_handle_t vmo, unsigned mode, uint64_t size, zx_rights_t rights) {
    zx_info_handle_basic_t info;
    uint64_t capacity;
    return mode >> 12 == 8 && (mode & 4) &&
           !zx_object_get_info(vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) &&
           info.type == ZX_OBJ_TYPE_VMO && info.rights == rights &&
           !zx_vmo_get_size(vmo, &capacity) && size <= capacity;
}

#ifdef FL_CORE_IMAGES
static int bundle_wait_busy_locked(uint64_t *, int64_t);
static void bundle_clear_busy_locked(unsigned, uint64_t, unsigned);
#include "bundle-writeback.inc"
#endif
#include "bundle-reader.inc"

static void reply_bundle(zx_handle_t server, const struct directory_message *msg,
                         zx_handle_t *handles, unsigned count) {
    const struct request *r = &msg->req;
    struct bundle_reply reply = {.txid = r->txid, .status = -13};
    zx_handle_t out = 0;
    int publish = r->bind == BUNDLE_PUBLISH;
    // chmod/chown affect inode metadata. Replacing the publication here
    // used to restage identical bytes, retire verity and evict hot VMOs.
    if (r->bind == BUNDLE_SET_MODE || r->bind == BUNDLE_MOVE) {
#ifdef FL_CORE_IMAGES
        zx_info_handle_basic_t info;
        if (count == 1 && !msg->dir.label[255] && bundle_allowed(r) &&
            bundle_valid(handles[0], msg->dir.mode, r->ticket, bundle_rights | ZX_RIGHT_DUPLICATE) &&
            !zx_object_get_info(handles[0], ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL)) {
            mtx_lock(&gate);
            unsigned slot = *bundle_link(r->path);
            if (r->bind == BUNDLE_MOVE) {
                reply.status = !msg->destination[511] && hub_bundle_path(msg->destination) ?
                    bundle_move_locked(r->path, msg->destination, info.koid, r->ticket,
                                       msg->dir.mode, msg->dir.label) : -EINVAL;
                mtx_unlock(&gate);
                goto respond;
            }
            reply.status = bundle_set_mode_locked(slot ? &bundles[slot - 1] : NULL,
                info.koid, r->ticket, msg->dir.mode, msg->dir.label);
            static unsigned stale[4];
            unsigned reason = 0, samples = 0;
            if (reply.status == -ESTALE) {
                reason = !slot ? 0 : bundles[slot - 1].source != info.koid ? 1 :
                         bundles[slot - 1].size != r->ticket ? 2 : 3;
                samples = ++stale[reason];
            }
            mtx_unlock(&gate);
            if (samples && !(samples & (samples - 1))) {
                char line[96];
                snprintf(line, sizeof line, "FL_MODE_STALE reason=%u samples=%u\n", reason, samples);
                zx_debug_write(line, strlen(line));
            }
        }
#endif
    } else if (!msg->dir.label[255] && bundle_allowed(r) &&
        ((!count && !msg->dir.mode && !r->ticket) ||
         (publish && count == 1 && bundle_valid(handles[0], msg->dir.mode, r->ticket,
                                                bundle_rights | ZX_RIGHT_DUPLICATE)))) {
#ifdef FL_CORE_IMAGES
        // Combined store+label+fsync+readback in one RPC without volume_lock or
        // gate. gate alone protects bundle slots and all entry fields below.
        uint64_t retired = 0, staged = 0, koid = 0;
        zx_handle_t frozen = 0, readback = 0;
        struct fl_volume_pin_info birth = {0};
        if (count) {
            zx_info_handle_basic_t info;
            if (!zx_object_get_info(handles[0], ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
                koid = info.koid;
            frozen = bundle_freeze(handles[0], r->ticket);
            if (!frozen)
                staged = volume_publish(handles[0], r->ticket, msg->dir.label[0] ? msg->dir.label : NULL, &readback, &birth);
        }
#endif
        {
            mtx_lock(&gate);
#ifdef FL_CORE_IMAGES
            if (frozen && !bundle_admit(r->ticket)) {
                mtx_unlock(&gate);
                staged = volume_publish(frozen, r->ticket, msg->dir.label[0] ? msg->dir.label : NULL, &readback, &birth);
                zx_handle_close(frozen);
                frozen = 0;
                mtx_lock(&gate);
            }
#endif
            unsigned *link = bundle_link(r->path);
            struct bundle_entry *entry = *link ? &bundles[*link - 1] : NULL;
            if (!publish) {
#ifdef FL_CORE_IMAGES
                int64_t start = zx_clock_get_monotonic();
                int cold = entry && !entry->vmo;
#endif
                reply.status = bundle_lookup_entry(entry, &reply, r->bind == BUNDLE_STAT ? NULL : &out);
#ifdef FL_CORE_IMAGES
                if (volume_channel && !reply.status)
                    bundle_io_sample(out ? IO_OPEN : IO_STAT, reply.size, cold && out, start);
#endif
            } else {
#ifdef FL_CORE_IMAGES
                uint64_t previous = entry ? entry->object : 0;
                // A conditional republish uses the otherwise unused rename
                // destination for the expected staged object and its length.
                uint64_t expected[2];
                memcpy(expected, msg->destination, sizeof expected);
                if (expected[0] && (!count ||
                    !bundle_resize_matches(entry, koid, expected[0], expected[1],
                                           r->ticket, msg->dir.label)))
                    reply.status = -ESTALE;
                else
#endif
                    reply.status = bundle_update(r->path, count != 0, &entry);
#ifdef FL_CORE_IMAGES
                if (!reply.status)
                    retired = previous;
#endif
                if (!reply.status && count) {
#ifdef FL_CORE_IMAGES
                    entry->source = koid;
                    entry->object = staged;
                    if (staged)
                        entry->birth = bundle_birth_info(birth.stat, birth.flags, birth.reserved, r->ticket);
                    strcpy(entry->label, msg->dir.label);
                    staged = 0;
                    if (frozen) {
                        zx_handle_close(handles[0]);
                        entry->vmo = frozen;
                        frozen = 0;
                        entry->size = r->ticket;
                        bundle_queue(entry);
                    } else if (entry->object) {
                        zx_handle_close(handles[0]);
                        entry->size = r->ticket;
                        entry->vmo = readback;
                        readback = 0;
                        if (entry->vmo)
                            cache_touch(entry);
                    } else
#endif
                        entry->vmo = handles[0];
                    entry->mode = msg->dir.mode;
                    entry->size = r->ticket;
                    count = 0;
                }
            }
            mtx_unlock(&gate);
        }
#ifdef FL_CORE_IMAGES
        if (frozen)
            zx_handle_close(frozen);
        if (readback)
            zx_handle_close(readback);
        volume_drop(retired);
        volume_drop(staged);
#endif
    }
#ifdef FL_CORE_IMAGES
respond:
#endif
    if (count)
        zx_handle_close_many(handles, count);
    // Zircon consumes transferred handles even on write failure.
    zx_channel_write(server, 0, &reply, sizeof reply, &out, out ? 1 : 0);
}

static int bundle_call(const char *path, int op, zx_handle_t vmo, uint64_t *size, unsigned *mode,
                       zx_handle_t *out, const char *label, uint64_t *inode,
                       const uint64_t expected[2], const char *dest) {
    struct directory_message msg = {.req.bind = op};
    if (dest)
        strcpy(msg.destination, dest);
    else if (expected)
        memcpy(msg.destination, expected, 2 * sizeof *expected);
    struct peer_info *peer = &msg.req.peer;
    if (!registry || !hub_bundle_path(path))
        return -22;
    strcpy(msg.req.path, path);
    guest_ids(&peer->ids[0], &peer->ids[1], &peer->ids[2]);
    if (strlen(guest_domain()) >= sizeof peer->domain)
        return -13;
    strcpy(peer->domain, guest_domain());
    if (!bundle_allowed(&msg.req))
        return -13;
    zx_handle_t copy = 0;
    if (vmo) {
        if (*mode >> 12 != 8 || !(*mode & 4) ||
            zx_handle_duplicate(vmo, bundle_rights | ZX_RIGHT_DUPLICATE, &copy))
            return -13;
        msg.req.ticket = *size;
        msg.dir.mode = *mode;
        if (label)
            strcpy(msg.dir.label, label);
    }
    struct bundle_reply reply;
    unsigned bytes = 0, n = 0;
    zx_handle_t got = 0;
    // Always land an inbound handle in a local slot so malformed replies can
    // never make us dereference a NULL *out on cleanup.
    zx_channel_call_args_t call = {.wr_bytes = &msg, .wr_num_bytes = sizeof msg,
                                   .wr_handles = &copy, .wr_num_handles = copy ? 1u : 0u,
                                   .rd_bytes = &reply, .rd_num_bytes = sizeof reply,
                                   .rd_handles = &got, .rd_num_handles = 1u};
    zx_duration_t timeout = 2000000000LL;
    zx_handle_t channel = registry;
#ifdef FL_CORE_IMAGES
    channel = bundle_io_channel_for(path);
    timeout = FL_VOLUME_TRANSACTION_NS;
#endif
    int status = zx_channel_call(channel, 0, zx_deadline_after(timeout), &call, &bytes, &n);
    if (status) {
        if (got)
            zx_handle_close(got);
        return status == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    }
    if (bytes != sizeof reply || (n && (reply.status || !out ||
        !bundle_valid(got, reply.mode, reply.size, bundle_rights)))) {
        if (got)
            zx_handle_close(got);
        return -5;
    }
    if (reply.status) {
        if (got)
            zx_handle_close(got);
        return reply.status;
    }
    if (got)
        *out = got;
    if (op == BUNDLE_OPEN || op == BUNDLE_STAT) {
        if ((out && !n) || !reply.inode || reply.mode >> 12 != 8 || !(reply.mode & 4)) {
            if (n)
                zx_handle_close(*out);
            return -EIO;
        }
        *size = reply.size;
        *mode = reply.mode;
        *inode = reply.inode;
    }
    return 0;
}

int hub_bundle_publish(const char *path, zx_handle_t vmo, uint64_t size, unsigned mode) {
    return hub_bundle_publish_labeled(path, vmo, size, mode, NULL);
}
int hub_bundle_publish_labeled(const char *path, zx_handle_t vmo, uint64_t size, unsigned mode,
                               const char *label) {
    if (label && strlen(label) >= sizeof ((struct hub_dir *)0)->label)
        return -22;
    return bundle_call(path, BUNDLE_PUBLISH, vmo, &size, &mode, NULL, label, NULL, NULL, NULL);
}
int hub_bundle_lookup(const char *path, uint64_t *size, unsigned *mode, uint64_t *inode, zx_handle_t *out) {
    if (!size || !mode || !inode)
        return -EINVAL;
    // Do not publish a rejected handle to a caller's cleanup path.
    zx_handle_t handle = 0;
    int rc = bundle_call(path, out ? BUNDLE_OPEN : BUNDLE_STAT, 0, size, mode,
                         out ? &handle : NULL, NULL, inode, NULL, NULL);
    if (!rc && out)
        *out = handle;
    return rc;
}
zx_handle_t hub_bundle_open(const char *path, uint64_t *size, unsigned *mode) {
    zx_handle_t out = 0;
    uint64_t inode;
    return !hub_bundle_lookup(path, size, mode, &inode, &out) ? out : 0;
}

#ifdef FL_CORE_IMAGES
int hub_bundle_resize_snapshot(const char *path, zx_handle_t source, uint64_t size,
                               unsigned mode, const char *label, uint64_t object,
                               uint64_t old_size) {
    if (!source || !object || size == old_size || !label ||
        strlen(label) >= sizeof ((struct hub_dir *)0)->label)
        return -EINVAL;
    uint64_t expected[2] = {object, old_size};
    return bundle_call(path, BUNDLE_PUBLISH, source, &size, &mode, NULL, label, NULL, expected, NULL);
}
int hub_bundle_move(const char *path, const char *dest, zx_handle_t source, uint64_t size,
                    unsigned mode, const char *label) {
    if (!source || !hub_bundle_path(dest) || !label || strlen(label) >= sizeof ((struct hub_dir *)0)->label)
        return -EINVAL;
    return bundle_call(path, BUNDLE_MOVE, source, &size, &mode, NULL, label, NULL, NULL, dest);
}
int hub_bundle_set_mode(const char *path, zx_handle_t source, uint64_t size, unsigned mode,
                        const char *label) {
    if (!source || !label || strlen(label) >= sizeof ((struct hub_dir *)0)->label)
        return -EINVAL;
    return bundle_call(path, BUNDLE_SET_MODE, source, &size, &mode, NULL, label, NULL, NULL, NULL);
}
#include "pin.inc"
#endif
