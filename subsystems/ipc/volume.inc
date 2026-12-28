// SPDX-License-Identifier: GPL-2.0-only
// Only PID 1 receives this private channel. The hub controls all names and
// grants readers only the existing limited VMO rights, never a volume handle.
#include "volume-rpc.h"
#include "../fuchsia-extension/volume-ext4.h"
#include <stdio.h>
#include <errno.h>
#include <threads.h>
#include <pthread.h>
static zx_handle_t volume_channel;
// Lock hierarchy after r28 volume split:
// - volume_lock: leaf metadata mutex (private_inode list links only in our
//   files; hub disconnect path also uses it). NEVER hold across volume_op,
//   fl_volume_call, fsync, store, label or readback; NEVER acquire gate
//   while holding volume_lock.
// - gate: sole lock for bundles array/hash links, all bundle_entry fields
//   (including gen/busy and cache LRU) and boot_dirs. Never held across RPC.
//   Single-flight waits use cnd_wait(&bundle_cv, &gate), which releases gate.
// - Forwarding buffers belong to the active call, no shared transport lock.
// volume_channel is a Zircon channel using zx_channel_call (kernel matches txid
// per call, as in existing fscrypt/tee-store callers without volume_lock).
static mtx_t volume_lock;
// Single-flight condition variable paired with gate (all-zero initial state).
// Waiters use cnd_timedwait with a bounded timeout so slot replacement without
// a broadcast can never cause an indefinite sleep.
static cnd_t bundle_cv = {0};
static uint64_t next_object;
static unsigned volume_commits, volume_skips, volume_errors;
static uint64_t vol_lock_wait_ns, vol_lock_hold_ns, vol_lock_max_wait_ns, vol_lock_n;
static uint64_t vol_lock_last_log_ns, vol_slow_log_ns;
static _Thread_local int64_t vol_lock_held_since;

static uint64_t volume_alloc_id(void) {
    uint64_t id = __atomic_add_fetch(&next_object, 1, __ATOMIC_RELAXED);
    return id ? id : __atomic_add_fetch(&next_object, 1, __ATOMIC_RELAXED);
}

static void volume_lock_log(void) {
    char text[176];
    int n = snprintf(text, sizeof text,
                     "FL_VOL_LOCK n=%llu wait_ms=%llu max_wait_ms=%llu hold_ms=%llu\n",
                     (unsigned long long)__atomic_load_n(&vol_lock_n, __ATOMIC_RELAXED),
                     (unsigned long long)(__atomic_load_n(&vol_lock_wait_ns, __ATOMIC_RELAXED) / 1000000ULL),
                     (unsigned long long)(__atomic_load_n(&vol_lock_max_wait_ns, __ATOMIC_RELAXED) / 1000000ULL),
                     (unsigned long long)(__atomic_load_n(&vol_lock_hold_ns, __ATOMIC_RELAXED) / 1000000ULL));
    if (n > 0 && (size_t)n < sizeof text)
        zx_debug_write(text, (size_t)n);
}

static void volume_meta_lock(void) {
    int64_t t0 = zx_clock_get_monotonic();
    mtx_lock(&volume_lock);
    int64_t t1 = zx_clock_get_monotonic();
    uint64_t wait = (uint64_t)(t1 - t0);
    vol_lock_held_since = t1;
    __atomic_add_fetch(&vol_lock_wait_ns, wait, __ATOMIC_RELAXED);
    __atomic_add_fetch(&vol_lock_n, 1, __ATOMIC_RELAXED);
    uint64_t old = __atomic_load_n(&vol_lock_max_wait_ns, __ATOMIC_RELAXED);
    while (wait > old &&
           !__atomic_compare_exchange_n(&vol_lock_max_wait_ns, &old, wait, 1,
                                        __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
}

static void volume_meta_unlock(void) {
    int64_t now = zx_clock_get_monotonic();
    __atomic_add_fetch(&vol_lock_hold_ns, (uint64_t)(now - vol_lock_held_since), __ATOMIC_RELAXED);
    mtx_unlock(&volume_lock);
    uint64_t last = __atomic_load_n(&vol_lock_last_log_ns, __ATOMIC_RELAXED);
    if ((uint64_t)now - last >= 5000000000ULL &&
        __atomic_compare_exchange_n(&vol_lock_last_log_ns, &last, (uint64_t)now, 1,
                                    __ATOMIC_RELAXED, __ATOMIC_RELAXED))
        volume_lock_log();
}

// Rate-limited slow stage line; never logs payload/cert/key bytes.
static void volume_slow(unsigned op, const char *stage, int64_t start_ns, uint64_t wait_ms, uint64_t bytes) {
    int64_t now = zx_clock_get_monotonic();
    uint64_t ms = (uint64_t)(now - start_ns) / 1000000ULL;
    if (ms < 200)
        return;
    uint64_t last = __atomic_load_n(&vol_slow_log_ns, __ATOMIC_RELAXED);
    if ((uint64_t)now - last < 250000000ULL)
        return;
    if (!__atomic_compare_exchange_n(&vol_slow_log_ns, &last, (uint64_t)now, 1,
                                     __ATOMIC_RELAXED, __ATOMIC_RELAXED))
        return;
    char text[176];
    int n = snprintf(text, sizeof text,
                     "FL_VOL_SLOW op=%u stage=%s ms=%llu wait_ms=%llu bytes=%llu\n",
                     op, stage, (unsigned long long)ms, (unsigned long long)wait_ms,
                     (unsigned long long)bytes);
    if (n > 0 && (size_t)n < sizeof text)
        zx_debug_write(text, (size_t)n);
    volume_lock_log();
}

static void volume_log(const char *event, int rc, unsigned n) {
    if (n & (n - 1))
        return;
    char text[100];
    snprintf(text, sizeof text, "FL_VOLUME %s rc=%d samples=%u\n", event, rc, n);
    zx_debug_write(text, strlen(text));
}

static long volume_op(unsigned op, uint64_t id, uint64_t off, void *data, size_t size) {
    long rc = fl_volume_call(volume_channel, op, id, off, data, size);
    // Keep the original failing operation visible even when cleanup also
    // times out. Only file I/O uses off as a byte position.
    if (rc < 0 && (op <= 6 || op == 27)) {
        static unsigned failures[28];
        unsigned n = __atomic_add_fetch(&failures[op], 1, __ATOMIC_RELAXED);
        if (!(n & (n - 1))) {
            char text[160];
            snprintf(text, sizeof text,
                     "FL_VOLUME_IO op=%u object=%llu offset=%llu bytes=%zu rc=%ld samples=%u\n",
                     op, (unsigned long long)id, (unsigned long long)off, size, rc, n);
            zx_debug_write(text, strlen(text));
        }
    }
    return rc;
}

static void volume_drop(uint64_t id) {
    if (!id)
        return;
    int rc = volume_op(6, id, 0, NULL, 0);
    if (rc)
        volume_log("unlink", rc, __atomic_add_fetch(&volume_errors, 1, __ATOMIC_RELAXED));
}

// Validate the bytes read back after fsync. When a pin initiated the
// promotion, fill its read-only cache from this same pass over ext4. A
// failed verity operation retires this cache before re-reading the file.
static int volume_readback(uint64_t id, uint64_t size, zx_handle_t source, zx_handle_t *out) {
    if (!id || size > INT64_MAX)
        return -EINVAL;
    uint64_t cap = size < FL_VOLUME_VMO_CHUNK ? size : FL_VOLUME_VMO_CHUNK;
    zx_handle_t vmo = 0;
    if (size && zx_vmo_create(out ? size : cap, 0, &vmo))
        return -ENOMEM;
    const size_t compare_chunk = 1u << 20;
    unsigned char *buf = NULL, *check = NULL;
    long rc = 0;
    int close_vmo = 1;
    buf = malloc(compare_chunk);
    check = malloc(compare_chunk);
    if (!buf || !check) {
        rc = -ENOMEM;
        goto done;
    }
    for (uint64_t pos = 0; pos < size; pos += FL_VOLUME_VMO_CHUNK) {
        uint64_t left = size - pos;
        size_t len = left < FL_VOLUME_VMO_CHUNK ? (size_t)left : (size_t)FL_VOLUME_VMO_CHUNK;
        uint64_t voff = out ? pos : 0;
        // One bulk RPC per 8 MiB and 1 MiB VMO reads for byte comparison.
        rc = fl_volume_call_vmo(volume_channel, FL_VOLUME_READ_VMO, id, pos, voff, len, vmo);
        if (rc)
            goto fail;
        if (source) {
            for (size_t off = 0; off < len; off += compare_chunk) {
                size_t n = len - off < compare_chunk ? len - off : compare_chunk;
                if (zx_vmo_read(source, check, pos + off, n) ||
                    zx_vmo_read(vmo, buf, voff + off, n) || memcmp(buf, check, n)) {
                    rc = -EIO;
                    goto fail;
                }
            }
        }
    }
    if (out) {
        if (!vmo && zx_vmo_create(size, 0, &vmo)) {
            rc = -ENOMEM;
            goto done;
        }
        if (zx_handle_replace(vmo, FL_VOLUME_CACHE_VMO_RIGHTS, out)) {
            rc = -EIO;
            goto done;
        }
        close_vmo = 0; // Ownership moved into *out via zx_handle_replace.
        static unsigned reads;
        volume_log("materialize", 0, __atomic_add_fetch(&reads, 1, __ATOMIC_RELAXED));
    }
    rc = 0;
    goto done;
fail:
    close_vmo = 1;
done:
    if (close_vmo && vmo)
        zx_handle_close(vmo);
    free(buf);
    free(check);
    return (int)rc;
}

// The logical file length is independent of the page-rounded VMO capacity.
// Recheck capacity here because a deferred publication may have been resized.
// ext4 remains authoritative for metadata, journal and Merkle tree allocation.
static int volume_store(zx_handle_t vmo, uint64_t size, uint64_t id, zx_handle_t *cache) {
    uint64_t capacity, available;
    if (size > INT64_MAX)
        return -EFBIG;
    if (zx_vmo_get_size(vmo, &capacity) || size > capacity)
        return -ESTALE;
    // Batch ordinary small publications. Deferred promotions that need
    // a cache retain the existing materialization path. Reuse the bulk
    // buffer, and bound stack use during comparison to a single page.
    unsigned char data[FL_VOLUME_BULK_IO];
    if (!cache && size <= sizeof data) {
        if (size && zx_vmo_read(vmo, data, 0, size))
            return -EIO;
        long n = volume_op(FL_VOLUME_STORE_SMALL, id, 0, data, size);
        if (n < 0)
            return (int)n;
        unsigned char check[4096];
        int match = (uint64_t)n == size;
        for (size_t pos = 0; match && pos < size; pos += sizeof check) {
            size_t len = size - pos < sizeof check ? size - pos : sizeof check;
            match = !zx_vmo_read(vmo, check, pos, len) && !memcmp(data + pos, check, len);
        }
        if (!match) {
            volume_drop(id);
            return -EIO;
        }
        static unsigned batched;
        volume_log("store-batch", 0, __atomic_add_fetch(&batched, 1, __ATOMIC_RELAXED));
        return 0;
    }
    int rc = volume_op(27, 1, 0, &available, sizeof available);
    if (rc)
        return rc;
    if (size > available)
        return -ENOSPC;
    rc = volume_op(1, id, 0, NULL, 0);
    if (rc)
        return rc;
    for (uint64_t pos = 0; pos < size;) {
        size_t len = fl_volume_write_len(pos, size - pos, FL_VOLUME_VMO_CHUNK);
        long rc_bulk = fl_volume_call_vmo(volume_channel, FL_VOLUME_WRITE_VMO, id, pos, pos, len, vmo);
        if (rc_bulk) {
            rc = (int)rc_bulk;
            goto fail;
        }
        uint64_t next = pos + len;
        if (next < size && next % FL_VOLUME_DIRTY_WINDOW == 0) {
            rc = volume_op(4, id, 0, NULL, 0);
            if (rc)
                goto fail;
#ifdef FL_EXT4_PROBE
            volume_log("flush", rc, (unsigned)(next / FL_VOLUME_DIRTY_WINDOW));
#endif
        }
        pos = next;
    }
    uint64_t st[20];
    rc = volume_op(4, id, 0, NULL, 0);
    if (!rc)
        rc = volume_op(5, id, 0, st, sizeof st);
    if (!rc && st[7] != size)
        rc = -EIO;
    if (!rc)
        rc = volume_readback(id, size, vmo, cache);
fail:
    if (size > FL_VOLUME_COMBINED_MAX) {
        char line[144];
        int n = snprintf(line, sizeof line, "FL_VOL_LARGE object=%llu bytes=%llu rc=%d ms=%llu\n",
                         (unsigned long long)id, (unsigned long long)size, rc,
                         (unsigned long long)(zx_clock_get_monotonic() / 1000000));
        if (n > 0 && (size_t)n < sizeof line)
            zx_debug_write(line, (size_t)n);
    }
    if (!rc)
        return 0;
    volume_drop(id);
    return rc;
}

int hub_volume_attach(zx_handle_t channel) {
    if (!channel || volume_channel)
        return -EINVAL;
    if (mtx_init(&volume_lock, mtx_plain) != thrd_success)
        return -ENOMEM;
    volume_channel = channel;
    return 0;
}

// Callers hold no lock. Combined server RPC creates, writes, applies label,
// fsyncs and verifies readback atomically (server unlinks on any post-create
// failure), returning a fresh object number only on complete success.
// Returns 0 to select the existing VMO-backed deferred publication fallback.
static uint64_t volume_publish(zx_handle_t vmo, uint64_t size, const char *label, zx_handle_t *readback,
                               struct fl_volume_pin_info *info) {
    *readback = 0;
    if (!volume_channel)
        return 0;
    if (size > 512 * 1024 || size > FL_VOLUME_VMO_CHUNK) {
        volume_log("defer", 0, __atomic_add_fetch(&volume_skips, 1, __ATOMIC_RELAXED));
        return 0;
    }
    uint64_t id = volume_alloc_id();
    int64_t start = zx_clock_get_monotonic();
    int rc = (int)fl_volume_store_file(volume_channel, vmo, id, size, label, size ? FL_VOLUME_STORE_CACHE : 0, info, readback);
    volume_slow(FL_VOLUME_STORE_FILE, "publish_store", start, 0, size);
    if (rc) {
        volume_log("store", rc, __atomic_add_fetch(&volume_errors, 1, __ATOMIC_RELAXED));
        return 0;
    }
    volume_log("commit", 0, __atomic_add_fetch(&volume_commits, 1, __ATOMIC_RELAXED));
    return id;
}

// No registry command for this operation. Only the initial runner owns
// the supervisor channel, which is not inherited by guest child runners.
int hub_init_verity(int enable, unsigned char value[2]) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (pid != 1 || uid || !volume_channel)
        return -EACCES;
    return (int)volume_op(enable ? 13 : 12, 1, 0, value, 2);
}

#include "ext4-forward.inc"
