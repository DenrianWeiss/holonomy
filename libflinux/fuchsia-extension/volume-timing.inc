// SPDX-License-Identifier: GPL-2.0-only
// Per native volume server thread timing state; extra kernel-thread workers
// each own their own TLS copy so concurrent RPCs never share stage counters.
#include <stdatomic.h>
#include <stdio.h>
static _Thread_local struct {
    uint64_t io[5], reply;
    uint64_t sent;
    unsigned ranges, fallbacks;
    _Atomic uint64_t start, object, offset, stage_start;
    _Atomic unsigned sequence, sync_kind;
    _Atomic unsigned txid, op, stage;
} vol_time;
// Best-effort cross-thread diagnostic mirror of current timed_stage operation
// for observer assertions; request timing uses per-thread TLS above.
static _Atomic unsigned vol_active_stage;
static _Atomic uint64_t vol_active_object;

enum { VOL_SYNC_NONE, VOL_SYNC_DIRECT, VOL_SYNC_INTERMEDIATE, VOL_SYNC_FINAL };
#ifdef FL_CORE_LAUNCH
static const char *const vol_sync_names[] = {"none", "direct", "intermediate", "final"};
#endif

static void volume_begin(unsigned txid, unsigned op, uint64_t now, uint64_t sent) {
    memset(vol_time.io, 0, sizeof vol_time.io);
    vol_time.reply = 0;
    vol_time.sent = sent;
    vol_time.ranges = vol_time.fallbacks = 0;
    vol_time.object = vol_time.offset = vol_time.stage_start = 0;
    vol_time.sync_kind = VOL_SYNC_NONE;
    vol_time.txid = txid;
    vol_time.op = op;
    vol_time.stage = 0;
    vol_time.start = now;
}

static long timed_stage(unsigned op, uint64_t id, uint64_t off, void *buf, size_t len,
                        unsigned kind, uint64_t progress) {
    uint64_t start = zx_deadline_after(0);
    ++vol_time.sequence;
    vol_time.object = id;
    vol_time.offset = progress;
    vol_time.sync_kind = kind;
    vol_time.stage_start = start;
    vol_time.stage = op;
    atomic_store_explicit(&vol_active_object, id, memory_order_relaxed);
    atomic_store_explicit(&vol_active_stage, op, memory_order_relaxed);
    ++vol_time.sequence;
    long rc;
    if (kind == VOL_SYNC_INTERMEDIATE || kind == VOL_SYNC_FINAL)
        fl_volume_prepare_writeback(progress);
    if (kind == VOL_SYNC_INTERMEDIATE && fl_volume_writeback_window(id, progress, &rc)) {
        ++vol_time.ranges;
    } else {
        if (kind == VOL_SYNC_INTERMEDIATE)
            ++vol_time.fallbacks;
        rc = fl_volume_io(op, id, off, buf, len);
    }
    atomic_store_explicit(&vol_active_stage, 0, memory_order_relaxed);
    vol_time.stage = 0;
    uint64_t elapsed = zx_deadline_after(0) - start;
    vol_time.io[op >= 2 && op <= 4 ? op : 0] += elapsed;
#ifdef FL_CORE_LAUNCH
    if (op == 4 && (rc || elapsed >= 100000000)) {
        char line[224];
        snprintf(line, sizeof line,
                 "FL_VOL_SYNC tx=%u op=%u object=%llu offset=%llu sync=%s sync_ms=%llu rc=%ld\n",
                 vol_time.txid, vol_time.op, (unsigned long long)id, (unsigned long long)progress,
                 vol_sync_names[kind], (unsigned long long)elapsed / 1000000, rc);
        zx_debug_write(line, strlen(line));
    }
#endif
    return rc;
}

static long timed_io(unsigned op, uint64_t id, uint64_t off, void *buf, size_t len) {
    return timed_stage(op, id, off, buf, len, op == 4 ? VOL_SYNC_DIRECT : VOL_SYNC_NONE, off);
}

static int volume_file_expired(uint64_t sent, uint64_t now) {
    return sent && now >= sent && now - sent >= FL_VOLUME_FILE_TIMEOUT_NS;
}

static long timed_store_sync(uint64_t id, uint64_t pos, int final) {
    if (volume_file_expired(vol_time.sent, zx_deadline_after(0)))
        return -ETIMEDOUT;
    long rc = timed_stage(4, id, 0, NULL, 0, final ? VOL_SYNC_FINAL : VOL_SYNC_INTERMEDIATE, pos);
    if (!rc && volume_file_expired(vol_time.sent, zx_deadline_after(0)))
        return -ETIMEDOUT;
    return rc;
}

static zx_status_t timed_reply(zx_handle_t ch, uint32_t options, const void *buf, uint32_t len,
                               const zx_handle_t *handles, uint32_t count) {
    vol_time.stage = UINT32_MAX;
    vol_time.reply = zx_deadline_after(0);
    return zx_channel_write(ch, options, buf, len, handles, count);
}

static void volume_end(uint64_t start, uint64_t sent, int status) {
    uint64_t end = zx_deadline_after(0);
    vol_time.start = 0;
    if (!sent || sent > start)
        sent = start;
    if (end - sent < 100000000 && status == ZX_OK)
        return;
#if defined(FL_CORE_LAUNCH)
    char line[300];
    snprintf(line, sizeof line,
             "FL_VOL_RPC tx=%u op=%u sent_ns=%llu queue_ms=%llu service_ms=%llu write_ms=%llu read_ms=%llu sync_ms=%llu other_io_ms=%llu reply_ms=%llu transport=%d ranges=%u fallbacks=%u\n",
             vol_time.txid, vol_time.op, (unsigned long long)sent,
             (unsigned long long)(start - sent) / 1000000,
             (unsigned long long)(end - start) / 1000000,
             (unsigned long long)vol_time.io[2] / 1000000, (unsigned long long)vol_time.io[3] / 1000000,
             (unsigned long long)vol_time.io[4] / 1000000, (unsigned long long)vol_time.io[0] / 1000000,
             vol_time.reply ? (unsigned long long)(end - vol_time.reply) / 1000000 : 0, status,
             vol_time.ranges, vol_time.fallbacks);
    zx_debug_write(line, strlen(line));
#endif
}

#ifdef FL_CORE_LAUNCH
void fl_volume_check_stall(void) {
    uint64_t start = vol_time.start;
    if (!start)
        return;
    uint64_t now = zx_deadline_after(0);
    unsigned seq = vol_time.sequence;
    unsigned tx = vol_time.txid, op = vol_time.op, stage = vol_time.stage;
    uint64_t object = vol_time.object, offset = vol_time.offset, since = vol_time.stage_start;
    unsigned kind = vol_time.sync_kind;
    if (now < start + 1000000000 || (seq & 1) || seq != vol_time.sequence ||
        stage != vol_time.stage || start != vol_time.start)
        return;
    char line[256];
    snprintf(line, sizeof line,
             "FL_VOL_STALL tx=%u op=%u stage=%u service_ms=%llu object=%llu offset=%llu sync=%s stage_ms=%llu\n",
             tx, op, stage, (unsigned long long)(now - start) / 1000000,
             (unsigned long long)object, (unsigned long long)offset,
             vol_sync_names[stage == 4 ? kind : VOL_SYNC_NONE],
             stage && stage != UINT32_MAX && since && now >= since ?
                 (unsigned long long)(now - since) / 1000000 : 0);
    zx_debug_write(line, strlen(line));
    extern void fl_volume_trace_stall(unsigned tx);
    fl_volume_trace_stall(tx);
}
#endif
