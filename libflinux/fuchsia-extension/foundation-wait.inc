// SPDX-License-Identifier: GPL-2.0-only
// Collect module offsets under the VM gate and retain only copied values.
// Serial output can block for hundreds of milliseconds. Never emit it while
// holding the process gate or carrying pointers into the VMA table.
struct foundation_sample {
    unsigned seq, first, replies, n, op, timed;
    int rc;
    char frames[1024];
};
static int foundation_wait(struct foundation_sample *out, int tid,
                           const zx_restricted_state_t *state, unsigned seq) {
    static _Thread_local unsigned previous_seq, install_waits, waits, worker_waits;
    unsigned first = seq && previous_seq != seq;
    if (first) {
        previous_seq = seq;
        install_waits = 0;
    }
    out->first = first;
    out->seq = seq;
    out->n = 0;
    unsigned op = state->x[1] & ~(128u | 256u);
    if (op != 0 && op != 9)
        return first;
    unsigned replies = binder_install_replies();
    unsigned n = seq ? ++install_waits : replies ? ++worker_waits : ++waits;
    if (seq) {
        if (n > 8u && (n & (n - 1)) && n % 64u)
            return first;
    } else if ((replies || tid == pid) ? n > 2u && (n & (n - 1)) : n > 2)
        return first;
    out->n = n;
    out->op = op;
    out->timed = !!state->x[3];
    out->replies = replies;
    memset(out->frames, 0, sizeof out->frames);
    out->rc = collect_frames(tid, state, out->frames, sizeof out->frames);
    out->frames[sizeof out->frames - 1] = 0;
    return 1;
}
static void foundation_emit(int tid, struct foundation_sample *row) {
    unsigned seq = row->seq, replies, n = row->n;
    if (row->first)
        LOG("FL_INSTALL_THREAD pid=%d tid=%d seq=%u\n", pid, tid, seq);
    if (!n)
        return;
    replies = row->replies;
    if (replies)
        LOG("FL_INSTALL_WORKER pid=%d tid=%d n=%u replies=%u seq=%u\n", pid, tid, n, replies, seq);
    LOG("FL_FOUNDATION_WAIT pid=%d tid=%d n=%u op=%u timed=%u unwind=%d\n",
        pid, tid, n, row->op, row->timed, row->rc);
    char *frames = row->frames;
    unsigned remaining = seq || replies ? 14 : 7;
    for (char *item = frames, *end; remaining && (end = strchr(item, '\n')); item = end + 1) {
        *end = 0;
        if (strstr(item, " pc ")) {
            LOG("FL_FOUNDATION_FRAME pid=%d tid=%d n=%u %s\n", pid, tid, n, item);
            --remaining;
        }
    }
}
