#include <errno.h>
#include <stdio.h>

// Extra native kthread workers share the borrowed file channel handle with
// launcher main thread (handles are process-wide and zx_channel_read/write are
// thread-safe; sharing one handle avoids duplicating rights we may not hold).
// Each worker exits cleanly before fl_volume_bulk_stop returns, and the caller
// closes the borrowed server handle only after fl_volume_bulk_stop returns.
enum { FL_VOLUME_EXTRA_WORKERS = 3 };
static zx_handle_t bulk_shared_server;
static zx_handle_t bulk_stop_evt[FL_VOLUME_EXTRA_WORKERS], bulk_done_evt[FL_VOLUME_EXTRA_WORKERS];
static unsigned bulk_workers_running;

static int bulk_worker_run(unsigned idx) {
    zx_handle_t ch = bulk_shared_server;
    zx_wait_item_t wait[2] = {
        {bulk_stop_evt[idx], ZX_USER_SIGNAL_0, 0},
        {ch, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED, 0}
    };
    for (;;) {
        wait[0].pending = wait[1].pending = 0;
        if (zx_object_wait_many(wait, 2, ZX_TIME_INFINITE))
            break;
        if (wait[0].pending & ZX_USER_SIGNAL_0)
            break;
        if (!(wait[1].pending & ZX_CHANNEL_READABLE)) {
            if (wait[1].pending & ZX_CHANNEL_PEER_CLOSED)
                break;
            continue;
        }
        int st = fl_volume_serve_one(ch);
        if (st == ZX_ERR_PEER_CLOSED || st == ZX_ERR_BAD_HANDLE)
            break;
    }
    fl_volume_finish_worker();
    zx_object_signal(bulk_done_evt[idx], 0, ZX_USER_SIGNAL_1);
    return 0;
}
static int bulk_w0(void *u) { (void)u; return bulk_worker_run(0); }
static int bulk_w1(void *u) { (void)u; return bulk_worker_run(1); }
static int bulk_w2(void *u) { (void)u; return bulk_worker_run(2); }

extern int fl_volume_kernel_thread(int (*entry)(void *));
void fl_volume_bulk_stop(void);

static void bulk_fail_log(unsigned step, unsigned idx, int rc) {
    char line[128];
    int n = snprintf(line, sizeof line, "FL_VOL_BULK start failed step=%u idx=%u rc=%d\n", step, idx, rc);
    if (n > 0)
        zx_debug_write(line, (size_t)n < sizeof line ? (size_t)n : sizeof line - 1);
}

int fl_volume_bulk_start(zx_handle_t server) {
    if (!server)
        return -EINVAL;
    if (bulk_workers_running)
        return 0;
    static int (*const entries[FL_VOLUME_EXTRA_WORKERS])(void *) = {bulk_w0, bulk_w1, bulk_w2};
    bulk_shared_server = server;
    for (unsigned i = 0; i < FL_VOLUME_EXTRA_WORKERS; ++i) {
        int rc = zx_event_create(0, &bulk_stop_evt[i]);
        if (rc) {
            bulk_fail_log(1, i, rc);
            fl_volume_bulk_stop();
            return rc;
        }
        rc = zx_event_create(0, &bulk_done_evt[i]);
        if (rc) {
            bulk_fail_log(2, i, rc);
            fl_volume_bulk_stop();
            return rc;
        }
        rc = fl_volume_kernel_thread(entries[i]);
        if (rc < 0) {
            bulk_fail_log(3, i, rc);
            fl_volume_bulk_stop();
            return rc;
        }
        bulk_workers_running = i + 1;
    }
    const char msg[] = "FL_VOL_BULK started workers=3\n";
    zx_debug_write(msg, sizeof msg - 1);
    return 0;
}

void fl_volume_bulk_stop(void) {
    for (unsigned i = 0; i < bulk_workers_running; ++i)
        if (bulk_stop_evt[i])
            zx_object_signal(bulk_stop_evt[i], 0, ZX_USER_SIGNAL_0);
    // In-flight filesystem calls may exceed ten seconds. Only a completed
    // worker has relinquished its borrowed channel. A partially initialized
    // slot owns events but has no thread to join.
    for (unsigned i = 0; i < FL_VOLUME_EXTRA_WORKERS; ++i) {
        if (i < bulk_workers_running)
            (void)zx_object_wait_one(bulk_done_evt[i], ZX_USER_SIGNAL_1, ZX_TIME_INFINITE, NULL);
        if (bulk_stop_evt[i]) {
            zx_handle_close(bulk_stop_evt[i]);
            bulk_stop_evt[i] = 0;
        }
        if (bulk_done_evt[i]) {
            zx_handle_close(bulk_done_evt[i]);
            bulk_done_evt[i] = 0;
        }
    }
    bulk_workers_running = 0;
    bulk_shared_server = 0;
}
