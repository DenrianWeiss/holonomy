// SPDX-License-Identifier: GPL-2.0-only
#include "../../izirconee/include/iz.h"
#include "../../izirconee/include/volume.h"
#include <errno.h>
static zx_handle_t iz_kernel;
extern int iz_spawn(zx_handle_t, zx_handle_t, zx_handle_t *, zx_handle_t);
extern int fl_iz_volume_init(void);
extern int fl_iz_volume_close(void);
extern int fl_iz_volume_io(unsigned, uint64_t, void *, size_t);
extern int fl_volume_kernel_thread(int (*)(void *));
static zx_handle_t iz_proc, iz_disk, iz_done, iz_vmo;
static int iz_disk_worker(void *arg) {
    (void)arg;
    static unsigned char data[IZ_WINDOW];
    unsigned count = 0;
    for (;;) {
        if (zx_object_wait_one(iz_disk, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED,
                               ZX_TIME_INFINITE, NULL))
            break;
        struct iz_io m;
        unsigned bytes, nh;
        if (zx_channel_read(iz_disk, 0, &m, NULL, sizeof m, 0, &bytes, &nh) || bytes != sizeof m ||
            m.reserved || m.size > sizeof data)
            break;
        int rc = 0;
        if (m.op == 1)
            rc = zx_vmo_read(iz_vmo, data, 0, m.size);
        if (!rc)
            rc = fl_iz_volume_io(m.op, m.offset, data, m.size);
        if (!rc && !m.op)
            rc = zx_vmo_write(iz_vmo, data, 0, m.size);
        struct iz_ack ack = {m.txid, rc};
        if (rc || ((m.op == 2) && ++count <= 5))
            LOG("FL_IZ_IO op=%u size=%u rc=%d flush=%u\n", m.op, m.size, rc, count);
        if (zx_channel_write(iz_disk, 0, &ack, sizeof ack, NULL, 0))
            break;
    }
    zx_handle_close(iz_disk);
    zx_handle_close(iz_vmo);
    zx_object_signal(iz_done, 0, ZX_USER_SIGNAL_0);
    return 0;
}
static int iz_launch(zx_handle_t vdso, zx_handle_t *broker) {
    zx_handle_t remote, store, shared;
    zx_time_t t = zx_clock_get_monotonic();
    TRY(fl_iz_volume_init());
    TRY(zx_channel_create(0, broker, &remote));
    TRY(zx_channel_create(0, &iz_disk, &store));
    TRY(zx_event_create(0, &iz_done));
    TRY(zx_vmo_create(IZ_WINDOW, 0, &iz_vmo));
    TRY(zx_handle_duplicate(iz_vmo, ZX_RIGHT_READ | ZX_RIGHT_WRITE | ZX_RIGHT_TRANSFER, &shared));
    unsigned size = IZ_WINDOW;
    TRY(zx_channel_write(iz_disk, 0, &size, sizeof size, &shared, 1));
    int worker = fl_volume_kernel_thread(iz_disk_worker);
    if (worker < 0)
        return worker;
    TRY(iz_spawn(remote, store, &iz_proc, vdso));
    TRY(zx_object_wait_one(*broker, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED,
                           zx_deadline_after(30000000000LL), NULL));
    int ready;
    unsigned n, h;
    TRY(zx_channel_read(*broker, 0, &ready, NULL, sizeof ready, 0, &n, &h));
    if (n != sizeof ready)
        return -EINVAL;
    LOG("FL_IZ_START rc=%d dt_ms=%ld backend=ram0-ext4 chunk=%u\n", ready,
        (long)((zx_clock_get_monotonic() - t) / 1000000), size);
    if (ready)
        return ready;
    // Kernel clients have only the commercial TA role. No FBEX, registration
    // or userspace service capabilities are shared with the kernel.
    unsigned role = 64;
    zx_handle_t endpoint;
    TRY(zx_channel_create(0, &iz_kernel, &endpoint));
    TRY(zx_channel_write(*broker, 0, &role, sizeof role, &endpoint, 1));
    TRY(iz_bind(iz_kernel));
    TEEC_Context ctx;
    TEEC_Result result = TEEK_InitializeContext(NULL, &ctx);
    LOG("FL_IZ_KERNEL init=%x\n", result);
    if (result)
        return -EIO;
    TEEK_FinalizeContext(&ctx);
    return 0;
}
static int iz_shutdown(void) {
    iz_disconnect();
    int rc =
        zx_object_wait_one(iz_proc, ZX_PROCESS_TERMINATED, zx_deadline_after(10000000000LL), NULL);
    if (rc)
        zx_task_kill(iz_proc);
    zx_info_process_t info;
    if (!rc)
        rc = zx_object_get_info(iz_proc, ZX_INFO_PROCESS, &info, sizeof info, NULL, NULL);
    if (!rc && info.return_code)
        rc = -EIO;
    int done = zx_object_wait_one(iz_done, ZX_USER_SIGNAL_0, zx_deadline_after(5000000000LL), NULL);
    if (done)
        return done;
    zx_handle_close(iz_proc);
    zx_handle_close(iz_done);
    int close_rc = fl_iz_volume_close();
    LOG("FL_IZ_STOP service=%d volume=%d\n", rc, close_rc);
    return rc ? rc : close_rc;
}
