// SPDX-License-Identifier: GPL-2.0-only
// The guest job and file workers have terminated. Do not short-circuit
// independent device resets on a filesystem error. Each driver retains
// responsibility for waiting for its own device before unpinning DMA.
static int stop_guest_resources(void) {
    int first = 0;
#ifdef FL_CORE_LAUNCH
    first = fl_volume_unmount();
    if (first)
        LOG("FL_STOP volume=%d\n", first);
    else
        LOG("FL_VOLUME unmounted\n");
#endif
#ifdef FL_VIRTGPU
    int port = 0;
#ifdef FL_TEE_PORT
    port = tee_port_stop();
#endif
    int pager = pager_stop();
    int gpu = fl_virtgpu_stop();
    if (port || pager || gpu) {
        LOG("FL_STOP tee=%d pager=%d gpu=%d\n", port, pager, gpu);
        if (!first)
            first = port ? port : pager ? pager : gpu;
    } else {
        LOG("FL_DMA_STOP disks and scanout unpinned\n");
    }
#endif
    return first;
}
