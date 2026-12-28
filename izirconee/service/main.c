// SPDX-License-Identifier: GPL-2.0-only
#include "service.h"
#include <zircon/process.h>
#include <zircon/processargs.h>
#include <zircon/syscalls.h>
int main(void) {
    zx_handle_t ch = zx_take_startup_handle(PA_USER0);
    zx_handle_t cfg = zx_take_startup_handle(PA_USER1);
    struct config c;
    if (!ch || !cfg || zx_vmo_read(cfg, &c, 0, sizeof c) || c.provision > 1 || !c.roles ||
        (c.roles & ~254u))
        return 1;
    zx_handle_close(cfg);
    if (iz_start(&c))
        return 2;
    int rc = iz_serve(ch, c.roles);
    return iz_stop() || rc;
}
