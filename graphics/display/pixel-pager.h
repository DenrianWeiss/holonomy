// SPDX-License-Identifier: MIT
#pragma once
#include <threads.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/port.h>

// One immutable, page-aligned frame per session. The provider pins its
// generation until close and must not read through the destination mapping.
// It writes the entire requested range at offset zero in the staging VMO.
typedef zx_status_t (*pixel_fetch_fn)(void *, uint64_t, size_t, zx_handle_t);
struct pixel_pager {
    zx_handle_t pager, port, frame, staging;
    thrd_t thread;
    pixel_fetch_fn fetch;
    void *source;
};
enum { PIXEL_CHUNK = 65536 };
static int pixel_service(void *arg) {
    struct pixel_pager *p = arg;
    for (;;) {
        zx_port_packet_t pkt;
        zx_status_t rc = zx_port_wait(p->port, ZX_TIME_INFINITE, &pkt);
        if (rc)
            return rc;
        if (pkt.type != ZX_PKT_TYPE_PAGE_REQUEST || pkt.key != 1)
            continue;
        if (pkt.page_request.command == ZX_PAGER_VMO_COMPLETE)
            return 0;
        if (pkt.page_request.command != ZX_PAGER_VMO_READ)
            continue;
        uint64_t off = pkt.page_request.offset, left = pkt.page_request.length;
        while (left) {
            size_t n = left > PIXEL_CHUNK ? PIXEL_CHUNK : left;
            rc = p->fetch(p->source, off, n, p->staging);
            if (!rc)
                rc = zx_pager_supply_pages(p->pager, p->frame, off, n, p->staging, 0);
            if (rc) {
                zx_pager_op_range(p->pager, ZX_PAGER_OP_FAIL, p->frame, off, left, ZX_ERR_IO);
                break;
            }
            off += n;
            left -= n;
        }
    }
}
static void pixel_release(struct pixel_pager *p) {
    if (p->frame) zx_handle_close(p->frame);
    if (p->staging) zx_handle_close(p->staging);
    if (p->pager) zx_handle_close(p->pager);
    if (p->port) zx_handle_close(p->port);
    *p = (struct pixel_pager){0};
}
static zx_status_t pixel_open(struct pixel_pager *p, uint64_t size, pixel_fetch_fn fetch,
                              void *source, zx_handle_t *reader) {
    if (!size || (size & 4095) || !fetch || !reader)
        return ZX_ERR_INVALID_ARGS;
    *p = (struct pixel_pager){.fetch=fetch, .source=source};
    *reader = ZX_HANDLE_INVALID;
    zx_status_t rc = zx_port_create(0, &p->port);
    if (!rc) rc = zx_pager_create(0, &p->pager);
    if (!rc) rc = zx_vmo_create(PIXEL_CHUNK, 0, &p->staging);
    if (!rc) rc = zx_pager_create_vmo(p->pager, 0, p->port, 1, size, &p->frame);
    if (!rc) rc = zx_handle_duplicate(p->frame, ZX_RIGHT_MAP | ZX_RIGHT_READ |
                                       ZX_RIGHT_DUPLICATE | ZX_RIGHT_TRANSFER, reader);
    if (!rc && thrd_create(&p->thread, pixel_service, p) != thrd_success) {
        zx_handle_close(*reader);
        *reader = ZX_HANDLE_INVALID;
        rc = ZX_ERR_NO_RESOURCES;
    }
    if (rc) pixel_release(p);
    return rc;
}
// Retire after consumers have dropped their leases and unmapped the frame.
static zx_status_t pixel_close(struct pixel_pager *p) {
    zx_status_t rc = zx_pager_detach_vmo(p->pager, p->frame);
    if (rc) return rc;
    int status;
    if (thrd_join(p->thread, &status) != thrd_success)
        return ZX_ERR_BAD_STATE;
    pixel_release(p);
    return status;
}
