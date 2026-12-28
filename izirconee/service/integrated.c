// SPDX-License-Identifier: GPL-2.0-only
#include "service.h"
#include "volume.h"
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <zircon/process.h>
#include <zircon/processargs.h>
#include <zircon/syscalls.h>
static zx_handle_t disk_ch, window;
static int transfer(unsigned op, uint64_t off, void *ptr, size_t size) {
    if (size > IZ_WINDOW || off > IZ_CAPACITY || size > IZ_CAPACITY - off)
        return -EINVAL;
    if (op == 1 && zx_vmo_write(window, ptr, 0, size))
        return -EIO;
    struct iz_io req = {0, op, off, size, 0};
    struct iz_ack reply;
    uint32_t bytes, nh;
    zx_channel_call_args_t args = {.wr_bytes = &req,
                                   .wr_num_bytes = sizeof req,
                                   .rd_bytes = &reply,
                                   .rd_num_bytes = sizeof reply};
    if (zx_channel_call(disk_ch, 0, zx_deadline_after(30000000000LL), &args, &bytes, &nh) ||
        bytes != sizeof reply) {
        zx_handle_close(disk_ch);
        disk_ch = 0;
        return -EIO;
    }
    if (!reply.rc && !op && zx_vmo_read(window, ptr, 0, size))
        return -EIO;
    return reply.rc;
}
static int read_disk(void *ctx, uint64_t off, void *ptr, size_t size) {
    (void)ctx;
    return transfer(0, off, ptr, size);
}
static int write_disk(void *ctx, uint64_t off, const void *ptr, size_t size) {
    (void)ctx;
    return transfer(1, off, (void *)ptr, size);
}
static int flush(void *ctx) {
    (void)ctx;
    return transfer(2, 0, NULL, 0);
}
int iz_disk_start(struct tee_block *out) {
    *out = (struct tee_block){NULL, IZ_CAPACITY, read_disk, write_disk, flush};
    return 0;
}
int iz_disk_stop(void) {
    zx_handle_close(window);
    return zx_handle_close(disk_ch);
}
struct connection {
    zx_handle_t ch;
    unsigned roles;
};
static atomic_uint live;
static void *serve(void *arg) {
    struct connection *c = arg;
    iz_serve(c->ch, c->roles);
    free(c);
    atomic_fetch_sub(&live, 1);
    return NULL;
}
static int receive(zx_handle_t ch, unsigned *word, zx_handle_t *handle) {
    unsigned bytes, nh;
    if (zx_object_wait_one(ch, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED, ZX_TIME_INFINITE,
                           NULL))
        return -1;
    int rc = zx_channel_read(ch, 0, word, handle, sizeof *word, 1, &bytes, &nh);
    if (rc)
        return rc;
    if (nh != 1 || bytes != sizeof *word) {
        if (nh)
            zx_handle_close(*handle);
        return -1;
    }
    return 0;
}
int main(void) {
    zx_handle_t broker = zx_take_startup_handle(PA_USER0);
    disk_ch = zx_take_startup_handle(PA_USER1);
    unsigned size;
    if (receive(disk_ch, &size, &window) || size != IZ_WINDOW)
        return 1;
    struct config cfg = {.provision = 1};
    zx_cprng_draw(cfg.key, sizeof cfg.key);
    int rc = iz_start(&cfg);
    if (zx_channel_write(broker, 0, &rc, sizeof rc, NULL, 0) || rc)
        return 2;
    for (;;) {
        struct connection c;
        rc = receive(broker, &c.roles, &c.ch);
        if (rc)
            break;
        if (!c.roles || (c.roles & ~510u) || atomic_load(&live) >= 128) {
            zx_handle_close(c.ch);
            continue;
        }
        struct connection *peer = malloc(sizeof *peer);
        if (!peer) {
            zx_handle_close(c.ch);
            continue;
        }
        *peer = c;
        pthread_t worker;
        atomic_fetch_add(&live, 1);
        if (pthread_create(&worker, NULL, serve, peer)) {
            atomic_fetch_sub(&live, 1);
            free(peer);
            zx_handle_close(c.ch);
        } else
            pthread_detach(worker);
    }
    while (atomic_load(&live))
        zx_nanosleep(zx_deadline_after(1000000));
    return iz_stop() || rc != ZX_ERR_PEER_CLOSED;
}
