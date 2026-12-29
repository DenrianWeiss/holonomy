// SPDX-License-Identifier: GPL-2.0-only
// BINDER_TYPE_FD only. Never put a supervisor handle or sender fd into a parcel.
// Bound each Zircon message, not the number of FDs in a Binder parcel.
// The validated offset table bounds the total number of descriptors.
#define FD_BATCH 8
#define BINDER_FD 0x66642a85u
struct fd_list {
    unsigned count;
#ifdef FL_BINDER_REMOTE_REFS
    unsigned ref_count, owner;
    uint32_t ref_local[FD_BATCH], *refs;
#endif
    uint64_t local[FD_BATCH], *offsets;
};
static void release_fd_list(struct fd_list *list) {
#ifdef FL_BINDER_REMOTE_REFS
    if (list->refs != list->ref_local)
        free(list->refs);
#endif
    if (list->offsets != list->local)
        free(list->offsets);
}
static int add_parcel_fd(struct fd_list *list, unsigned slots, uint64_t off) {
    if (list->count >= slots)
        return -EINVAL;
    if (!list->count) {
        list->offsets = slots <= FD_BATCH ? list->local : calloc(slots, sizeof *list->offsets);
        if (!list->offsets)
            return -ENOMEM;
    }
    list->offsets[list->count++] = off;
    return 0;
}
struct received {
    struct incoming_sender sender;
    struct import_lease *lease;
    zx_handle_t channel, target;
    unsigned installed, incoming, spawned, notices, completion;
    unsigned sa, client_pid, server_pid, create_user, valid_result;
    int status, delivery;
    size_t allocation; // offset + 1 until BINDER_WRITE_READ copyout
    int local_fds[FD_BATCH], *fds;
};
static void release_received(struct received *r) {
    release_lease(&r->lease);
    if (r->target)
        zx_handle_close(r->target);
    if (r->channel)
        zx_handle_close(r->channel);
    while (r->installed)
        binder_revoke_fd(r->fds[--r->installed]);
    if (r->fds != r->local_fds)
        free(r->fds);
}

#ifdef FL_BINDER_REMOTE_REFS
#include "transfer.inc"
#endif

static unsigned fd_handle_count(unsigned kind) {
    if (kind == FL_BUFFER_ROM)
        return 0;
    if (kind == FL_BUFFER_STREAM)
        return 3;
    return 2;
}
static int send_fd_batch(struct packet *p, const uint64_t *offsets, unsigned size, zx_handle_t tx) {
    zx_handle_t vmos[FD_BATCH * 3];
    unsigned count = 0;
    struct binder_fd_metadata meta[FD_BATCH] = {0};
    for (unsigned i = 0; i < size; ++i) {
        void *field = p->body + offsets[i] + offsetof(struct flat, object);
        int fd;
        memcpy(&fd, field, sizeof fd);
        int rc = binder_export_fd(fd, &meta[i], &vmos[count]);
        if (rc) {
            zx_handle_close_many(vmos, count);
            return rc;
        }
        count += fd_handle_count(meta[i].kind);
        memset(field, 0, sizeof(uint64_t));
    }
#if defined(TRACE) && defined(FL_CHILD)
    if (size == 3 && p->tx.code == 0x14) {
        static unsigned reports;
        if (++reports <= 24)
            TRACE("FL_WEB_FDS from=%u kinds=%u,%u,%u handles=%u\n", p->tx.pid,
                  meta[0].kind, meta[1].kind, meta[2].kind, count);
    }
#endif
    // zx_channel_write consumes supplied handles even on failure.
    return zx_channel_write(tx, 0, meta, size * sizeof *meta, vmos, count) ? -EIO : 0;
}
static int stage_fds(struct packet *p, const struct fd_list *list, zx_handle_t dst) {
#ifdef FL_BINDER_REMOTE_REFS
    if (!list->ref_count && !list->count)
#else
    if (!list->count)
#endif
        return 0;
    zx_handle_t tx, rx;
    if (zx_channel_create(0, &tx, &rx))
        return -ENOMEM;
    int rc = 0;
#ifdef FL_BINDER_REMOTE_REFS
    rc = send_ref_batches(list, tx);
#endif
    for (unsigned i = 0; !rc && i < list->count; i += FD_BATCH) {
        unsigned left = list->count - i;
        rc = send_fd_batch(p, list->offsets + i, left < FD_BATCH ? left : FD_BATCH, tx);
    }
    zx_handle_close(tx);
    if (rc) {
        zx_handle_close(rx);
        return rc;
    }
    return hub_stage_checked(dst, rx, &p->ticket);
}
static int receive_fd_batch(struct packet *p, const uint64_t *offsets, unsigned size,
                            struct received *r) {
    struct binder_fd_metadata meta[FD_BATCH];
    zx_handle_t vmos[FD_BATCH * 3];
    uint32_t bytes, n;
    if (!r->channel || zx_channel_read(r->channel, 0, meta, vmos, sizeof meta, FD_BATCH * 3,
                                       &bytes, &n))
        return -22;
    unsigned expected = 0;
    if (bytes == size * sizeof *meta) {
        for (unsigned i = 0; i < size; i++) {
            if (meta[i].kind < FL_BUFFER_DMA || meta[i].kind > FL_BUFFER_FILE ||
                meta[i].flags > 2) {
                zx_handle_close_many(vmos, n);
                return -22;
            }
            expected += fd_handle_count(meta[i].kind);
        }
    }
    if (bytes != size * sizeof *meta || n != expected) {
        zx_handle_close_many(vmos, n);
        return -22;
    }
    unsigned next = 0;
    for (unsigned i = 0; i < size; ++i) {
        int fd = binder_import_fd(&meta[i], vmos + next);
        if (fd < 0) {
            zx_handle_close_many(vmos + next, n - next);
            return fd;
        }
        next += fd_handle_count(meta[i].kind);
        r->fds[r->installed++] = fd;
        uint64_t converted = fd;
        memcpy(p->body + offsets[i] + offsetof(struct flat, object),
               &converted, sizeof converted);
    }
    return 0;
}

static int install_fds(struct packet *p, const struct fd_list *list, struct received *r) {
#ifdef FL_BINDER_REMOTE_REFS
    if (list->ref_count) {
        int rc = receive_ref_batches(list, r);
        if (rc || !list->count)
            return rc;
    }
#endif
    if (!list->count)
        return r->channel ? -EINVAL : 0;
    r->fds = list->count <= FD_BATCH ? r->local_fds : calloc(list->count, sizeof *r->fds);
    if (!r->fds)
        return -ENOMEM;
    for (unsigned i = 0; i < list->count; i += FD_BATCH) {
        unsigned left = list->count - i;
        int rc = receive_fd_batch(p, list->offsets + i, left < FD_BATCH ? left : FD_BATCH, r);
        if (rc)
            return rc; // release_received revokes all previous batches on unwind.
    }
    return 0;
}
