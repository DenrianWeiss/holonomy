// SPDX-License-Identifier: GPL-2.0-only
// Each trusted transport has one owner. Applications only see byte streams.
// Wire: LE32 monotonic id and LE32 size (OPEN, CLOSE, credit or payload).
// Credit counts bytes actually delivered to the consumer's socket.
enum { VMUX_MAX = 24, VMUX_CHUNK = 65536, VMUX_WINDOW = 524288 };
#define VMUX_CREDIT UINT32_C(0x80000000)
struct vmux_frame { uint32_t id, size; unsigned char data[VMUX_CHUNK]; };
struct vmux_client {
    zx_handle_t fd;
    uint32_t id, used, credit, start, end, eof;
    unsigned char *buffer;
};
struct vmux {
    zx_handle_t wire, registration;
    struct vmux_client clients[VMUX_MAX];
    struct vmux_frame rx, tx;
    unsigned received, sent, total, next;
};
static zx_handle_t vmux_register[FL_VTEST_SESSIONS];
static uint32_t vmux_sequence[FL_VTEST_SESSIONS];

static void vmux_drop(struct vmux_client *c) {
    if (c->fd) zx_handle_close(c->fd);
    free(c->buffer);
    *c = (struct vmux_client){0};
}

static void vmux_send(struct vmux *m, uint32_t id, uint32_t size) {
    m->tx.id = id;
    m->tx.size = size;
    m->sent = 0;
    m->total = 8 + (size < VMUX_CREDIT ? size : 0);
}

static int vmux_receive(struct vmux *m) {
    struct vmux_frame *f = &m->rx;
    unsigned need = 8;
    if (m->received >= 8) need += f->size;
    size_t n;
    int rc = zx_socket_read(m->wire, 0, (char *)f + m->received, need - m->received, &n);
    if (rc == ZX_ERR_SHOULD_WAIT) return 0;
    if (rc || !n) return -1;
    m->received += n;
    if (m->received < 8) return 1;
    if (f->size < VMUX_CREDIT && f->size > VMUX_CHUNK) return -1;
    if (f->size < VMUX_CREDIT && m->received < 8 + f->size) return 1;
    m->received = 0;
    for (unsigned i = 0; i < VMUX_MAX; ++i) {
        struct vmux_client *c = &m->clients[i];
        if (!c->fd || c->id != f->id) continue;
        if (!f->size) {
            // CLOSE is ordered after already received data. The user socket
            // may still be full when the final response arrives.
            if (c->start == c->end) vmux_drop(c);
            else c->eof = 1;
        } else if (c->eof) return -1;
        else if (f->size & VMUX_CREDIT) {
            unsigned amount = f->size - VMUX_CREDIT;
            if (amount > c->used) return -1;
            c->used -= amount;
        } else {
            if (c->end - c->start + f->size > VMUX_WINDOW) return -1;
            if (c->end + f->size > VMUX_WINDOW) {
                memmove(c->buffer, c->buffer + c->start, c->end - c->start);
                c->end -= c->start;
                c->start = 0;
            }
            memcpy(c->buffer + c->end, f->data, f->size);
            c->end += f->size;
        }
        break;
    }
    return 1;
}

static int vmux_worker(void *arg) {
    struct vmux *m = arg;
    for (;;) {
        int busy = vmux_receive(m);
        if (busy < 0) break;
        if (m->total) {
            size_t n;
            int rc = zx_socket_write(m->wire, 0, (char *)&m->tx + m->sent, m->total - m->sent, &n);
            if (!rc) {
                m->sent += n;
                if (m->sent == m->total) m->total = 0;
                busy = 1;
            } else if (rc != ZX_ERR_SHOULD_WAIT) break;
        }
        if (!m->total) {
            zx_handle_t fd;
            uint32_t id;
            if (!zx_channel_read(m->registration,0,&id,&fd,sizeof id,1,NULL,NULL)) {
                unsigned i = 0;
                while (i < VMUX_MAX && m->clients[i].fd) ++i;
                unsigned char *buffer = i < VMUX_MAX ? malloc(VMUX_WINDOW) : NULL;
                if (!buffer) zx_handle_close(fd);
                else {
                    m->clients[i] = (struct vmux_client){.fd=fd,.id=id,.buffer=buffer};
                    vmux_send(m,id,UINT32_MAX);
                }
                busy = 1;
            }
        }
        zx_wait_item_t wait[VMUX_MAX+2];
        unsigned count = 0, first = m->next;
        for (unsigned j = 0; j < VMUX_MAX; ++j) {
            unsigned i = (first+j)%VMUX_MAX;
            struct vmux_client *c = &m->clients[i];
            if (!c->fd) continue;
            size_t n;
            if (c->end > c->start) {
                int rc = zx_socket_write(c->fd,0,c->buffer+c->start,c->end-c->start,&n);
                if (!rc) {
                    c->credit += n;
                    c->start += n;
                    if (c->start == c->end) c->start = c->end = 0;
                    busy = 1;
                } else if (rc != ZX_ERR_SHOULD_WAIT && (c->eof || !m->total)) {
                    if (!c->eof) vmux_send(m,c->id,0);
                    vmux_drop(c);
                    busy = 1;
                    continue;
                }
            }
            if (c->eof) {
                if (c->start == c->end) vmux_drop(c);
                else wait[count++] = (zx_wait_item_t){c->fd,ZX_SOCKET_WRITABLE | ZX_SOCKET_PEER_CLOSED,0};
                continue;
            }
            if (!m->total) {
                if (c->credit) {
                    vmux_send(m,c->id,VMUX_CREDIT + c->credit);
                    c->credit = 0;
                } else if (c->used < VMUX_WINDOW) {
                    unsigned room = VMUX_WINDOW - c->used;
                    int rc = zx_socket_read(c->fd,0,m->tx.data,room < VMUX_CHUNK ? room : VMUX_CHUNK,&n);
                    if (!rc) {
                        vmux_send(m,c->id,n);
                        c->used += n;
                    } else if (rc != ZX_ERR_SHOULD_WAIT) {
                        vmux_send(m,c->id,0);
                        vmux_drop(c);
                    }
                } else {
                    // A failed client can disappear with the entire credit
                    // window in flight. Do not wait forever for its renderer.
                    zx_signals_t state = 0;
                    if (!zx_object_wait_one(c->fd,ZX_SOCKET_PEER_CLOSED,0,&state)) {
                        vmux_send(m,c->id,0);
                        vmux_drop(c);
                    }
                }
                if (m->total) {
                    busy = 1;
                    m->next = (i+1)%VMUX_MAX;
                }
            }
            zx_signals_t signals = c->end > c->start ? ZX_SOCKET_WRITABLE : 0;
            if (!m->total) signals |= ZX_SOCKET_PEER_CLOSED |
                (c->used < VMUX_WINDOW ? ZX_SOCKET_READABLE : 0);
            if (signals && c->fd) wait[count++] = (zx_wait_item_t){c->fd,signals,0};
        }
        if (busy) continue;
        if (!m->total) wait[count++] = (zx_wait_item_t){m->registration,ZX_CHANNEL_READABLE,0};
        wait[count++] = (zx_wait_item_t){m->wire,ZX_SOCKET_PEER_CLOSED | ZX_SOCKET_READABLE |
                                          (m->total ? ZX_SOCKET_WRITABLE : 0),0};
        if (zx_object_wait_many(wait,count,ZX_TIME_INFINITE)) break;
    }
    for (unsigned i = 0; i < VMUX_MAX; ++i) vmux_drop(m->clients+i);
    zx_handle_close(m->registration);
    zx_handle_close(m->wire);
    free(m);
    return 0;
}

// Called only on the registry thread. Never block the registry on GPU I/O.
static zx_handle_t vmux_connect(unsigned slot, unsigned *session) {
    if (slot >= FL_VTEST_SESSIONS || !fl_renderer_session(slot,vmux_sequence[slot]+1)) return 0;
    if (!vmux_register[slot]) {
        zx_handle_t wire = atomic_load(&vtest_stream[slot]);
        zx_signals_t signals;
        if (!wire || zx_object_wait_one(wire,ZX_USER_SIGNAL_0,0,&signals)) return 0;
        struct vmux *m = calloc(1,sizeof *m);
        if (!m) return 0;
        m->wire = wire;
        thrd_t th;
        if (zx_channel_create(0,&m->registration,&vmux_register[slot]) ||
            thrd_create(&th,vmux_worker,m) != thrd_success) {
            if (m->registration) zx_handle_close(m->registration);
            if (vmux_register[slot]) zx_handle_close(vmux_register[slot]);
            vmux_register[slot] = 0;
            free(m);
            return 0;
        }
        atomic_store(&vtest_stream[slot],0);
        thrd_detach(th);
    }
    zx_handle_t fd, peer;
    if (zx_socket_create(0,&fd,&peer)) return 0;
    uint32_t id = ++vmux_sequence[slot];
    if (zx_channel_write(vmux_register[slot],0,&id,sizeof id,&peer,1)) {
        zx_handle_close(fd);
        return 0;
    }
    *session = fl_renderer_session(slot,id);
    return fd;
}
