// SPDX-License-Identifier: GPL-2.0-only
#include "functionfs-wire.h"
#include "functionfs-descriptors.h"
// Each open description owns an eventpair lease. A crashed supervisor or a
// dup'ed FD does not strand the function. Reap closed leases at each operation.
struct ffs_lease { zx_handle_t peer; unsigned ep; };
struct ffs_instance {
    struct ffs_info info;
    struct ffs_profile profile;
    struct ffs_lease leases[32];
    unsigned mounted, stage, pending, connection;
    struct ffs_event event;
};
static struct ffs_instance ffs_functions[2];
static unsigned ffs_links[8], ffs_bound;
static once_flag ffs_once = ONCE_FLAG_INIT;
static mtx_t ffs_mutex;
static int ffs_init_result;
static void ffs_init(void) { ffs_init_result = mtx_init(&ffs_mutex, mtx_plain); }
static int ffs_lock(void) {
    call_once(&ffs_once, ffs_init);
    return ffs_init_result == thrd_success && mtx_lock(&ffs_mutex) == thrd_success;
}
static void ffs_wake(struct ffs_instance *s) {
    for (unsigned i = 0; i < 32; ++i) {
        struct ffs_lease *l = &s->leases[i];
        if (!l->peer)
            continue;
        zx_signals_t set = l->ep == FFS_ZERO ?
            (s->stage < 2 ? ZX_USER_SIGNAL_1 : s->pending ? ZX_USER_SIGNAL_0 : 0) :
            (s->info.enabled ? ZX_USER_SIGNAL_0 : ZX_USER_SIGNAL_2);
        zx_object_signal_peer(l->peer, (ZX_USER_SIGNAL_0 | ZX_USER_SIGNAL_1 | ZX_USER_SIGNAL_2) & ~set, set);
    }
}
// f_fs.c __ffs_event_add purges older bind/enable/disable states. There
// are no SETUP packets or suspend events on a raw virtio bulk transport.
static void ffs_publish(struct ffs_instance *s, unsigned event) {
    s->pending = 1;
    s->event.type = event;
    ffs_wake(s);
}
static void ffs_enable(struct ffs_instance *s, int online) {
    s->connection = !!online;
    unsigned enabled = s->info.bound && s->info.ready && online;
    if (enabled != s->info.enabled) {
        s->info.enabled = enabled;
        ffs_publish(s, enabled ? FFS_ENABLE : FFS_DISABLE);
    }
}
static void fl_ffs_connection(unsigned which, int online) {
    if (which > 1 || fl_board_functionfs || !ffs_lock())
        return;
    ffs_enable(&ffs_functions[which], online);
    mtx_unlock(&ffs_mutex);
}
static void ffs_unbind(void) {
    for (unsigned i = 0; i < 2; ++i) {
        struct ffs_instance *s = &ffs_functions[i];
        if (s->info.bound) {
            s->info.enabled = s->info.bound = 0;
            ffs_publish(s, FFS_UNBIND);
        }
    }
    ffs_bound = 0;
}
static unsigned ffs_reap(struct ffs_instance *s) {
    unsigned live = 0, removed = 0;
    for (unsigned i = 0; i < 32; ++i) {
        struct ffs_lease *l = &s->leases[i];
        if (!l->peer)
            continue;
        if (zx_object_wait_one(l->peer, ZX_EVENTPAIR_PEER_CLOSED, 0, NULL) == ZX_ERR_TIMED_OUT) {
            live++;
            continue;
        }
        zx_handle_close(l->peer);
        l->peer = 0;
        ++removed;
    }
    if (!live && removed && !s->info.opts.no_disconnect) {
        if (s->info.bound)
            ffs_unbind();
        s->stage = s->pending = s->info.ready = 0;
        memset(&s->profile, 0, sizeof s->profile);
        memset(s->info.desc, 0, sizeof s->info.desc);
    }
    return live;
}
static int ffs_udc_write(struct fl_usb_op *q) {
    unsigned len = q->len;
    if (len && q->bytes[len-1] == '\n')
        --len;
    if (!len || (len == 4 && !memcmp(q->bytes, "none", 4))) {
        if (!ffs_bound)
            return -ENODEV;
        ffs_unbind();
        return 0;
    }
    static const char name[] = "ea100000.hiusbc";
    if (len != sizeof name - 1 || memcmp(q->bytes, name, len))
        return -ENODEV;
    if (ffs_bound)
        return -EBUSY;
    unsigned n = 0;
    for (unsigned i = 0; i < 8; ++i) {
        if (!ffs_links[i])
            continue;
        unsigned which = ffs_links[i] - 1;
        if (!fl_gadget_stream(which))
            return -ENODEV;
        if (!ffs_functions[which].info.ready)
            return -ENXIO;
        ++n;
    }
    if (!n)
        return -EINVAL;
    n = 0;
    for (unsigned i = 0; i < 8; ++i) {
        if (!ffs_links[i])
            continue;
        unsigned which = ffs_links[i] - 1;
        struct ffs_instance *s = &ffs_functions[which];
        s->info.interface_id = n++;
        s->info.bound = 1;
        ffs_publish(s, FFS_BIND);
        ffs_enable(s, fl_gadget_connected(which));
    }
    ffs_bound = 1;
    return 0;
}
static int ffs_op(struct fl_usb_op *q, zx_handle_t *send) {
    unsigned which = q->node / FFS_STRIDE, ep = q->node % FFS_STRIDE;
    unsigned live[2];
    for (unsigned i = 0; i < 2; ++i)
        live[i] = ffs_reap(&ffs_functions[i]);
    switch (q->action) {
    case FFS_LINK:
        if (ffs_bound || ffs_links[q->node])
            return ffs_bound ? -EBUSY : -EEXIST;
        if (q->offset > 1 || !ffs_functions[q->offset].mounted)
            return -ENOENT;
        for (unsigned i = 0; i < 8; ++i)
            if (ffs_links[i] == q->offset + 1)
                return -EBUSY;
        ffs_links[q->node] = (unsigned)q->offset + 1;
        return 0;
    case FFS_READLINK:
    case FFS_UNLINK:
        if (!ffs_links[q->node])
            return -ENOENT;
        q->offset = ffs_links[q->node] - 1;
        if (q->action == FFS_UNLINK) {
            if (ffs_bound)
                ffs_unbind();
            ffs_links[q->node] = 0;
        }
        return 0;
    case FFS_UDC_SET:
        return ffs_udc_write(q);
    case FFS_UDC_GET: {
        const char *name = ffs_bound ? "ea100000.hiusbc\n" : "\n";
        q->len = (unsigned)strlen(name);
        memcpy(q->bytes, name, q->len);
        return 0;
    }
    }
    if (which >= 2)
        return -EINVAL;
    struct ffs_instance *s = &ffs_functions[which];
    if (q->action == FFS_MOUNT) {
        if (s->mounted)
            return -EBUSY;
        if (ep || q->len != sizeof s->info.opts)
            return -EINVAL;
        memcpy(&s->info.opts, q->bytes, sizeof s->info.opts);
        s->mounted = 1;
        return 0;
    }
    if (!s->mounted || (ep > FFS_ZERO && !s->info.ready))
        return -ENOENT;
    if (q->action == FFS_UNMOUNT) {
        if (ep || live[which])
            return -EBUSY;
        if (s->info.bound)
            ffs_unbind();
        memset(s, 0, sizeof *s);
        return 0;
    }
    if (q->action == FFS_OPEN && ep != FFS_ROOT) {
        unsigned i = 0;
        while (i < 32 && s->leases[i].peer)
            ++i;
        if (i == 32)
            return -ENFILE;
        if (zx_eventpair_create(0, &s->leases[i].peer, send))
            return -ENOMEM;
        s->leases[i].ep = ep;
        ffs_wake(s);
    }
    if (q->action == FFS_INFO || q->action == FFS_QUERY || q->action == FFS_OPEN ||
        q->action == FFS_STREAM) {
        if (q->action == FFS_STREAM) {
            if (ep <= FFS_ZERO)
                return -EINVAL;
            ffs_enable(s, fl_gadget_connected(which));
            if (!s->info.enabled)
                return -EAGAIN;
            if (zx_handle_duplicate(fl_gadget_stream(which), ZX_RIGHT_SAME_RIGHTS, send))
                return -EIO;
        }
        memcpy(q->bytes, &s->info, sizeof s->info);
        q->len = sizeof s->info;
        return 0;
    }
    if (ep != FFS_ZERO)
        return -EINVAL;
    if (q->action == FFS_CONTROL) {
        if (s->stage == 2)
            return -77; // EBADFD
        int rc = !s->stage ? ffs_parse_descriptors(q->bytes, q->len, &s->profile) :
                            ffs_parse_strings(q->bytes, q->len, s->profile.strings);
        if (rc)
            return rc;
        if (++s->stage == 2) {
            s->info.ready = 1;
            memcpy(s->info.desc, s->profile.ep, sizeof s->info.desc);
        }
        ffs_wake(s);
        return 0;
    }
    if (q->action == FFS_EVENTS) {
        if (s->stage != 2)
            return -77;
        if (!s->pending)
            return -EAGAIN;
        memcpy(q->bytes, &s->event, sizeof s->event);
        q->len = sizeof s->event;
        s->pending = 0;
        ffs_wake(s);
        return 0;
    }
    return -EINVAL;
}
static int ffs_dispatch(const struct peer_info *p, struct fl_usb_op *q, zx_handle_t *send) {
    if (!p->ids[0] || p->domain[127] || q->action >= FFS_LAST || q->len > sizeof q->bytes ||
        q->node > FFS_UDC || (q->node == FFS_UDC && q->action != FFS_UDC_SET && q->action != FFS_UDC_GET))
        return -EINVAL;
    int init = !p->ids[1] && (!strcmp(p->domain, "u:r:init:s0") ||
                              !strcmp(p->domain, "u:r:chipset_init:s0") || !*p->domain);
    int driver = !p->ids[1] || p->ids[1] == 3023;
    driver = driver && !strcmp(p->domain, "u:r:usb_host:s0");
    int daemon = (p->ids[1] == 2000 || !p->ids[1]) &&
                 !strcmp(p->domain, q->node / FFS_STRIDE ? "u:r:hdcd:s0" : "u:r:adbd:s0");
    int control = q->action == FFS_MOUNT || q->action == FFS_UNMOUNT || q->action == FFS_LINK ||
                  q->action == FFS_UNLINK || q->action == FFS_UDC_SET;
    if (!init && !driver && (control || (!daemon && q->action != FFS_INFO)))
        return -EACCES;
    if (fl_board_functionfs)
        return fl_board_functionfs(p->ids, p->domain, q, send);
    if (!ffs_lock())
        return -ENOMEM;
    int rc = ffs_op(q, send);
    mtx_unlock(&ffs_mutex);
    return rc;
}
int hub_ffs(struct fl_usb_op *q, zx_handle_t *out) {
    if (!q || !registry || q->action < FFS_MOUNT || q->action >= FFS_LAST)
        return -EINVAL;
    if (out)
        *out = 0;
    struct usb_message msg = {.req = {.bind = USB_REQUEST}, .op = *q};
    struct peer_info *p = &msg.req.peer;
    guest_ids(&p->ids[0], &p->ids[1], &p->ids[2]);
    if (strlen(guest_domain()) >= sizeof p->domain)
        return -EACCES;
    strcpy(p->domain, guest_domain());
    struct usb_response reply;
    unsigned bytes = 0, handles = 0;
    zx_handle_t received = 0;
    zx_channel_call_args_t call = {.wr_bytes = &msg, .wr_num_bytes = sizeof msg,
        .rd_bytes = &reply, .rd_num_bytes = sizeof reply, .rd_handles = &received, .rd_num_handles = 1};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &call, &bytes, &handles);
    if (rc || bytes != sizeof reply || reply.op.action != q->action || reply.op.node != q->node ||
        reply.op.len > sizeof q->bytes || (!reply.result && !!out != !!handles)) {
        if (received)
            zx_handle_close(received);
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    }
    if (reply.result) {
        if (received)
            zx_handle_close(received);
        return reply.result;
    }
    *q = reply.op;
    if (out)
        *out = received;
    return 0;
}
