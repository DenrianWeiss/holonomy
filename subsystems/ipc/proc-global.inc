// SPDX-License-Identifier: GPL-2.0-only
#include "../fuchsia-extension/proc-global.h"
#include "../fuchsia-extension/proc-ext-state.h"
enum { HUB_PROC = -48, HUB_PROC_SET = -51, HUB_PROC_EXT_READ = -60, HUB_PROC_EXT_WRITE = -61,
       HUB_QUOTACTL = -63 };
// One UTS namespace per guest. Keep native defaults until init changes them.
static struct { int set; char name[65]; } guest_uts[2];
#ifdef FL_CORE_IMAGES
static void proc_uts_overlay(struct fl_utsname *uts) {
    mtx_lock(&gate);
    if (guest_uts[0].set)
        memcpy(uts->nodename, guest_uts[0].name, 65);
    if (guest_uts[1].set)
        memcpy(uts->domainname, guest_uts[1].name, 65);
    mtx_unlock(&gate);
}
#endif
struct proc_page { unsigned txid; int size; char text[FL_PROC_PAGE]; };
static void reply_global_proc(zx_handle_t ch, const struct request *r) {
    struct proc_page p = {.txid = r->txid, .size = -ENODEV};
    unsigned id = (unsigned)r->ticket;
    uint64_t off = r->ticket >> 32;
    int slot = id == FL_P_HOSTNAME ? 0 : id == FL_P_DOMAINNAME ? 1 : -1;
    if (r->bind == HUB_QUOTACTL) {
#ifdef FL_CORE_IMAGES
        if (!volume_channel) {
            p.size = -ENODEV;
        } else if (r->ticket > UINT32_MAX) {
            p.size = -EINVAL;
        } else {
            unsigned char qbuf[sizeof(struct fl_quotactl_msg)];
            memcpy(qbuf, r->path, sizeof qbuf);
            long n = volume_op(FL_VOLUME_QUOTACTL, 0, 0, qbuf, sizeof qbuf);
            if (n > (long)sizeof p.text || n < -4095)
                n = -EIO;
            if (n > 0)
                memcpy(p.text, qbuf, (size_t)n);
            p.size = (int)n;
        }
#endif
    } else if (r->bind == HUB_PROC_SET) {
        p.size = -EACCES;
        if (slot < 0 || off || !memchr(r->path, 0, 65))
            p.size = -EINVAL;
        else if (r->peer.ids[0] == 1 && !r->peer.ids[1] && !r->peer.domain[127] &&
                 (!*r->peer.domain || !strcmp(r->peer.domain, "u:r:init:s0"))) {
            mtx_lock(&gate);
            memset(guest_uts[slot].name, 0, 65);
            strcpy(guest_uts[slot].name, r->path);
            guest_uts[slot].set = 1;
            mtx_unlock(&gate);
            p.size = 0;
        }
    } else if (r->bind == HUB_PROC_EXT_READ) {
        p.size = -EINVAL;
        if (id && id <= PE_N_COUNT && off <= 16u * 1024 * 1024) {
            p.size = -ENODEV;
#ifdef FL_CORE_IMAGES
            if (volume_channel)
                p.size = volume_op(FL_VOLUME_PROC_READ, id, off, p.text, sizeof p.text);
#endif
        }
    } else if (r->bind == HUB_PROC_EXT_WRITE) {
        size_t len = strnlen(r->path, sizeof r->path);
        p.size = -EINVAL;
        if (id && id <= PE_N_COUNT && len && len < sizeof r->path) {
            if (r->peer.ids[1])
                p.size = -EACCES;
#ifdef FL_CORE_IMAGES
            else if (volume_channel)
                p.size = volume_op(FL_VOLUME_PROC_WRITE, id, 0, (void *)r->path, len);
#endif
            else
                p.size = -ENODEV;
        }
    } else if (slot >= 0) {
        mtx_lock(&gate);
        int set = guest_uts[slot].set;
        if (set) {
            int n = snprintf(p.text, sizeof p.text, "%s\n", guest_uts[slot].name);
            p.size = off >= (unsigned)n ? 0 : n - (int)off;
            if (p.size && off)
                memmove(p.text, p.text + off, p.size);
        }
        mtx_unlock(&gate);
#ifdef FL_CORE_IMAGES
        if (!set && volume_channel)
            p.size = volume_op(FL_VOLUME_PROC, id, off, p.text, sizeof p.text);
#endif
    } else if (!id || id >= FL_P_COUNT || off > 1024 * 1024)
        p.size = -EINVAL;
#ifdef FL_CORE_IMAGES
    else if (volume_channel)
        p.size = volume_op(FL_VOLUME_PROC, id, off, p.text, sizeof p.text);
#endif
    if (p.size > (int)sizeof p.text)
        p.size = -EIO;
    zx_channel_write(ch, 0, &p, offsetof(struct proc_page, text) + (p.size > 0 ? p.size : 0), NULL, 0);
}
static int proc_request(unsigned id, unsigned off, char *text, int write) {
    if (!registry || !text || !id || id >= FL_P_COUNT)
        return -EINVAL;
    struct request r = {.bind = HUB_PROC, .ticket = ((uint64_t)off << 32) | id};
    if (write) {
        if (strlen(text) > 64 || strlen(guest_domain()) >= sizeof r.peer.domain)
            return -EINVAL;
        r.bind = HUB_PROC_SET;
        guest_ids(&r.peer.ids[0], &r.peer.ids[1], &r.peer.ids[2]);
        strcpy(r.peer.domain, guest_domain());
        strcpy(r.path, text);
    }
    struct proc_page p;
    unsigned bytes, handles;
    zx_channel_call_args_t args = {.wr_bytes = &r, .wr_num_bytes = sizeof r,
                                   .rd_bytes = &p, .rd_num_bytes = sizeof p};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &args, &bytes, &handles);
    if (rc || handles || bytes < offsetof(struct proc_page, text) || p.size < -4095 ||
        p.size > (int)sizeof p.text || bytes != offsetof(struct proc_page, text) + (p.size > 0 ? p.size : 0))
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (write && p.size > 0)
        return -EIO;
    if (p.size > 0)
        memcpy(text, p.text, p.size);
    return p.size;
}
int hub_proc_read(unsigned id, unsigned off, char *text) {
    return proc_request(id, off, text, 0);
}
int hub_proc_ext_read(unsigned id, unsigned off, char *text) {
    if (!registry || !text || !id || id > PE_N_COUNT || off > 16u * 1024 * 1024)
        return -EINVAL;
    struct request r = {.bind = HUB_PROC_EXT_READ, .ticket = ((uint64_t)off << 32) | id};
    struct proc_page p;
    unsigned bytes, handles;
    zx_channel_call_args_t args = {.wr_bytes = &r, .wr_num_bytes = sizeof r,
                                   .rd_bytes = &p, .rd_num_bytes = sizeof p};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &args, &bytes, &handles);
    if (rc || handles || bytes < offsetof(struct proc_page, text) ||
        p.size < -4095 || p.size > (int)sizeof p.text ||
        bytes != offsetof(struct proc_page, text) + (unsigned)(p.size > 0 ? p.size : 0))
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (p.size > 0)
        memcpy(text, p.text, (size_t)p.size);
    return p.size;
}
int hub_proc_ext_write(unsigned id, const char *text, unsigned len) {
    if (!registry || !text || !id || id > PE_N_COUNT || !len || len > 500)
        return -EINVAL;
    struct request r = {.bind = HUB_PROC_EXT_WRITE, .ticket = id};
    memcpy(r.path, text, len);
    r.path[len] = 0;
    struct proc_page p;
    unsigned bytes, handles;
    zx_channel_call_args_t args = {.wr_bytes = &r, .wr_num_bytes = sizeof r,
                                   .rd_bytes = &p, .rd_num_bytes = sizeof p};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &args, &bytes, &handles);
    if (rc || handles || bytes != offsetof(struct proc_page, text) || p.size > 0 || p.size < -4095)
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    return p.size;
}
int hub_proc_set_uts(unsigned id, char *text) {
    return proc_request(id, 0, text, 1);
}
int hub_quotactl(struct fl_quotactl_msg *msg) {
    if (!registry || !msg)
        return -EINVAL;
    struct request r;
    memset(&r, 0, sizeof r);
    r.bind = HUB_QUOTACTL;
    r.ticket = msg->cmd;
    guest_ids(&r.peer.ids[0], &r.peer.ids[1], &r.peer.ids[2]);
    memcpy(r.path, msg, sizeof *msg);
    struct proc_page p;
    unsigned bytes, handles;
    zx_channel_call_args_t args = {.wr_bytes = &r, .wr_num_bytes = sizeof r,
                                   .rd_bytes = &p, .rd_num_bytes = sizeof p};
    int rc = zx_channel_call(registry, 0, zx_deadline_after(10000000000LL), &args, &bytes, &handles);
    if (rc || handles || bytes < offsetof(struct proc_page, text) || p.size < -4095 ||
        p.size > (int)sizeof msg->data ||
        bytes != offsetof(struct proc_page, text) + (unsigned)(p.size > 0 ? p.size : 0))
        return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (p.size > 0)
        memcpy(msg->data, p.text, (size_t)p.size);
    return p.size;
}
