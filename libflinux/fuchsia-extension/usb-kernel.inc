// SPDX-License-Identifier: GPL-2.0-only
#include "usb-view.h"
static int config_ready, sys_ready;
static int (*iterate_usb)(void *, void *);
static int (*link_usb)(const char *, const char *);

static int mount_usb_tree(const char *path, const char *type, unsigned flags) {
    int rc = fs.init_mkdir(path, 0700);
    if (!rc || rc == -EEXIST)
        rc = fs.init_mount(type, path, type, flags, NULL);
    report(type, rc);
    return !rc;
}

// ARM64 6.6 dir_context prefix. Each call reopens the directory and
// resumes by ordinal. Never expose a kernel dentry or pointer as a cookie.
struct usb_list {
    _Bool (*actor)(struct usb_list *, const char *, int, int64_t, uint64_t, unsigned);
    int64_t pos;
    struct fl_usb_op *q;
    unsigned index, capacity;
    int error;
};
static _Bool usb_emit(struct usb_list *ctx, const char *name, int len, int64_t off,
                      uint64_t ino, unsigned type) {
    (void)off;
    struct fl_usb_op *q = ctx->q;
    if (ctx->index++ < q->offset)
        return 1;
    if (len <= 0 || len > 255) {
        ctx->error = -EIO;
        return 0;
    }
    unsigned size = (19u + len + 1u + 7u) & ~7u;
    if (size > ctx->capacity - q->len) {
        if (!q->len)
            ctx->error = -EINVAL;
        return 0;
    }
    unsigned char *entry = q->bytes + q->len;
    uint64_t cookie = ctx->index;
    uint16_t reclen = size;
    memset(entry, 0, size);
    memcpy(entry, &ino, 8);
    memcpy(entry + 8, &cookie, 8);
    memcpy(entry + 16, &reclen, 2);
    entry[18] = type & 15;
    memcpy(entry + 19, name, len);
    q->next = ctx->index;
    q->len += size;
    return 1;
}

static int usb_native(struct fl_usb_op *q) {
    int rc = fl_usb_validate(q);
    if (rc)
        return rc;
    if (!((!q->node || fl_net_dir(q->node)) ? sys_ready : config_ready))
        return -ENODEV;
    char path[128];
    snprintf(path, sizeof path, "/fl-%s", fl_usb_nodes[q->node].path + 1);
    if (q->action == USB_MKDIR)
        return fs.init_mkdir(path, 0770);
    if (q->action == USB_OS_LINK)
        return link_usb ? link_usb("/fl-config/usb_gadget/g1/configs/b.1",
                                   "/fl-config/usb_gadget/g1/os_desc/b.1") : -ENOSYS;
    struct kernel_path root;
    rc = fs.kern_path("/", 1, &root);
    if (rc)
        return rc;
    void *f = fs.file_open_root(&root, path + 1, q->action == USB_WRITE ? 1 : 0, 0);
    fs.path_put(&root);
    long err = file_error(f);
    if (err)
        return err;
    if (q->action == USB_LOOKUP) {
        fs.__fput_sync(f);
        return 0;
    }
    if (q->action == USB_LIST) {
        struct usb_list ctx = {.actor = usb_emit, .q = q, .capacity = q->len};
        q->len = 0;
        // kernfs can return entries in batches. Continue until EOF or a full page.
        for (;;) {
            unsigned before = ctx.index;
            rc = iterate_usb ? iterate_usb(f, &ctx) : -ENOSYS;
            if (rc || ctx.error || before == ctx.index || (q->len && ctx.index > q->next))
                break;
        }
        if (!rc)
            rc = ctx.error;
    } else {
        int64_t pos = q->offset;
        long n = q->action == USB_READ ? fs.vfs_read(f, q->bytes, q->len, &pos) :
                                         fs.vfs_write(f, q->bytes, q->len, &pos);
        if (n < 0 || n > (long)q->len)
            rc = n < 0 ? n : -EIO;
        else
            q->len = n;
    }
    fs.__fput_sync(f);
    return rc;
}
