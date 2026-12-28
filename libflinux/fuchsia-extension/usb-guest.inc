// SPDX-License-Identifier: GPL-2.0-only
static int usb_call(struct fl_usb_op *q) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    int init = !uid && exe_path && !strcmp(exe_path, "/system/bin/init");
    int host = uid == 3023 && !strcmp(guest_domain(), "u:r:usb_host:s0");
    int net = fl_net_dir(q->node);
    int rc = init || host || q->action == USB_LOOKUP || (net && q->action == USB_LIST)
             ? hub_usb(q) : -EACCES;
    static unsigned net_count;
    if (net && net_count++ < 16) {
        char line[128];
        snprintf(line, sizeof line, "FL_NET_SYSFS pid=%u op=%u rc=%d bytes=%u next=%u\n",
                 pid, q->action, rc, rc ? 0 : q->len, q->next);
        zx_debug_write(line, strlen(line));
    }
    static unsigned count;
    if (count++ < 64) {
        char line[126];
        snprintf(line, sizeof line, "FL_USB_VIEW pid=%u node=%u op=%u rc=%d bytes=%u\n",
                 pid, q->node, q->action, rc, rc ? 0 : q->len);
        zx_debug_write(line, strlen(line));
    }
    return rc;
}
static int usb_lookup(int id, const struct file **file) {
    struct fl_usb_op q = {.node = id, .action = USB_LOOKUP};
    int rc = usb_call(&q);
    if (!rc) {
        int attr = fl_usb_nodes[id].type == USB_ATTR;
        usb_files[id] = (struct file){fl_usb_nodes[id].path, NULL, 0, attr ? 0100644 : fl_net_dir(id) ? 0040555 : 0040755};
        *file = &usb_files[id];
    }
    return rc;
}

static int usb_meta_change(const struct file *f, int chmod, unsigned a, unsigned b) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    // An inherited descriptor must not turn the read-only USB host view
    // into a way to mutate metadata after exec or a domain transition.
    const char *domain = guest_domain();
    if (uid || !exe_path || strcmp(exe_path, "/system/bin/init") ||
        (*domain && strcmp(domain, "u:r:init:s0") && strcmp(domain, "u:r:chipset_init:s0")))
        return -EACCES;
    return boot_static_change(f, chmod, a, b);
}

static long usb_io(int fd, int id, long nr, uint64_t *x) {
    int writing = nr == FL_write || nr == FL_pwrite64;
    int listing = nr == FL_getdents64;
    unsigned desc = description(fd), mode = handles[desc].flags & 3;
    if ((writing && !mode) || (!writing && mode == 1))
        return -EBADF;
    if (!listing && fl_usb_nodes[id].type != USB_ATTR)
        return -EISDIR;
    if (!x[2])
        return listing ? -EINVAL : 0;
    int positioned = nr == FL_pwrite64 || nr == FL_pread64;
    struct fl_usb_op q = {.node = id, .action = listing ? USB_LIST : writing ? USB_WRITE : USB_READ,
                          .offset = positioned ? x[3] : handles[desc].pos};
    if (writing && x[2] > sizeof q.bytes)
        return -E2BIG;
    q.len = x[2] > sizeof q.bytes ? sizeof q.bytes : x[2];
    if (writing && __arch_copy_from_user(q.bytes, (void *)x[1], q.len))
        return -EFAULT;
    int rc = usb_call(&q);
    if (rc)
        return rc;
    if (!writing && q.len && copyout(x[1], q.bytes, q.len) < 0)
        return -EFAULT;
    if (!positioned && q.len)
        handles[desc].pos = listing ? q.next : q.offset + q.len;
    return q.len;
}

#include "functionfs-guest.inc"
