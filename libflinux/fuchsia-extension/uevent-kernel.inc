// SPDX-License-Identifier: GPL-2.0-only
// Receive-only AF_NETLINK / NETLINK_KOBJECT_UEVENT in liblinux's own netns.
// Only the supervisor thread touches these sockets.
static struct {
    int (*create)(int, int, int, void **);
    int (*bind)(void *, void *, int);
    int (*name)(void *, void *);
    int (*receive)(void *, void *, void *, size_t, size_t, int);
    void (*release)(void *);
    void *kernel;
} ue;
struct ue_addr { uint16_t family, pad; uint32_t port, groups; };
static struct { uint64_t id; void *socket; } subscriptions[8];

static void ue_init(void *kernel) {
    ue.kernel = kernel;
    ue.create = dlsym(kernel, "sock_create");
    ue.bind = dlsym(kernel, "kernel_bind");
    ue.name = dlsym(kernel, "kernel_getsockname");
    ue.receive = dlsym(kernel, "kernel_recvmsg");
    ue.release = dlsym(kernel, "sock_release");
}

static long ue_io(unsigned op, uint64_t id, uint64_t port, void *data, size_t len) {
    if (!id || (op == 17 && (port > UINT32_MAX || !data || len != 4)) ||
        (op == 18 && (port || !data || len != 4096)) || (op == 19 && (port || len)))
        return -EINVAL;
    if (!ue.create || !ue.bind || !ue.name || !ue.receive || !ue.release)
        return -ENOSYS;
    unsigned count = sizeof subscriptions / sizeof *subscriptions, slot = count;
    for (unsigned i = 0; i < count; ++i) {
        if (!subscriptions[i].id)
            slot = i;
        if (subscriptions[i].id != id)
            continue;
        void *s = subscriptions[i].socket;
        if (op == 17)
            return -EEXIST;
        if (op == 19) {
            ue.release(s);
            memset(&subscriptions[i], 0, sizeof subscriptions[i]);
            return 0;
        }
        // ARM64 6.6 msghdr starts with msg_name and msg_namelen. The rest
        // is zero-initialized scratch owned by kernel_recvmsg.
        struct { struct ue_addr addr; unsigned char pad[116]; } from = {0};
        struct { void *name; int namelen; int inq; uint64_t rest[30]; } msg = {
            .name = &from, .namelen = sizeof from
        };
        struct { void *base; size_t size; } vec = {data, len};
        int got = ue.receive(s, &msg, &vec, 1, len, 0x40 | 0x20); // DONTWAIT | TRUNC
        if (got < 0)
            return got;
        if (!got || (size_t)got > len)
            return -EMSGSIZE;
        if (msg.namelen != sizeof from.addr || from.addr.family != 16 ||
            from.addr.port || from.addr.groups != 1)
            return -EPROTO;
        return got;
    }
    if (op != 17)
        return -EBADF;
    if (slot == count)
        return -ENFILE;
    void *s = NULL;
    int rc = ue.create(16, 2, 15, &s);
    if (rc)
        return rc;
    struct ue_addr addr = {16, 0, port, 1};
    rc = ue.bind(s, &addr, sizeof addr);
    if (!rc) {
        uint64_t storage[16] = {0};
        int n = ue.name(s, storage);
        memcpy(&addr, storage, sizeof addr);
        if (n != sizeof addr || addr.family != 16 || !addr.port || addr.groups != 1 ||
            (port && addr.port != port))
            rc = -EIO;
    }
    if (rc)
        ue.release(s);
    else {
        subscriptions[slot].id = id;
        subscriptions[slot].socket = s;
        memcpy(data, &addr.port, 4);
    }
    return rc;
}

#ifdef FL_EXT4_PROBE
// Real add/remove uevents from a disposable native class, no physical device.
static int ue_probe_device(void) {
    void *(*make)(const char *) = dlsym(ue.kernel, "class_create");
    void (*drop)(void *) = dlsym(ue.kernel, "class_destroy");
    void *(*add)(void *, void *, unsigned, void *, const char *, ...) = dlsym(ue.kernel, "device_create");
    void (*remove_device)(void *) = dlsym(ue.kernel, "device_unregister");
    if (!make || !drop || !add || !remove_device)
        return -ENOSYS;
    void *cls = make("fl_hotplug");
    int rc = file_error(cls);
    if (rc)
        return rc;
    void *device = add(cls, NULL, 0, NULL, "fl_test0");
    rc = file_error(device);
    if (!rc)
        remove_device(device);
    drop(cls);
    return rc;
}
#endif
