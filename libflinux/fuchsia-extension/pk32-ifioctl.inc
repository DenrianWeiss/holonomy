// SPDX-License-Identifier: GPL-2.0-only
// Common Linux interface ioctls for non-inet socket descriptors (netlink,
// unix hub sockets, etc.) using liblinux's real dev_ioctl on init_net, so
// ifname <-> ifindex and flags come from the exact same kernel net_device
// table used by inet-server.c. Read-only SIOCGIF* queries need no CAP_NET_ADMIN
// in Linux dev_ioctl and run outside the guest gate.
#include <stdbool.h>
#include <dlfcn.h>
#ifndef SIOCGIFNAME
#define SIOCGIFNAME 0x8910
#endif
#ifndef SIOCGIFCONF
#define SIOCGIFCONF 0x8912
#endif
#ifndef SIOCGIFFLAGS
#define SIOCGIFFLAGS 0x8913
#endif
#ifndef SIOCGIFINDEX
#define SIOCGIFINDEX 0x8933
#endif
#define PK32_IFREQ_BYTES 40u

struct pk32_if_api {
    void *init_net;
    int (*dev_ioctl)(void *net, unsigned int cmd, void *ifr, void *data, bool *need_copyout);
    int (*dev_ifconf)(void *net, void *ifconf);
};

static struct pk32_if_api pk32_if_api;
static int pk32_if_api_state;

static struct pk32_if_api *pk32_if_api_get(void) {
    for (;;) {
        int expected = 0;
        if (__atomic_compare_exchange_n(&pk32_if_api_state, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            struct pk32_if_api t;
            memset(&t, 0, sizeof t);
            if (dlopen && dlsym) {
                void *h = dlopen("liblinux.so", RTLD_NOW | RTLD_LOCAL);
                if (!h)
                    h = dlopen("liblinux.so", RTLD_NOW);
                if (h) {
                    t.init_net = dlsym(h, "init_net");
                    t.dev_ioctl = (int (*)(void *, unsigned int, void *, void *, bool *))dlsym(h, "dev_ioctl");
                    t.dev_ifconf = (int (*)(void *, void *))dlsym(h, "dev_ifconf");
                }
            }
            if (t.init_net && t.dev_ioctl) {
                pk32_if_api = t;
                __atomic_store_n(&pk32_if_api_state, 2, __ATOMIC_RELEASE);
                return &pk32_if_api;
            }
            // Do not permanently latch failure if called before liblinux.so is ready.
            __atomic_store_n(&pk32_if_api_state, 0, __ATOMIC_RELEASE);
            return NULL;
        }
        if (__atomic_load_n(&pk32_if_api_state, __ATOMIC_ACQUIRE) == 2)
            break;
        __asm__ volatile("yield");
    }
    return pk32_if_api.dev_ioctl ? &pk32_if_api : NULL;
}

// Read-only SIOCGIF* commands dispatched to dev_ioctl on protocol -ENOIOCTLCMD
// in Linux sock_do_ioctl. State-changing SIOCS* ioctls are intentionally left
// to each socket family's own handler (or -ENOTTY fallback).
static int pk32_if_cmd_is_get(unsigned cmd) {
    switch (cmd) {
    case 0x8910: // SIOCGIFNAME
    case 0x8913: // SIOCGIFFLAGS
    case 0x8915: // SIOCGIFADDR
    case 0x8917: // SIOCGIFDSTADDR
    case 0x8919: // SIOCGIFBRDADDR
    case 0x891b: // SIOCGIFNETMASK
    case 0x891d: // SIOCGIFMETRIC
    case 0x891f: // SIOCGIFMEM
    case 0x8921: // SIOCGIFMTU
    case 0x8925: // SIOCGIFENCAP
    case 0x8927: // SIOCGIFHWADDR
    case 0x8929: // SIOCGIFSLAVE
    case 0x8933: // SIOCGIFINDEX
    case 0x8935: // SIOCGIFPFLAGS
    case 0x8938: // SIOCGIFCOUNT
    case 0x8942: // SIOCGIFTXQLEN
    case 0x8970: // SIOCGIFMAP
        return 1;
    default:
        return 0;
    }
}

static int pk32_if_is_socket_file(const struct file *file) {
    if (!file)
        return 0;
    if (file == &socket_node || file == &inet_socket_node)
        return 1;
    if ((file->mode & 0170000u) == 0140000u) // S_IFSOCK
        return 1;
    if (file->path && !strncmp(file->path, "socket:", 7))
        return 1;
    return 0;
}

static int pk32_if_query(zx_handle_t ch, unsigned cmd, unsigned char *ifr, uint64_t caps) {
    struct inet_open_hs hs;
    uint32_t bytes = 0, n = 0;
    int z = zx_object_wait_one(ch, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED,
                               zx_deadline_after(INET_RPC_QUICK_TIMEOUT_NS), NULL);
    if (!z)
        z = zx_channel_read(ch, 0, &hs, NULL, sizeof hs, 0, &bytes, NULL);
    if (z)
        return inet_errno_from_zx(z, -EIO);
    if (bytes != sizeof hs || hs.magic != INET_HS_MAGIC)
        return -EIO;
    if (hs.result)
        return hs.result;
    if (cmd == SIOCGIFCONF)
        return 0; // caller handles the indirect buffer under the guest gate
    struct {
        struct inet_req req;
        unsigned char data[PK32_IFREQ_BYTES];
    } q = {.req = {.magic = INET_MAGIC, .op = INET_OP_IOCTL, .cmd = cmd,
                   .data_len = PK32_IFREQ_BYTES, .eff_caps = caps}};
    struct {
        struct inet_rep rep;
        unsigned char data[PK32_IFREQ_BYTES];
    } r;
    if (cmd == SIOCGIFNAME)
        memcpy(q.data + 16, ifr + 16, 4);
    else
        memcpy(q.data, ifr, 16);
    zx_channel_call_args_t call = {.wr_bytes = &q, .wr_num_bytes = sizeof q,
                                   .rd_bytes = &r, .rd_num_bytes = sizeof r};
    z = zx_channel_call(ch, 0, zx_deadline_after(INET_RPC_QUICK_TIMEOUT_NS), &call, &bytes, &n);
    if (z)
        return inet_errno_from_zx(z, -EIO);
    if (n || bytes < sizeof r.rep || !inet_rep_valid(&r.rep, bytes, 0) || r.rep.ctrl_len || r.rep.addr_len)
        return -EIO;
    if (r.rep.result < 0)
        return r.rep.result;
    if (r.rep.result || r.rep.data_len != sizeof r.data)
        return -EIO;
    // Only copy the result field. Do not overwrite the caller's padding.
    if (cmd == SIOCGIFNAME)
        memcpy(ifr, r.data, 16);
    else {
        unsigned size = cmd == SIOCGIFFLAGS ? 2 :
            (cmd == SIOCGIFINDEX || cmd == 0x8921 || cmd == 0x891d || cmd == 0x8942) ? 4 : 16;
        memcpy(ifr + 16, r.data + 16, size);
    }
    return 0;
}

static long pk32_if_remote(unsigned cmd, uintptr_t arg, unsigned netns) {
    unsigned char ifr[PK32_IFREQ_BYTES];
    if (cmd != SIOCGIFCONF && __arch_copy_from_user(ifr, (const void *)arg, sizeof ifr))
        return -EFAULT;
    unsigned uid, gid;
    uint64_t caps = guest_access_ids(1, &uid, &gid);
    zx_handle_t ch, server, ev = 0;
    int z = zx_channel_create(0, &ch, &server);
    if (z)
        return inet_errno_from_zx(z, -EIO);
    unlock_guest();
    int rc = hub_inet_open(INET_AF_INET, 2, 0, netns, server, &ev);
    if (rc == -ENODEV)
        zx_handle_close(server);
    if (!rc)
        rc = pk32_if_query(ch, cmd, ifr, caps);
    if (!rc && cmd == SIOCGIFCONF) {
        uint64_t args[] = {0, cmd, arg};
        lock_guest();
        rc = inet_transfer(0, FL_ioctl, args, 0, ch);
        unlock_guest();
    }
    if (ev)
        zx_handle_close(ev);
    zx_handle_close(ch);
    lock_guest();
    if (rc || cmd == SIOCGIFCONF)
        return rc;
    return copyout((long)arg, ifr, sizeof ifr) < 0 ? -EFAULT : 0;
}

static long pk32_if_ioctl(const struct file *file, unsigned cmd, uintptr_t arg, unsigned netns) {
    if (!pk32_if_is_socket_file(file))
        return -38;
    if (cmd == SIOCGIFCONF) {
        struct pk32_if_api *api = netns ? NULL : pk32_if_api_get();
        if (!api || !api->dev_ifconf)
            return pk32_if_remote(cmd, arg, netns);
        unlock_guest();
        int rc = api->dev_ifconf(api->init_net, (void *)arg);
        lock_guest();
        return rc;
    }
    if (!pk32_if_cmd_is_get(cmd))
        return -38;
    struct pk32_if_api *api = netns ? NULL : pk32_if_api_get();
    if (!api)
        return pk32_if_remote(cmd, arg, netns);

    unsigned char ifr[PK32_IFREQ_BYTES];
    if (__arch_copy_from_user(ifr, (const void *)arg, sizeof ifr))
        return -EFAULT;
    // get_user_ifreq: ifr_data is the union's first pointer field (offset 16).
    void *data = NULL;
    memcpy(&data, ifr + 16, sizeof data);
    bool need_copyout = true;

    unlock_guest();
    int rc = api->dev_ioctl(api->init_net, cmd, ifr, data, &need_copyout);
    lock_guest();

    if (rc == -515) // -ENOIOCTLCMD
        return -ENOTTY;
    if (rc)
        return rc;
    if (need_copyout && copyout((long)arg, ifr, sizeof ifr) < 0)
        return -EFAULT;
    return 0;
}
