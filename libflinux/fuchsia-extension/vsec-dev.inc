// SPDX-License-Identifier: GPL-2.0-only
// Stateful virtual char devices for vendor NOR agent and HiCrypto. Backed by a
// real Zircon VMO with per-device data windows and xattr slots. Open, position
// and fd permissions use normal char-device handling and device_attr overrides.

#define VSEC_VMO_BYTES (16384u)
#define VSEC_WIN_SIZE 4096u
#define VSEC_XATTR_SLOTS 4u
#define VSEC_XATTR_VAL_MAX 440u

struct vsec_header {
    uint32_t magic, init_done;
    uint64_t open_count, read_count, write_count, ioctl_count, last_cmd, last_arg;
    unsigned char cmd_payload[16];
};
struct vsec_xslot {
    uint32_t used, vlen;
    char name[64];
    unsigned char val[VSEC_XATTR_VAL_MAX];
};
_Static_assert(sizeof(struct vsec_header) <= 512, "vsec header fits prefix page");
_Static_assert(sizeof(struct vsec_xslot) == 512, "vsec xattr slot layout");

static zx_handle_t vsec_vmo;
static const uint32_t vsec_xattr_base[2] = {512u, 2560u};
static const uint32_t vsec_win_base[2] = {6144u, 10240u};

static int vsec_index(const struct file *f) {
    if (!f || !f->path || (f->mode >> 12) != 2)
        return -1;
    if (!strcmp(f->path, "/dev/nor_agent0"))
        return 0;
    if (!strcmp(f->path, "/dev/hicrypto"))
        return 1;
    return -1;
}

static int vsec_init(void) {
    if (vsec_vmo)
        return 0;
    zx_handle_t v = 0;
    if (zx_vmo_create(VSEC_VMO_BYTES, 0, &v) != ZX_OK)
        return -ENOMEM;
    struct vsec_header h = {.magic = 0x56534543u, .init_done = 1};
    if (zx_vmo_write(v, &h, 0, sizeof h) != ZX_OK) {
        zx_handle_close(v);
        return -EIO;
    }
    static const char *const labels[2] = {
        "u:object_r:nor_agent_device:s0", "u:object_r:hicrypto_device:s0"
    };
    for (unsigned d = 0; d < 2; ++d) {
        struct vsec_xslot xs;
        memset(&xs, 0, sizeof xs);
        xs.used = 1;
        xs.vlen = (uint32_t)(strlen(labels[d]) + 1);
        strcpy(xs.name, "security.selinux");
        memcpy(xs.val, labels[d], xs.vlen);
        uint32_t off = vsec_xattr_base[d];
        if (zx_vmo_write(v, &xs, off, sizeof xs) != ZX_OK) {
            zx_handle_close(v);
            return -EIO;
        }
    }
    vsec_vmo = v;
    return 0;
}

static long vsec_slot_rw(unsigned dev, unsigned slot, void *xs, int write) {
    uint32_t off = vsec_xattr_base[dev] + slot * (uint32_t)sizeof(struct vsec_xslot);
    return write ? (zx_vmo_write(vsec_vmo, xs, off, sizeof(struct vsec_xslot)) == ZX_OK ? 0 : -EIO) :
                   (zx_vmo_read(vsec_vmo, xs, off, sizeof(struct vsec_xslot)) == ZX_OK ? 0 : -EIO);
}

static long vsec_fd_io(const struct file *file, long nr, uint64_t *x) {
    int dev = vsec_index(file);
    if (dev < 0)
        return -38;
    int rc = vsec_init();
    if (rc)
        return rc;
    unsigned fd = (unsigned)x[0], dfd = description(fd);
    unsigned hflags = handles[dfd].flags;
    switch (nr) {
    case FL_read:
    case FL_pread64: {
        if ((hflags & 3u) == 1)
            return -EBADF;
        size_t pos = nr == FL_read ? handles[dfd].pos : (size_t)x[3];
        if (pos >= VSEC_WIN_SIZE || !x[2])
            return 0;
        size_t n = x[2] < VSEC_WIN_SIZE - pos ? x[2] : VSEC_WIN_SIZE - pos;
        unsigned char buf[512];
        size_t done = 0;
        while (done < n) {
            size_t chunk = n - done < sizeof buf ? n - done : sizeof buf;
            if (zx_vmo_read(vsec_vmo, buf, vsec_win_base[dev] + pos + done, chunk) != ZX_OK)
                return done ? (long)done : -EIO;
            if (copyout((long)(x[1] + done), buf, chunk) < 0)
                return done ? (long)done : -EFAULT;
            done += chunk;
        }
        if (nr == FL_read)
            handles[dfd].pos = pos + done;
        struct vsec_header h;
        if (zx_vmo_read(vsec_vmo, &h, 0, sizeof h) == ZX_OK) {
            ++h.read_count;
            zx_vmo_write(vsec_vmo, &h, 0, sizeof h);
        }
        return (long)done;
    }
    case FL_write:
    case FL_pwrite64: {
        if (!(hflags & 3u))
            return -EBADF;
        size_t pos = nr == FL_write ? handles[dfd].pos : (size_t)x[3];
        if (pos >= VSEC_WIN_SIZE)
            return -ENOSPC;
        size_t n = x[2] < VSEC_WIN_SIZE - pos ? x[2] : VSEC_WIN_SIZE - pos;
        unsigned char buf[512];
        size_t done = 0;
        while (done < n) {
            size_t chunk = n - done < sizeof buf ? n - done : sizeof buf;
            if (__arch_copy_from_user(buf, (const void *)(x[1] + done), chunk))
                return done ? (long)done : -EFAULT;
            if (zx_vmo_write(vsec_vmo, buf, vsec_win_base[dev] + pos + done, chunk) != ZX_OK)
                return done ? (long)done : -EIO;
            done += chunk;
        }
        if (nr == FL_write)
            handles[dfd].pos = pos + done;
        struct vsec_header h;
        if (zx_vmo_read(vsec_vmo, &h, 0, sizeof h) == ZX_OK) {
            ++h.write_count;
            zx_vmo_write(vsec_vmo, &h, 0, sizeof h);
        }
        return (long)done;
    }
    case FL_lseek: {
        if (hflags & 0x200000u)
            return -EBADF;
        int64_t off = (int64_t)x[1], base = 0;
        if (x[2] == 0)
            base = 0;
        else if (x[2] == 1)
            base = (int64_t)handles[dfd].pos;
        else if (x[2] == 2)
            base = VSEC_WIN_SIZE;
        else
            return -EINVAL;
        int64_t pos = base + off;
        if (pos < 0 || pos > (int64_t)VSEC_WIN_SIZE)
            return -EINVAL;
        handles[dfd].pos = (size_t)pos;
        return pos;
    }
    case FL_ioctl: {
        if (hflags & 0x200000u)
            return -EBADF;
        uint64_t cmd = x[1], argp = x[2];
        struct vsec_header h;
        if (zx_vmo_read(vsec_vmo, &h, 0, sizeof h) != ZX_OK)
            return -EIO;
        ++h.ioctl_count;
        h.last_cmd = cmd;
        h.last_arg = argp;
        uint32_t size = (uint32_t)((cmd >> 16) & 0x3fffu);
        unsigned dir = (unsigned)((cmd >> 30) & 3u);
        if (dir & 1u) { // IOC write direction: capture small command payload
            if (size > 16)
                size = 16;
            if (size && argp) {
                size_t take = (cmd >> 16) & 0x3fffu;
                if (take > 16)
                    take = 16;
                if (__arch_copy_from_user(h.cmd_payload, (const void *)argp, take))
                    return -EFAULT;
            }
        }
        if (zx_vmo_write(vsec_vmo, &h, 0, sizeof h) != ZX_OK)
            return -EIO;
        if ((dir & 2u) && size) { // IOC read direction: return real status/version struct
            if (size > 256)
                return -EINVAL;
            if (!argp)
                return -EFAULT;
            unsigned char reply[256];
            memset(reply, 0, sizeof reply);
            uint32_t words[4] = {0x00010000u | (uint32_t)dev, 0u,
                                 (uint32_t)h.last_cmd, (uint32_t)h.ioctl_count};
            words[1] = 0;                          // status OK
            memcpy(reply, words, sizeof words);
            if (copyout((long)argp, reply, size) < 0)
                return -EFAULT;
        }
        return 0;
    }
    case FL_fsync:
    case FL_fdatasync:
        return hflags & 0x200000u ? -EBADF : 0;
    default:
        return -38;
    }
}

static long vsec_xattr(const char *path, const char *key, long nr, uint64_t *x, int list) {
    int dev = -1;
    if (path && !strcmp(path, "/dev/nor_agent0"))
        dev = 0;
    else if (path && !strcmp(path, "/dev/hicrypto"))
        dev = 1;
    if (dev < 0)
        return -38;
    if (vsec_init())
        return -EIO;

    if (list) {
        char out[4 * (sizeof(((struct vsec_xslot *)0)->name))];
        size_t used = 0;
        for (unsigned i = 0; i < VSEC_XATTR_SLOTS; ++i) {
            struct vsec_xslot xs;
            if (vsec_slot_rw((unsigned)dev, i, &xs, 0))
                return -EIO;
            if (xs.used) {
                size_t nl = strlen(xs.name) + 1;
                if (used + nl <= sizeof out) {
                    memcpy(out + used, xs.name, nl);
                    used += nl;
                }
            }
        }
        if (!x[2])
            return (long)used;
        if (x[2] < used)
            return -ERANGE;
        return copyout((long)x[1], out, used) < 0 ? -EFAULT : (long)used;
    }
    if (!key || strlen(key) >= 64)
        return -EINVAL;
    int found = -1, free_slot = -1;
    struct vsec_xslot cur;
    for (unsigned i = 0; i < VSEC_XATTR_SLOTS; ++i) {
        struct vsec_xslot xs;
        if (vsec_slot_rw((unsigned)dev, i, &xs, 0))
            return -EIO;
        if (xs.used && !strcmp(xs.name, key)) {
            found = (int)i;
            cur = xs;
            break;
        }
        if (!xs.used && free_slot < 0)
            free_slot = (int)i;
    }
    int is_get = nr == FL_getxattr || nr == FL_lgetxattr || nr == FL_fgetxattr;
    if (is_get) {
        if (found < 0)
            return -ENODATA;
        if (!x[3])
            return (long)cur.vlen;
        if (x[3] < cur.vlen)
            return -ERANGE;
        return copyout((long)x[2], cur.val, cur.vlen) < 0 ? -EFAULT : (long)cur.vlen;
    }
    if (nr == FL_removexattr || nr == FL_lremovexattr || nr == FL_fremovexattr) {
        if (found < 0)
            return -ENODATA;
        memset(&cur, 0, sizeof cur);
        return vsec_slot_rw((unsigned)dev, (unsigned)found, &cur, 1);
    }
    if (x[4] > 2)
        return -EINVAL;
    if (x[3] > VSEC_XATTR_VAL_MAX)
        return -E2BIG;
    int target = found >= 0 ? found : free_slot;
    if (target < 0)
        return -ENOSPC;
    if (x[4] == 1 && found >= 0)
        return -EEXIST;
    if (x[4] == 2 && found < 0)
        return -ENODATA;
    memset(&cur, 0, sizeof cur);
    cur.used = 1;
    cur.vlen = (uint32_t)x[3];
    strcpy(cur.name, key);
    if (cur.vlen && __arch_copy_from_user(cur.val, (const void *)x[2], cur.vlen))
        return -EFAULT;
    return vsec_slot_rw((unsigned)dev, (unsigned)target, &cur, 1);
}
