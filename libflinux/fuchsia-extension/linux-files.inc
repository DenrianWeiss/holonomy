// Only the trusted Linux core may install opaque struct file pointers.
// Keep reservations invisible to by_fd and occupied for every allocator.
#include <liblinux/vfs.h>
#include <liblinux/poll.h>
static const struct file linux_slot = {"anon_inode:[liblinux]", NULL, 0, 0};
static struct guest_linux_file_ops linux_ops;
static int installed_linux_fd(int fd) {
    return (unsigned)fd < MAXFD && handles[fd].file == &linux_slot && handles[fd].linux_file;
}

static int reserve_linux_fd(unsigned flags) {
    lock_guest();
    int fd = 3;
    int limit = (int)guest_nofile_limit();
    fd = fd_find(fd, 0);
    if (fd < limit) {
        fd_set_file(fd, &linux_slot);
        handles[fd].cloexec = !!(flags & 0x80000);
        handles[fd].flags = flags & ~0x80000u;
    }
    unlock_guest();
    return fd >= limit ? -24 : fd;
}

static void cancel_linux_fd(unsigned fd) {
    lock_guest();
    if (fd < MAXFD && handles[fd].file == &linux_slot && !handles[fd].linux_file)
        fd_clear(fd);
    unlock_guest();
}

static int install_linux_fd(unsigned fd, void *file, const unsigned *status) {
    lock_guest();
    int rc = -9;
    if (fd < MAXFD && handles[fd].file == &linux_slot && !handles[fd].linux_file && file) {
        handles[fd].linux_file = file;
        if (status)
            handles[fd].flags = *status & ~0x80000u;
        rc = 0;
    }
    unlock_guest();
    return rc;
}

static void *acquire_linux_fd(int target, int type, int fd, void (*get)(void *)) {
    // arch/liblinux/net/socket.c passes NULL for NET_FD and calls
    // sock_from_file itself, so acquire the registered native file ref here.
    if ((type != 1 && type != 3) || (unsigned)fd >= MAXFD)
        return NULL;
    lock_guest();
    unsigned self, uid, gid;
    guest_ids(&self, &uid, &gid);
    void *file = target == -1 || (unsigned)target == self ? handles[fd].linux_file : NULL;
    if (type == 3)
        get = handles[fd].socket_get;
    else if (handles[fd].socket_get)
        file = NULL;
    if (!get)
        file = NULL;
    if (file)
        get(file); // Huawei __fget takes the struct file reference before unlock.
    unlock_guest();
    return file;
}

int bind_linux_file_ops(const struct guest_linux_file_ops *ops) {
    if (!ops || !ops->put || ((!ops->get) && (ops->io || ops->set_flags)))
        return -22;
    const struct fl_fd_backend backend = {
        reserve_linux_fd, cancel_linux_fd, install_linux_fd, acquire_linux_fd
    };
    int rc = fl_bind_fd_backend(&backend);
    if (!rc)
        linux_ops = *ops;
    return rc;
}
int bind_linux_files(void (*release)(void *)) {
    // Legacy release-only providers transfer one reference to the open
    // description. Aliases hold that reference together until final close.
    return bind_linux_file_ops(&(struct guest_linux_file_ops){.put = release});
}

int bind_linux_socket(unsigned fd, void *file, void *node, fl_socket_query query,
                      void (*get)(void *)) {
    if (!get)
        return -22;
    lock_guest();
    int rc = -9;
    if (fd < MAXFD && file && handles[fd].linux_file == file)
        rc = fl_socket_watch_attach(&handles[fd].watch, node, file, query);
    if (!rc) {
        handles[fd].socket_get = get;
        // Binding can follow installation and even a concurrent dup.
        if (owner[fd]) {
            FOR_OPEN_FD(unsigned, i, 0) {
                if (owner[i] != owner[fd])
                    continue;
                handles[i].watch = handles[fd].watch;
                handles[i].socket_get = get;
            }
        }
    }
    unlock_guest();
    return rc;
}

// Default backend for liblinux struct file references opened through the
// in-kernel character/block device registry. Strong board providers keep
// precedence by populating linux_ops first through bind_linux_file_ops.
#include <dlfcn.h>
#include <errno.h>
#include <liblinux/caps.h>
#include <liblinux/thread.h>
#pragma weak dlopen
#pragma weak dlsym

struct fl_kvfs_api {
    void *init_fs;
    int (*init_mkdir)(const char *, unsigned short);
    int (*init_mknod)(const char *, unsigned short, unsigned);
    void *(*file_open_root)(const void *, const char *, int, unsigned);
    long (*vfs_read)(void *, char *, size_t, int64_t *);
    long (*vfs_write)(void *, const char *, size_t, int64_t *);
    int64_t (*vfs_llseek)(void *, int64_t, int);
    int (*vfs_fsync)(void *, int);
    int (*security_file_ioctl)(void *, unsigned, unsigned long);
    void (*__fput_sync)(void *);
};
static struct fl_kvfs_api native_kvfs;
static int native_kvfs_state;

static struct fl_kvfs_api *native_kvfs_get(void) {
    int expected = 0;
    if (__atomic_compare_exchange_n(&native_kvfs_state, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        struct fl_kvfs_api t;
        memset(&t, 0, sizeof t);
        if (dlopen && dlsym) {
            void *h = dlopen("liblinux.so", RTLD_NOW | RTLD_LOCAL);
            if (h) {
                t.init_fs = dlsym(h, "init_fs");
                t.init_mkdir = (int (*)(const char *, unsigned short))dlsym(h, "init_mkdir");
                t.init_mknod = (int (*)(const char *, unsigned short, unsigned))dlsym(h, "init_mknod");
                t.file_open_root = (void *(*)(const void *, const char *, int, unsigned))dlsym(h, "file_open_root");
                t.vfs_read = (long (*)(void *, char *, size_t, int64_t *))dlsym(h, "vfs_read");
                t.vfs_write = (long (*)(void *, const char *, size_t, int64_t *))dlsym(h, "vfs_write");
                t.vfs_llseek = (int64_t (*)(void *, int64_t, int))dlsym(h, "vfs_llseek");
                t.vfs_fsync = (int (*)(void *, int))dlsym(h, "vfs_fsync");
                t.security_file_ioctl = (int (*)(void *, unsigned, unsigned long))dlsym(h, "security_file_ioctl");
                t.__fput_sync = (void (*)(void *))dlsym(h, "__fput_sync");
            }
        }
        native_kvfs = t;
        __atomic_store_n(&native_kvfs_state, 2, __ATOMIC_RELEASE);
    } else {
        while (__atomic_load_n(&native_kvfs_state, __ATOMIC_ACQUIRE) == 1)
            __asm__ volatile("yield");
    }
    return native_kvfs.init_fs ? &native_kvfs : NULL;
}

// Offsets from DWARF of lib/liblinux.so (build-id 1e3a34974004cd6de5260ed092d4717dd7d03eb8).
enum {
    FL_KF_COUNT = 24, FL_KF_MODE = 20, FL_KF_POS = 64, FL_KF_INODE = 168, FL_KF_OP = 176,
    FL_KFOP_LSEEK = 8, FL_KFOP_IOCTL = 72,
    FL_KI_MODE = 0, FL_KI_UID = 4, FL_KI_GID = 24, FL_KI_SB = 56, FL_KI_INO = 80,
    FL_KI_RDEV = 92, FL_KI_SIZE = 96, FL_KSB_DEV = 16
};

static void native_char_file_get(void *f) {
    if (f)
        __atomic_add_fetch((long *)((char *)f + FL_KF_COUNT), 1L, __ATOMIC_RELAXED);
}
static void native_char_file_put(void *f) {
    struct fl_kvfs_api *k = native_kvfs_get();
    if (f && k && k->__fput_sync)
        k->__fput_sync(f);
}

static long native_char_rw(void *f, int write_op, uintptr_t uaddr, size_t count, int64_t *pos) {
    struct fl_kvfs_api *k = native_kvfs_get();
    if (!k || !k->vfs_read || !k->vfs_write)
        return -ENOSYS;
    unsigned char buf[4096];
    size_t done = 0;
    if (count > 0x7ffff000u)
        count = 0x7ffff000u;
    while (done < count) {
        size_t n = count - done;
        if (n > sizeof buf)
            n = sizeof buf;
        uintptr_t ua = uaddr + done;
        size_t page = 4096 - (ua & 4095u);
        if (n > page)
            n = page;
        if (!n)
            n = count - done < sizeof buf ? count - done : sizeof buf;
        if (write_op) {
            if (__arch_copy_from_user(buf, (const void *)ua, n))
                return done ? (long)done : -EFAULT;
            long rc = k->vfs_write(f, (const char *)buf, n, pos);
            if (rc < 0)
                return done ? (long)done : rc;
            if (!rc)
                return done;
            done += (size_t)rc;
            if ((size_t)rc < n)
                break;
        } else {
            long rc = k->vfs_read(f, (char *)buf, n, pos);
            if (rc < 0)
                return done ? (long)done : rc;
            if (!rc)
                break;
            size_t got = (size_t)rc < n ? (size_t)rc : n;
            if (__arch_copy_to_user((void *)ua, buf, got))
                return done ? (long)done : -EFAULT;
            done += got;
            if (got < n)
                break;
        }
    }
    return (long)done;
}

static long native_char_iov(void *f, int write_op, uint64_t iov_addr, unsigned count,
                            int positioned, uint64_t off_arg) {
    if ((count && !iov_addr) || count > 1024)
        return -EINVAL;
    if (positioned && (int64_t)off_arg < 0)
        return -EINVAL;
    int64_t pos = positioned ? (int64_t)off_arg : *(volatile int64_t *)((char *)f + FL_KF_POS);
    int64_t start = pos;
    size_t done = 0;
    for (unsigned i = 0; i < count; ++i) {
        struct { uint64_t base, len; } v;
        if (__arch_copy_from_user(&v, (const void *)(uintptr_t)(iov_addr + i * sizeof v), sizeof v))
            return done ? (long)done : -EFAULT;
        if (v.len > SIZE_MAX - (uint64_t)done)
            return done ? (long)done : -EOVERFLOW;
        long rc = native_char_rw(f, write_op, (uintptr_t)v.base, v.len, &pos);
        if (rc < 0)
            return done ? (long)done : rc;
        done += (size_t)rc;
        if ((size_t)rc < v.len)
            break;
        if (done > 0x7ffff000u) {
            done = 0x7ffff000u;
            break;
        }
    }
    if (!positioned)
        *(volatile int64_t *)((char *)f + FL_KF_POS) = start + (int64_t)done;
    return (long)done;
}

static long native_char_ioctl(void *f, unsigned cmd, uint64_t arg) {
    struct fl_kvfs_api *k = native_kvfs_get();
    if (!k)
        return -ENOSYS;
    if (k->security_file_ioctl) {
        int sec = k->security_file_ioctl(f, cmd, (unsigned long)arg);
        if (sec)
            return sec;
    }
    void *op = *(void **)((char *)f + FL_KF_OP);
    long (*fn)(void *, unsigned, unsigned long) = op ? *(void **)((char *)op + FL_KFOP_IOCTL) : NULL;
    return fn ? fn(f, cmd, (unsigned long)arg) : -ENOTTY;
}

// Returns 1 when shared spec-node metadata filled st[2]/st[3] and stable ino.
static int spec_node_fd_meta(long fd, uint64_t st[16]);

static long native_char_fstat(void *f, long fd, uint64_t out) {
    void *ino = *(void **)((char *)f + FL_KF_INODE);
    if (!ino || !out)
        return -EFAULT;
    uint16_t mode = *(uint16_t *)((char *)ino + FL_KI_MODE);
    unsigned uid = *(uint32_t *)((char *)ino + FL_KI_UID);
    unsigned gid = *(uint32_t *)((char *)ino + FL_KI_GID);
    uint64_t ino_num = *(uint64_t *)((char *)ino + FL_KI_INO);
    uint32_t krdev = *(uint32_t *)((char *)ino + FL_KI_RDEV);
    int64_t isize = *(int64_t *)((char *)ino + FL_KI_SIZE);
    void *sb = *(void **)((char *)ino + FL_KI_SB);
    uint32_t ksd = sb ? *(uint32_t *)((char *)sb + FL_KSB_DEV) : 0;
    unsigned long major = krdev >> 20, minor = krdev & 0xfffff;
    uint64_t rdev = (minor & 0xff) | ((major & 0xfff) << 8) |
                    ((minor & ~0xffUL) << 12) | ((major & ~0xfffUL) << 32);
    unsigned long smajor = ksd >> 20, sminor = ksd & 0xfffff;
    uint64_t sdev = (sminor & 0xff) | ((smajor & 0xfff) << 8) |
                    ((sminor & ~0xffUL) << 12) | ((smajor & ~0xfffUL) << 32);
    uint64_t st[16] = {0};
    st[0] = sdev;
    st[1] = ino_num;
    st[2] = (uint64_t)mode | (1UL << 32);
    st[3] = (uint64_t)uid | ((uint64_t)gid << 32);
    st[4] = rdev;
    st[6] = (mode & 0170000u) == 0100000u ? (uint64_t)isize : 0;
    st[7] = 4096;
    st[8] = (st[6] + 511) / 512;
    (void)spec_node_fd_meta(fd, st);
    return __arch_copy_to_user((void *)(uintptr_t)out, st, sizeof st) ? -EFAULT : 0;
}

static long native_char_file_io(void *f, long nr, const uint64_t *x) {
    if (!f)
        return -EBADF;
    unsigned fm = *(volatile unsigned *)((char *)f + FL_KF_MODE);
    switch (nr) {
    case FL_read:
        if (!(fm & 1))
            return -EBADF;
        return native_char_rw(f, 0, (uintptr_t)x[1], (size_t)x[2],
                              (int64_t *)((char *)f + FL_KF_POS));
    case FL_pread64:
        if (!(fm & 1))
            return -EBADF;
        if (!(fm & 8))
            return -ESPIPE;
        if ((int64_t)x[3] < 0)
            return -EINVAL;
        {   int64_t pos = (int64_t)x[3];
            return native_char_rw(f, 0, (uintptr_t)x[1], (size_t)x[2], &pos);
        }
    case FL_write:
        if (!(fm & 2))
            return -EBADF;
        return native_char_rw(f, 1, (uintptr_t)x[1], (size_t)x[2],
                              (int64_t *)((char *)f + FL_KF_POS));
    case FL_pwrite64:
        if (!(fm & 2))
            return -EBADF;
        if (!(fm & 0x10))
            return -ESPIPE;
        if ((int64_t)x[3] < 0)
            return -EINVAL;
        {   int64_t pos = (int64_t)x[3];
            return native_char_rw(f, 1, (uintptr_t)x[1], (size_t)x[2], &pos);
        }
    case FL_readv: case FL_writev: case FL_preadv: case FL_pwritev: {
        int w = nr == FL_writev || nr == FL_pwritev;
        int p = nr == FL_preadv || nr == FL_pwritev;
        if (p && !(fm & (w ? 0x10 : 8)))
            return -ESPIPE;
        return native_char_iov(f, w, x[1], (unsigned)x[2], p, x[3]);
    }
    case FL_ioctl:
        return native_char_ioctl(f, (unsigned)x[1], x[2]);
    case FL_lseek: {
        struct fl_kvfs_api *k = native_kvfs_get();
        return k && k->vfs_llseek ? (long)k->vfs_llseek(f, (int64_t)x[1], (int)x[2]) : -ENOSYS;
    }
    case FL_fstat:
        return native_char_fstat(f, (long)x[0], x[1]);
    case FL_fsync: case FL_fdatasync: {
        struct fl_kvfs_api *k = native_kvfs_get();
        return k && k->vfs_fsync ? k->vfs_fsync(f, nr == FL_fdatasync) : -EINVAL;
    }
    case FL_ftruncate: case FL_fallocate:
        return -EINVAL;
    case FL_fchmod: case FL_fchown:
        return -EPERM;
    default:
        return -EOPNOTSUPP;
    }
}

static int ensure_native_char_ops(void) {
    if (linux_ops.io == native_char_file_io && linux_ops.get && linux_ops.put)
        return 1;
    if (linux_ops.io || linux_ops.put || linux_ops.get)
        return 0;
    linux_ops.get = native_char_file_get;
    linux_ops.put = native_char_file_put;
    linux_ops.io = native_char_file_io;
    linux_ops.set_flags = NULL;
    return 1;
}
