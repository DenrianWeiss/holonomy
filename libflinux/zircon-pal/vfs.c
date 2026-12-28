// SPDX-License-Identifier: GPL-2.0-only
#include <stddef.h>
#include <string.h>
// arch/liblinux/fs/misc.c enters these PAL calls with the guest gate held.
// Pointers still refer to guest addresses. file_call uses uaccess for copies.
#include "fl_abi.h"
#include <liblinux/vfs.h>
#ifdef FL_DYNAMIC_VFS
// The loader binds its own guest descriptor table once before creating threads.
static fl_file_dispatch dispatch;
static mtx_t *guest_gate;
void lock_guest(void) {
    if (!guest_gate || mtx_lock(guest_gate) != thrd_success)
        __builtin_trap();
}
void unlock_guest(void) {
    if (!guest_gate || mtx_unlock(guest_gate) != thrd_success)
        __builtin_trap();
}
int fl_bind_vfs(fl_file_dispatch handler, mtx_t *gate) {
    if (!handler || !gate)
        return -22;
    if (dispatch)
        return -16;
    guest_gate = gate;
    dispatch = handler;
    return 0;
}
static long file_call(long nr, uint64_t *x) {
    return dispatch ? dispatch(nr, x) : -19;
}
#else
#include "guest.h"
#endif
int liblinux_pal_ksys_readlinkat(int dfd, const char *path, char *buf, unsigned size) {
    if (!size || size > 0x7fffffffU)
        return -22;
    uint64_t x[6] = {dfd, (uintptr_t)path, (uintptr_t)buf, size};
    return file_call(FL_readlinkat, x);
}
int liblinux_pal_ksys_readlink(const char *path, char *buf, unsigned size) {
    return liblinux_pal_ksys_readlinkat(-100, path, buf, size);
}
int liblinux_pal_vfs_open(const char *path, unsigned flags, unsigned mode) {
    uint64_t x[6] = {(uint64_t)-100, (uintptr_t)path, flags, mode};
    return file_call(FL_openat, x);
}
long liblinux_pal_vfs_read(int fd, void *dst, unsigned size) {
    uint64_t x[6] = {fd, (uintptr_t)dst, size};
    return file_call(FL_read, x);
}
int liblinux_pal_vfs_close(int fd) {
    uint64_t x[6] = {fd};
    return file_call(FL_close, x);
}
int liblinux_pal_vfs_fstat(int fd, struct stat *st) {
    uint64_t x[6] = {fd, (uintptr_t)st};
    return file_call(FL_fstat, x);
}
int liblinux_pal_ksys_fstatat(int fd, const char *path, struct stat *st, unsigned flags) {
    uint64_t x[6] = {fd, (uintptr_t)path, (uintptr_t)st, flags};
    return file_call(FL_newfstatat, x);
}

// arch/liblinux/drivers/firmware.c calls twice, first to size its vmalloc.
// Only the runner's read-only guest index supplies firmware. Reject links
// in every component, since openat alone follows links in intermediate dirs.
int liblinux_pal_fw_acquire_contents(const char *filename, void *data, unsigned size,
                                     unsigned *rsize) {
    static const char *const roots[] = {
        "/lib/firmware/", "/system/lib/firmware/", "/system/etc/firmware/",
        "/vendor/firmware/", "/vendor/etc/firmware/", "/chip_prod/etc/firmware/",
    };
    if (!rsize)
        return -22;
    *rsize = 0;
    if (!filename || (!data != !size))
        return -22;
    char path[512];
    size_t len = 0;
    while (len < sizeof path && filename[len])
        len++;
    if (len == sizeof path)
        return -36;
    memcpy(path, filename, len + 1);
    size_t i = 0;
    for (; i < sizeof roots / sizeof *roots; ++i)
        if (!strncmp(path, roots[i], strlen(roots[i])))
            break;
    if (i == sizeof roots / sizeof *roots)
        return -13;
    // The guest file dispatcher emits AArch64 Linux stat, not a host stat.
    uint64_t st[16] = {0};
    for (char *part = path + 1;;) {
        char *end = strchr(part, '/');
        if (end)
            *end = 0;
        if (!*part || !strcmp(part, ".") || !strcmp(part, ".."))
            return -22;
        int rc = liblinux_pal_ksys_fstatat(-100, path, (struct stat *)st, 0x100);
        if (rc)
            return rc;
        unsigned type = st[2] & 0170000;
        if (type == 0120000)
            return -40;
        if (!end) {
            if (type != 0100000)
                return -22;
            break;
        }
        if (type != 0040000)
            return -20;
        *end = '/';
        part = end + 1;
    }
    if (!st[6])
        return -22;
    if (st[6] > UINT32_MAX)
        return -75;
    unsigned length = (unsigned)st[6];
    if (!data) {
        *rsize = length;
        return 0;
    }
    if (size < length)
        return -28;
    int fd = liblinux_pal_vfs_open(path, 0x20000 | 0x80000, 0); // RDONLY, NOFOLLOW, CLOEXEC
    if (fd < 0)
        return fd;
    int rc = 0;
    unsigned done = 0;
    while (done < length) {
        long got = liblinux_pal_vfs_read(fd, (unsigned char *)data + done, length - done);
        if (got <= 0 || got > (long)(length - done)) {
            rc = got < 0 ? (int)got : -5;
            break;
        }
        done += (unsigned)got;
    }
    int close_rc = liblinux_pal_vfs_close(fd);
    if (rc || close_rc)
        return rc ? rc : close_rc;
    *rsize = done;
    return 0;
}
int liblinux_pal_ksys_ioctl(int fd, unsigned cmd, unsigned long arg, int arg_sz) {
    if (arg_sz != sizeof(arg))
        return -22;
    uint64_t x[6] = {fd, cmd, arg};
    return file_call(FL_ioctl, x);
}
// Huawei's VFS callers pass the payload size, whereas ksys_ioctl
// passes sizeof(unsigned long). Do not truncate the former to one word.
int liblinux_pal_vfs_ioctl(int fd, unsigned cmd, unsigned long arg, int size) {
    unsigned encoded = (cmd >> 16) & 0x3fff;
    if (size < 0 || (encoded && encoded != (unsigned)size))
        return -22;
    if (encoded && !arg)
        return -14;
    uint64_t x[6] = {fd, cmd, arg, (unsigned)size};
    long rc = file_call(FL_ioctl, x);
    return rc < 0 ? (int)rc : 0;
}
int liblinux_pal_ksys_sync(void) {
    uint64_t x[6] = {0};
    long rc = file_call(FL_sync, x);
    return rc < 0 ? (int)rc : 0;
}
int liblinux_pal_ksys_readdir(unsigned fd, char *buf, unsigned count) {
    uint64_t x[6] = {fd, (uintptr_t)buf, count};
    return file_call(FL_getdents64, x);
}
int liblinux_pal_ksys_fsync(int fd) {
    uint64_t x[6] = {fd};
    return file_call(FL_fsync, x);
}
int liblinux_pal_ksys_mkdir(const char *path, unsigned mode) {
    uint64_t x[6] = {(uint64_t)-100, (uintptr_t)path, mode};
    return file_call(FL_mkdirat, x);
}
int liblinux_pal_ksys_unlink(const char *path) {
    uint64_t x[6] = {(uint64_t)-100, (uintptr_t)path};
    return file_call(FL_unlinkat, x);
}
int liblinux_pal_ksys_rename(const char *src, const char *dest) {
    uint64_t x[6] = {(uint64_t)-100, (uintptr_t)src, (uint64_t)-100, (uintptr_t)dest};
    return file_call(FL_renameat, x);
}
int liblinux_pal_ksys_access(const char *path, int mode) {
    uint64_t x[6] = {(uint64_t)-100, (uintptr_t)path, mode};
    return file_call(FL_faccessat, x);
}
int liblinux_pal_ksys_openat(int fd, const char *path, unsigned flags, unsigned mode) {
    uint64_t x[6] = {fd, (uintptr_t)path, flags, mode};
    return file_call(FL_openat, x);
}
long liblinux_pal_ksys_write(int fd, const void *src, unsigned size) {
    uint64_t x[6] = {fd, (uintptr_t)src, size};
    return file_call(FL_write, x);
}
int liblinux_pal_ksys_lseek(int fd, long long offset, int whence, long long *pos) {
    uint64_t x[6] = {fd, offset, whence};
    long rc = file_call(FL_lseek, x);
    if (rc < 0)
        return rc;
    *pos = rc;
    return 0;
}
int liblinux_pal_ksys_statfs(const char *path, struct statfs *st) {
    uint64_t x[6] = {(uintptr_t)path, (uintptr_t)st};
    return file_call(FL_statfs, x);
}
int liblinux_pal_ksys_rmdir(const char *path) {
    uint64_t x[6] = {(uint64_t)-100, (uintptr_t)path, 0x200};
    return file_call(FL_unlinkat, x);
}

long liblinux_pal_ksys_read(int fd, void *dst, unsigned size) {
    return liblinux_pal_vfs_read(fd, dst, size);
}
int liblinux_pal_ksys_close(int fd) {
    return liblinux_pal_vfs_close(fd);
}
int liblinux_pal_ksys_fstat_nocheck(int fd, struct stat *st) {
    return liblinux_pal_vfs_fstat(fd, st);
}
int liblinux_pal_ksys_fchown(int fd, unsigned uid, unsigned gid) {
    uint64_t x[6] = {fd, uid, gid};
    return file_call(FL_fchown, x);
}
long liblinux_pal_ksys_preadv(int fd, const struct iovec *iov, int count, long offset) {
    uint64_t x[6] = {fd, (uintptr_t)iov, count, offset};
    return file_call(FL_preadv, x);
}
long liblinux_pal_ksys_pwritev(int fd, const struct iovec *iov, int count, long offset) {
    uint64_t x[6] = {fd, (uintptr_t)iov, count, offset};
    return file_call(FL_pwritev, x);
}
long liblinux_pal_ksys_symlink(const char *target, const char *name) {
    uint64_t x[6] = {(uintptr_t)target, (uint64_t)-100, (uintptr_t)name};
    return file_call(FL_symlinkat, x);
}

// Bind before activating Linux tasks. The owner supplies the same table
// that handles guest open/close. An fd reservation transfers no reference.
// Huawei arch/liblinux/include/liblinux/pal.h. Only f_flags is needed
// during installation. Do not retain a borrowed name or context pointer.
struct dh_fd_install_context { const char *file_name; unsigned buffer_len, f_flags; };
static struct fl_fd_backend fd_backend;
int fl_bind_fd_backend(const struct fl_fd_backend *ops) {
    if (!ops || !ops->reserve || !ops->cancel || !ops->install || !ops->acquire)
        return -22;
    if (fd_backend.reserve)
        return -16;
    fd_backend = *ops;
    return 0;
}
int liblinux_pal_get_unused_fd_flags(unsigned flags) {
    return fd_backend.reserve ? fd_backend.reserve(flags) : -19;
}
void liblinux_pal_put_unused_fd(unsigned fd) {
    if (fd_backend.cancel)
        fd_backend.cancel(fd);
}
void liblinux_pal_fd_install_ex(unsigned fd, void *file, struct dh_fd_install_context *ctx) {
    if (file && fd_backend.install)
        (void)fd_backend.install(fd, file, ctx ? &ctx->f_flags : NULL);
}
void liblinux_pal_fd_install(unsigned fd, void *file) {
    liblinux_pal_fd_install_ex(fd, file, NULL);
}
int liblinux_pal_alloc_unused_fd(unsigned flags, void *file, struct dh_fd_install_context *ctx) {
    (void)ctx;
    if (!file)
        return -22;
    int fd = liblinux_pal_get_unused_fd_flags(flags);
    if (fd < 0)
        return fd;
    int rc = fd_backend.install(fd, file, &flags);
    if (rc)
        liblinux_pal_put_unused_fd(fd);
    return rc ? rc : fd;
}
void *liblinux_pal_fget_ex(int type, int fd, void (*get)(void *)) {
    return fd >= 0 && fd_backend.acquire ? fd_backend.acquire(-1, type, fd, get) : NULL;
}
void *liblinux_pal_pidfd_anon_fget(int pid, int fd, void (*get)(void *)) {
    return pid >= 0 && fd >= 0 && fd_backend.acquire ? fd_backend.acquire(pid, 1, fd, get) : NULL;
}

// Register once before any filesystem task starts, as for fd_backend.
static lnxbase_gdentry_fn_t get_dentry;
static lnxbase_pdentry_fn_t put_dentry;
static lnxbase_ipermission_fn_t inode_permission;
int lnxbase_register_dentry(lnxbase_gdentry_fn_t get, lnxbase_pdentry_fn_t put) {
    if (!get || !put)
        return -22;
    if (get_dentry)
        return -17;
    put_dentry = put;
    get_dentry = get;
    return 0;
}
int lnxbase_register_inode(lnxbase_ipermission_fn_t check) {
    if (!check)
        return -22;
    if (inode_permission)
        return -17;
    inode_permission = check;
    return 0;
}
void *liblinux_pal_gdentry(const char *path) {
    return get_dentry && path ? get_dentry(path) : NULL;
}
void liblinux_pal_pdentry(void *sb, void *entry) {
    if (put_dentry && entry)
        put_dentry(sb, entry);
}
int liblinux_pal_ipermission(const char *path, int mask) {
    if (!path)
        return -14;
    // Missing policy must not authorize a file operation.
    return inode_permission ? inode_permission(path, mask) : -13;
}

long fl_pal_sendfile(int out, int in, long *offset, size_t count) {
    uint64_t x[6] = {out, in, (uintptr_t)offset, count};
    return file_call(FL_sendfile, x);
}

long fl_pal_copy_file_range(int in, long *src, int out, long *dst, size_t count, unsigned flags) {
    uint64_t x[6] = {in, (uintptr_t)src, out, (uintptr_t)dst, count, flags};
    return file_call(FL_copy_file_range, x);
}
