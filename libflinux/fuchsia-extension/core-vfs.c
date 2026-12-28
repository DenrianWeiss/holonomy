// Immutable guest images for kernel callers. No host filesystem or guest pointers.
#include "core-vfs.h"
#include "fl_abi.h"
#include "guest.h"
#include <errno.h>
#include <string.h>

extern const struct file *lookup_initrd(const char *);
extern const struct file *lookup_initrd_link(const char *);
static _Thread_local int early_root;
// Only the bootstrap thread switches trees, during the first two opens.
void fl_image_initrd(int enabled) {
    early_root = enabled;
}
static struct descriptor {
    const struct file *file;
    size_t offset;
} handles[64];

static long describe(const struct file *f, uint64_t dst) {
    if (!f)
        return -ENOENT;
    if (!dst)
        return -EFAULT;
    // AArch64 Linux struct stat, including a single link and 512-byte block count.
    uint64_t st[16] = {[2] = (1ULL << 32) | f->mode, [6] = f->size,
                       [7] = 4096, [8] = (f->size + 511) / 512};
    memcpy((void *)dst, st, sizeof st);
    return 0;
}

// arch/liblinux/fs/misc.c serializes these calls with the PAL descriptor gate.
long fl_image_call(long nr, uint64_t *x) {
    if (nr == FL_openat || nr == FL_newfstatat || nr == FL_readlinkat) {
        const char *path = (const char *)x[1];
        if (!path || *path != '/')
            return -EINVAL;
        int follow = nr == FL_openat ? !(x[2] & 0x20000) : nr == FL_newfstatat && !(x[3] & 0x100);
        const struct file *f = early_root ? (follow ? lookup_initrd(path) : lookup_initrd_link(path))
                                          : follow ? lookup(path) : lookup_link(path);
        if (nr == FL_readlinkat) {
            if (!f)
                return -ENOENT;
            if ((f->mode >> 12) != 10 || !x[3])
                return -EINVAL;
            if (!x[2])
                return -EFAULT;
            size_t n = x[3] < f->size ? x[3] : f->size;
            memcpy((void *)x[2], f->data, n);
            return n;
        }
        if (nr == FL_newfstatat)
            return describe(f, x[2]);
        if (x[2] & (3 | 0100 | 01000 | 02000))
            return -EROFS;
        if (!f)
            return -ENOENT;
        if (x[2] & 0200000)
            return -ENOTDIR;
        if ((f->mode >> 12) == 10)
            return -ELOOP;
        if ((f->mode >> 12) != 8)
            return (f->mode >> 12) == 4 ? -EISDIR : -ENODEV;
        for (int i = 3; i < 64; ++i)
            if (!handles[i].file) {
                handles[i] = (struct descriptor){f, 0};
                return i;
            }
        return -EMFILE;
    }
    if (nr == FL_sync)
        return 0;
    if (nr == FL_write || nr == FL_mkdirat || nr == FL_unlinkat || nr == FL_renameat ||
        nr == FL_symlinkat || nr == FL_pwritev || nr == FL_fchown)
        return -EROFS;
    if (nr != FL_close && nr != FL_fstat && nr != FL_read && nr != FL_lseek)
        return -ENOSYS;
    if (x[0] >= 64 || !handles[x[0]].file)
        return -EBADF;
    struct descriptor *d = handles + x[0];
    const struct file *f = d->file;
    if (nr == FL_close) {
        d->file = NULL;
        return 0;
    }
    if (nr == FL_fstat)
        return describe(f, x[1]);
    if (nr == FL_lseek) {
        long base = x[2] == 0 ? 0 : x[2] == 1 ? d->offset : f->size;
        long pos;
        if (x[2] > 2 || __builtin_add_overflow(base, (long)x[1], &pos) || pos < 0)
            return -EINVAL;
        d->offset = pos;
        return pos;
    }
    if (d->offset >= f->size || !x[2])
        return 0;
    if (!x[1] || !f->data)
        return -EFAULT;
    size_t n = f->size - d->offset;
    if (n > x[2])
        n = x[2];
    memcpy((void *)x[1], f->data + d->offset, n);
    d->offset += n;
    return n;
}
