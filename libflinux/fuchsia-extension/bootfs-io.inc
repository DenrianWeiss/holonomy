// SPDX-License-Identifier: GPL-2.0-only
#ifndef FL_DESC_POS_HELPERS_DEFINED
#define FL_DESC_POS_HELPERS_DEFINED 1
static uint64_t desc_pos_load(unsigned fd) { return (uint64_t)handles[description(fd)].pos; }
static void desc_pos_store(unsigned fd, uint64_t value) { handles[description(fd)].pos = (size_t)value; }
static void file_pos_lock(unsigned fd) { (void)fd; }
static void file_pos_unlock(unsigned fd) { (void)fd; }
#endif
#include "rom-copy.inc"
// Shared by ordinary file_dispatch and the immutable package path. Keep
// copies under the guest gate. pread can release it during pager warmup
// because neither the offset nor the ROM node depends on a live descriptor.
static void rom_positioned_prefetch(const struct file *file, size_t pos, size_t size) {
    // HAP verification workers issue concurrent positioned reads. Warm
    // the immutable ROM extent without serializing pager traffic behind
    // the process gate. No descriptor or user pointer is touched while
    // unlocked. Sequential reads still serialize the open file offset.
    static int prefetch_disabled;
    if (!prefetch_disabled && size >= 16384 &&
        guest_rom_file(file) && guest_rom_image() == 2) {
        size_t span = size > 1024 * 1024 ? 1024 * 1024 : size;
        unlock_guest();
        int status = volume_prefetch(file, pos, span);
        lock_guest();
        static unsigned warm[2];
        unsigned count = ++warm[!!status];
        if (status == ZX_ERR_NOT_SUPPORTED || status == ZX_ERR_ACCESS_DENIED)
            prefetch_disabled = 1;
        if (count == 1 || !(count & 4095)) {
            char msg[96];
            snprintf(msg, sizeof msg, "FL_ROM_PREFETCH bytes=%zu status=%d samples=%u\n",
                     span, status, count);
            zx_debug_write(msg, strlen(msg));
        }
    }
}

static long file_data_read(const struct file *file, unsigned fd, long nr,
                           const uint64_t *x, size_t pos) {
    if (pos >= file->size)
        return 0;
    if (!file->data)
        return -38;
    size_t size = file->size - pos;
    if (size > x[2])
        size = x[2];
    if (nr == FL_pread64)
        rom_positioned_prefetch(file, pos, size);
    else
        rom_copy_prefetch(file, pos, size);
    long n = copyout(x[1], file->data + pos, size);
    if (nr == FL_read && n > 0)
        desc_pos_store(fd, pos + (size_t)n);
    return n;
}

static long file_data_seek(const struct file *file, unsigned fd, const uint64_t *x) {
    // Linux vfs_llseek/default_llseek: sockets and pipes are ESPIPE; regular
    // files support SEEK_DATA/SEEK_HOLE with ENXIO at or past EOF.
    unsigned kind = file->mode >> 12;
    if (kind == 012 || kind == 001)
        return -ESPIPE;
    uint64_t whence = x[2];
    int64_t off = (int64_t)x[1], next = 0;
    file_pos_lock(fd);
    if (whence == 3 || whence == 4) {
        if (off < 0 || (uint64_t)off >= file->size) {
            file_pos_unlock(fd);
            return -ENXIO;
        }
        next = whence == 3 ? off : (int64_t)file->size;
    } else {
        if (whence > 2) {
            file_pos_unlock(fd);
            return -EINVAL;
        }
        int64_t base = whence == 2 ? (int64_t)file->size : whence ? (int64_t)desc_pos_load(fd) : 0;
        if (__builtin_add_overflow(base, off, &next) || next < 0) {
            file_pos_unlock(fd);
            return -EINVAL;
        }
    }
    desc_pos_store(fd, (uint64_t)next);
    file_pos_unlock(fd);
    return (size_t)next;
}

// A suffix is not proof of provenance. Only a read-only descriptor for
// an immutable mapped image row qualifies. Native FDs, mutable installer
// views and mount handles must retain their own operations and checks.
static int boot_package_fd(const struct file *file, unsigned fd) {
    if (!file || !guest_rom_file(file) || handles[fd].memfd || handles[fd].mount_file ||
        handles[fd].linux_file || (handles[description(fd)].flags & (OA_PATH | 3)))
        return 0;
    size_t n = strlen(file->path);
    return n > 4 && (!strcmp(file->path + n - 4, ".hap") || !strcmp(file->path + n - 4, ".hsp"));
}
