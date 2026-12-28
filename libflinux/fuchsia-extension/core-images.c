// Stage both PID 1 programs and their interpreters through the loaded kernel.
#include "core.h"
#include "volume.h"
extern const unsigned char fl_volume_start[], fl_volume_end[];
#include "core-vfs.h"
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <zircon/syscalls.h>

struct reader {
    __typeof__(liblinux_vfs_open) *open;
    __typeof__(liblinux_vfs_read) *read;
    __typeof__(liblinux_vfs_fstat) *stat;
    __typeof__(liblinux_vfs_close) *close;
};

static int copy_image(const struct reader *r, const char *path, uint64_t *size, zx_handle_t *out) {
    int fd = r->open(path, 0, 0);
    if (fd < 0)
        return fd;
    uint64_t st[16] = {0};
    unsigned char buf[8192];
    int rc = -EIO;
    if (r->stat(fd, (struct stat *)st) || !st[6] || st[6] > (64UL << 20) ||
        zx_vmo_create(st[6], 0, out))
        goto done;
    for (size_t offset = 0; offset < st[6];) {
        unsigned n = st[6] - offset > sizeof buf ? sizeof buf : st[6] - offset;
        long got = r->read(fd, buf, n);
        if (got <= 0 || got > n || zx_vmo_write(*out, buf, offset, got))
            goto done;
        offset += got;
    }
    if (r->read(fd, buf, 1))
        goto done;
    *size = st[6];
    rc = zx_handle_replace(*out, ZX_RIGHT_TRANSFER | ZX_RIGHT_MAP | ZX_RIGHT_READ |
                                    ZX_RIGHT_GET_PROPERTY, out);
done:
    if (r->close(fd))
        return -EIO;
    return rc;
}

int fl_core_images(zx_handle_t *channel, zx_handle_t *server) {
    void *core;
    int rc = fl_core_boot(1, 1, fl_image_call, &core);
    if (rc)
        return rc;
    rc = fl_volume_mount(core, fl_volume_start, (uintptr_t)fl_volume_end - (uintptr_t)fl_volume_start);
    if (rc)
        return rc;
    const struct reader r = {dlsym(core, "liblinux_vfs_open"), dlsym(core, "liblinux_vfs_read"),
                             dlsym(core, "liblinux_vfs_fstat"), dlsym(core, "liblinux_vfs_close")};
    if (!r.open || !r.read || !r.stat || !r.close)
        return -ENOSYS;
    const char *paths[] = {"/init", "/lib/ld-musl-aarch64.so.1", "/bin/init",
                           "/system/lib/ld-musl-aarch64.so.1"};
    zx_handle_t images[4] = {0}, writer;
    uint64_t sizes[4];
    for (unsigned i = 0; i < 4; i++) {
        fl_image_initrd(i < 2);
        rc = copy_image(&r, paths[i], sizes + i, images + i);
        fl_image_initrd(0);
        if (rc) {
            char msg[128];
            snprintf(msg, sizeof msg, "FL_CORE_READ path=%s failed=%d\n", paths[i], rc);
            zx_debug_write(msg, strlen(msg));
            goto fail;
        }
    }
    rc = zx_channel_create(0, &writer, channel);
    if (rc)
        goto fail;
    rc = zx_channel_write(writer, 0, sizes, sizeof sizes, images, 4);
    if (rc) {
        zx_handle_close(writer);
        zx_handle_close(*channel);
    } else {
        *server = writer;
        const char msg[] = "FL_CORE_ROOT liblinux VFS delivered four ELF images\n";
        zx_debug_write(msg, sizeof msg - 1);
    }
    return rc;
fail:
    for (unsigned i = 0; i < 4; i++)
        if (images[i])
            zx_handle_close(images[i]);
    return rc;
}
