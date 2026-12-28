// SPDX-License-Identifier: GPL-2.0-only
// A normal read or a private mmap fallback will copy every one of these
// pages. Request the first bounded run at once, rather than taking a pager
// fault per page from copyout or zx_vmo_write. This hint does not consume
// the descriptor, release its position guard or replace the actual copy.
// HAP/HSP have a separate stream cache and pressure budget.
static void rom_copy_prefetch(const struct file *file, size_t pos, size_t bytes) {
    static int disabled;
    if (disabled || bytes < 16384 || !guest_rom_file(file) || guest_rom_image() != 2 ||
        pos >= file->size || bytes > file->size - pos || !file->path)
        return;
    const char *suffix = strrchr(file->path, '.');
    if (suffix && (!strcmp(suffix, ".hap") || !strcmp(suffix, ".hsp")))
        return;
    const size_t limit = 256u << 10;
    size_t n = bytes > limit ? limit : bytes;
    int rc = volume_prefetch(file, pos, n);
    if (rc == ZX_ERR_NOT_SUPPORTED || rc == ZX_ERR_ACCESS_DENIED)
        disabled = 1;
    static unsigned samples[2];
    unsigned count = ++samples[!!rc];
    if (count == 1 || (rc && !(count & (count - 1)))) {
        char msg[112];
        snprintf(msg, sizeof msg, "FL_ROM_COPY bytes=%zu rc=%d samples=%u\n", n, rc, count);
        zx_debug_write(msg, strlen(msg));
    }
}
