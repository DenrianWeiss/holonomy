// Only regular storage files use Linux mmap sharing rules here. Parameter
// service VMOs and device mappings have separate ownership contracts.
// Return 1 when the view is rebased to offset zero, 0 for the original offset.
long storage_view(long fd, unsigned prot, unsigned type, size_t off, size_t len, uint32_t *out) {
    const struct file *file = by_fd(fd);
    *out = 0;
    if (!file || !backing(file) || !plain_file(file))
        return 0;
    if (file->mode >> 12 != 8)
        return -19;
    unsigned access = handles[description(fd)].flags & 3;
    if (access == 1 || access == 3 || (prot & 4))
        return -13;
    if (!type || !len || (off & 4095) || off > SIZE_MAX - len)
        return -22;
    zx_handle_t vmo = backing(file);
    int restricted = bundle_view(file) != NULL;
#ifdef FL_CORE_IMAGES
    int index = param_index(file);
    restricted |= index >= 0 && params[index].pin.vmo;
#endif
    if (type != 2) {
        if (access == 2)
            return 0;
        if (prot & 2)
            return -13;
        // Retain the read-only ceiling when a later mprotect adds write.
        if (restricted)
            return 0;
        return zx_handle_duplicate(vmo, ZX_RIGHT_MAP | ZX_RIGHT_READ | ZX_RIGHT_DUPLICATE |
                                       ZX_RIGHT_TRANSFER, out) ? -13 : 0;
    }

    // MAP_PRIVATE must not dirty a database or its shared WAL index.
    if (!zx_vmo_create_child(vmo, ZX_VMO_CHILD_SNAPSHOT_AT_LEAST_ON_WRITE, off, len, out))
        return 1;
    // Imported package VMOs can lack DUPLICATE. Copy only the requested
    // interval into a new guest-owned, non-executable VMO in that case.
    if (!restricted || off >= file->size || zx_vmo_create(len, 0, out))
        return -12;
    unsigned char buf[4096];
    size_t bytes = file->size - off;
    if (bytes > len)
        bytes = len;
    for (size_t i = 0; i < bytes; i += sizeof buf) {
        size_t n = bytes - i < sizeof buf ? bytes - i : sizeof buf;
        if (zx_vmo_read(vmo, buf, off + i, n) || zx_vmo_write(*out, buf, i, n)) {
            zx_handle_close(*out);
            *out = 0;
            return -5;
        }
    }
    return 1;
}
