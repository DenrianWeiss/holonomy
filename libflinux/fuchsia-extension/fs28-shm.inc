// SPDX-License-Identifier: GPL-2.0-only
// Shared mmap VMO backing preparation for mutable workspace regular files.
// A mapping never extends a file. The resizable VMO tracks the byte
// length and Zircon makes newly backed pages visible to existing mappings.
int ws_shared_mmap_prepare(const struct file *file, unsigned type, uint64_t voff, uint64_t len) {
    if (!file)
        return 0;
    int pi = param_index(file);
    if (pi >= 0 && params[pi].fifo)
        return -ENODEV; // Linux pipe/FIFO files have no mmap backend (-ENODEV).
    if ((file->mode >> 12) != 8)
        return 0;
    int i = pi;
    if (i < 0 || !params[i].vmo || backing(file) != params[i].vmo)
        return 0;
    if (type != 1 && type != 3) // MAP_SHARED / MAP_SHARED_VALIDATE only
        return 0;
    if (voff > UINT64_MAX - len)
        return -22;
    uint64_t end = voff + len;
    if (end > INT64_MAX)
        return -22;
    int read_only = file->path && !strncmp(file->path, "/dev/__parameters__/", 20);
    zx_info_handle_basic_t info;
    if (!zx_object_get_info(params[i].vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) &&
        !(info.rights & ZX_RIGHT_WRITE))
        read_only = 1;
    uint64_t vsz = 0;
    if (zx_vmo_get_size(params[i].vmo, &vsz))
        return -5;
    if (read_only) {
        // Published parameter workspaces are read-only VMOs owned and sized by
        // PID 1. Never resize them from a mapper; mirror live VMO size and
        // reject extents PID 1 has not backed yet.
        if (file->size != vsz)
            workspace_size((struct file *)file, vsz);
        return end > vsz ? -12 : 0;
    }
    if (!params[i].ws_shared && wsfile_shareable(file->path))
        share_wsfile((struct file *)file);
    ws_shared_refresh((struct file *)file);
    return 0;
}
