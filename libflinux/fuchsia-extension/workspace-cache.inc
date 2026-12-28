// The hub keeps a live reference to each published regular file. Retain
// metadata, including local xattrs and inotify identity, in stable slots.
// Queue only handles obtained from a successful hub read or publication.
// Guest gate held. List IDs are one based, just like workspace_index.
enum { WS_HOT_FILES = 32 };
static unsigned ws_first, ws_last, ws_count;
static void ws_dequeue(unsigned i) {
    unsigned prev = params[i].ws_prev, next = params[i].ws_next;
    if (prev)
        params[prev - 1].ws_next = next;
    else if (ws_first == i + 1)
        ws_first = next;
    else
        return;
    if (next)
        params[next - 1].ws_prev = prev;
    else
        ws_last = prev;
    params[i].ws_prev = params[i].ws_next = 0;
    --ws_count;
}
static void ws_touch(unsigned i) {
    if (!params[i].registered || !params[i].vmo || ws_last == i + 1)
        return;
    ws_dequeue(i);
    params[i].ws_prev = ws_last;
    if (ws_last)
        params[ws_last - 1].ws_next = i + 1;
    else
        ws_first = i + 1;
    ws_last = i + 1;
    ++ws_count;
}
static void ws_trim(void) {
    while (ws_count > WS_HOT_FILES) {
        unsigned i = ws_first - 1;
        ws_dequeue(i);
        if (!params[i].registered || !params[i].vmo || params[i].ws_locked ||
            params[i].shared || params[i].private_label || !params[i].path[0] ||
            (params[i].file.mode >> 12) != 8)
            continue;
        // A live FD queues its inode again on close. VMARs hold their
        // own references, including shared views needed by mremap.
        int open = 0;
        FOR_OPEN_FD(unsigned, fd, 0)
            if (handles[fd].file == &params[i].file) {
                open = 1;
                break;
            }
        if (open)
            continue;
        zx_info_handle_basic_t info;
        if (zx_object_get_info(params[i].vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info,
                               NULL, NULL) || !info.koid)
            continue;
        params[i].cold_koid = info.koid;
        zx_handle_close(params[i].vmo);
        params[i].vmo = 0;
    }
}
static void ws_forget_name(unsigned i);
static int ws_restore(unsigned i) {
    if (params[i].cold_koid) {
        struct hub_wsfile meta;
        zx_handle_t vmo = 0;
        int rc = hub_wsfile_read(params[i].path, &meta, &vmo);
        if (rc && rc != -ENOENT)
            return rc;
        if (!rc) {
            zx_info_handle_basic_t info;
            if (zx_object_get_info(vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL)) {
                zx_handle_close(vmo);
                return -EIO;
            }
            if (info.koid != params[i].cold_koid) {
                zx_handle_close(vmo);
                rc = -ENOENT;
            }
        }
        if (rc) {
            // A remote unlink or replacement invalidates this name. Let
            // normal lookup import any new inode with fresh metadata.
            ws_forget_name(i);
            return rc;
        }
        params[i].vmo = vmo;
        params[i].cold_koid = 0;
        workspace_size(&params[i].file, meta.size);
    }
    ws_touch(i);
    return 0;
}
