// SPDX-License-Identifier: GPL-2.0-only
uint64_t guest_access_ids(int, unsigned *, unsigned *);
// Retain linked inodes, never open descriptions, locks or pending events.
static int workspace_attached;
static int retained_name(const char *p) {
    return workspace_attached && p && !strncmp(p, HUB_WORKSPACE_ROOT, sizeof HUB_WORKSPACE_ROOT - 1)
           && p[sizeof HUB_WORKSPACE_ROOT - 1];
}
static int workspace_store(const struct file *f) {
    if (!f || !retained_name(f->path) || (f->mode >> 12 != 8 && f->mode >> 12 != 4))
        return 0;
    int i = param_index(f);
    if (i < 0)
        return -EINVAL;
    struct workspace_record r = {.size = f->size, .mask = params[i].times.mask,
        .attr = {.mode = f->mode, .uid = params[i].uid, .gid = params[i].gid,
                 .project = params[i].project, .inherit = params[i].inherit,
                 .hmfs_flags = params[i].hmfs_flags}};
    strcpy(r.path, f->path);
    strcpy(r.attr.label, params[i].label);
    memcpy(r.sec, params[i].times.sec, sizeof r.sec);
    memcpy(r.nsec, params[i].times.nsec, sizeof r.nsec);
    return hub_workspace(WS_PUT, &r, NULL, &params[i].vmo, NULL);
}
static int workspace_change(const struct file *f, const char *dest) {
    int src = retained_name(f->path);
    if (dest && src != retained_name(dest))
        return -EXDEV;
    if (!src || (f->mode >> 12 != 8 && f->mode >> 12 != 4))
        return 0;
    struct workspace_record r = {0};
    strcpy(r.path, f->path);
    return hub_workspace(dest ? WS_MOVE : WS_REMOVE, &r, dest, NULL, NULL);
}
static int workspace_created(struct file *f) {
    inherit_parent_group(f);
    int rc = workspace_store(f);
    if (rc) {
        workspace_unindex(f);
        ((char *)f->path)[0] = 0;
        release_unlinked(f);
    }
    return rc;
}
static int restore_entry(const struct workspace_record *r, zx_handle_t vmo) {
    if (workspace_find(r->path, strlen(r->path)) >= 0)
        return -EEXIST;
    if (!params && !(params = hub_slot_storage(sizeof *params)))
        return -ENOMEM;
    while (available_slot < workspace_limit && params[available_slot].file.path)
        ++available_slot;
    unsigned i = available_slot;
    if (i >= HUB_DIR_LIMIT)
        return -ENOSPC;
    params[i].vmo = vmo;
    strcpy(params[i].path, r->path);
    params[i].file = (struct file){params[i].path, NULL, r->size, r->attr.mode};
    params[i].uid = r->attr.uid;
    params[i].gid = r->attr.gid;
    params[i].project = r->attr.project;
    params[i].inherit = r->attr.inherit;
    params[i].hmfs_flags = r->attr.hmfs_flags;
    params[i].times.mask = r->mask;
    memcpy(params[i].times.sec, r->sec, sizeof r->sec);
    memcpy(params[i].times.nsec, r->nsec, sizeof r->nsec);
    strcpy(params[i].label, r->attr.label);
    params[i].private_file = 1;
    charge_inode(i);
    workspace_index(i);
    if (i == workspace_limit)
        workspace_sample(++workspace_limit, 0);
    return 0;
}
#include "boot-log.inc"
int guest_workspace_attach(void) {
    if (exe_path && initial_task() && guest_rom_image() == 2)
        return boot_log_directories();
    if (workspace_attached) {
        for (unsigned i = 0; i < workspace_limit; ++i) {
            if (!retained_name(params[i].path))
                continue;
            workspace_unindex(&params[i].file);
            params[i].path[0] = 0;
            release_unlinked(&params[i].file);
        }
        workspace_attached = 0;
    }
    if (strcmp(guest_domain(), "u:r:foundation:s0") || strcmp(exe_path, "/system/bin/sa_main"))
        return 0;
    unsigned pid, uid, gid, cursor = 0, dirs = 0, regular = 0, nonempty = 0;
    guest_ids(&pid, &uid, &gid);
    int rc = 0;
    zx_time_t deadline = zx_deadline_after(2000000000LL);
    for (;;) {
        struct workspace_record r;
        zx_handle_t vmo = 0;
        rc = hub_workspace(WS_NEXT, &r, NULL, &vmo, &cursor);
        if (!cursor && rc == -EBUSY && zx_clock_get_monotonic() < deadline) {
            zx_nanosleep(zx_deadline_after(10000000));
            continue;
        }
        if (rc || !vmo)
            break;
        rc = restore_entry(&r, vmo);
        if (rc) {
            zx_handle_close(vmo);
            break;
        }
        if (r.attr.mode >> 12 == 4)
            ++dirs;
        else {
            ++regular;
            nonempty += r.size != 0;
        }
    }
    char line[160];
    snprintf(line, sizeof line, "FL_WORKSPACE_ATTACH pid=%u uid=%u gid=%u dirs=%u files=%u nonempty=%u rc=%d\n",
             pid, uid, gid, dirs, regular, nonempty, rc);
    zx_debug_write(line, strlen(line));
    workspace_attached = !rc;
    return rc;
}
static int workspace_owner_mode(const struct file *file, int chmod, unsigned first, unsigned second) {
    int i = param_index(file);
    if (i < 0)
        return -EBADF;
    unsigned euid = 0, egid = 0;
    uint64_t caps = guest_access_ids(1, &euid, &egid);
    unsigned mode = file->mode, uid = params[i].uid, gid = params[i].gid;
    if (chmod) {
        if (euid != uid && !(caps & (1ULL << 3)))
            return -EPERM; // CAP_FOWNER
        unsigned next = first & 07777u;
        if ((next & 02000u) && !(caps & (1ULL << 7)) && gid != egid &&
            !guest_supplementary_group(gid))
            next &= ~02000u; // CAP_FSETID / setgid group membership
        params[i].file.mode = (mode & ~07777U) | next;
    } else {
        if (!(caps & 1ULL)) { // CAP_CHOWN
            if (euid != uid || (first != UINT32_MAX && first != uid))
                return -EPERM;
            if (second != UINT32_MAX && second != gid && second != egid &&
                !guest_supplementary_group(second))
                return -EPERM;
        }
        if (first != UINT32_MAX)
            params[i].uid = first;
        if (second != UINT32_MAX)
            params[i].gid = second;
        if ((mode & 0170000u) == 0100000u && !(caps & (1ULL << 7)))
            params[i].file.mode = mode & ~06000u; // chown clears setuid/setgid without CAP_FSETID
    }
    int rc = workspace_store(file);
    if (rc) {
        params[i].file.mode = mode;
        params[i].uid = uid;
        params[i].gid = gid;
    }
    return rc;
}
