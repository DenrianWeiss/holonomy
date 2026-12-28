// SPDX-License-Identifier: GPL-2.0-only
#include "el5-policy.h"
#include "el5-path.h"

static long el5_set_policy(const struct file *file, long fd, uintptr_t arg) {
    if (!file || by_fd(fd) != file)
        return -EBADF;
    if ((file->mode >> 12) != 4)
        return -ENOTDIR;
    if (strcmp(guest_domain(), "u:r:installs:s0"))
        return -EACCES;
    int index = param_index(file);
    if (index < 0)
        return -EOPNOTSUPP;
    unsigned uid, gid;
    uint64_t caps = guest_access_ids(1, &uid, &gid);
    // Mirror inode_owner_or_capable for this non-idmapped workspace.
    if (uid != params[index].uid && !(caps & (1ull << 3))) // CAP_FOWNER
        return -EPERM;
    struct el5_policy p = {0};
    int rc = __arch_copy_from_user(&p, (const void *)arg, sizeof p) ? -EFAULT : el5_validate(&p);
    if (rc)
        return rc;
#if defined(FL_CORE_IMAGES) && defined(FL_CHILD)
    unsigned kind = fl_el5_target(file->path);
    if (!kind || !installer_label_subject())
        return -EACCES;
    struct hub_dir dir = {.mode = file->mode, .uid = params[index].uid, .gid = params[index].gid,
                          .project = params[index].project, .inherit = params[index].inherit};
    strcpy(dir.label, params[index].label);
    rc = dir.label[0] ? hub_el5_apply(file->path, p.id, &dir) : -ENODATA;
    if (!rc && kind == 3)
        binder_el5_bound(file->path, p.id, &dir);
    // Only aggregate by target class. Do not publish names or identifiers.
    static unsigned counts[4];
    unsigned sample = ++counts[kind];
    if (!(sample & (sample - 1))) {
        char line[96];
        snprintf(line, sizeof line, "FL_EL5_DIRECTORY kind=%u inspect=%d samples=%u\n", kind, rc, sample);
        zx_debug_write(line, strlen(line));
    }
    if (rc == -FL_EL5_ENOKEY)
        binder_el5_no_provider();
    return rc;
#else
    return -EOPNOTSUPP;
#endif
}
