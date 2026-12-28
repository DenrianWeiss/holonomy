// ARM64 linux/fs.h FS_IOC_FSGETXATTR and FS_IOC_FSSETXATTR. The volatile
// filesystem supports project IDs and inheritance, not quota accounting.
#define FL_FSGETXATTR 0x801c581fU
#define FL_FSSETXATTR 0x401c5820U
#define FL_PROJINHERIT 0x200U
struct project_attrs {
    uint32_t flags, extsize, nextents, project, cowextsize;
    unsigned char pad[8];
};
_Static_assert(sizeof(struct project_attrs) == 28, "fsxattr ABI");

static void inherit_project(unsigned index, const char *path) {
    if (!storage_child(path))
        return;
    size_t n = strrchr(path, '/') - path;
    int i = workspace_find(path, n);
    if (i >= 0 && params[i].inherit && (params[i].file.mode >> 12) == 4) {
        params[index].project = params[i].project;
        params[index].inherit = 1;
    }
}

static long project_ioctl(const struct file *file, unsigned cmd, uintptr_t arg) {
    int i = param_index(file);
    if (i < 0 || !storage_tree(file->path))
        return -25;
    int dir = (file->mode >> 12) == 4;
    if (!dir && (file->mode >> 12) != 8)
        return -25;
    struct project_attrs a = {.project = params[i].project,
                              .flags = dir && params[i].inherit ? FL_PROJINHERIT : 0};
    if (cmd == FL_FSGETXATTR)
        return __arch_copy_to_user((void *)arg, &a, sizeof a) ? -14 : 0;
    if (__arch_copy_from_user(&a, (void *)arg, sizeof a))
        return -14;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (uid != params[i].uid && !guest_fowner_capable())
        return -1;
    if (a.flags & ~FL_PROJINHERIT || a.extsize || a.cowextsize)
        return -95;
    if ((!dir && a.flags) || a.project == UINT32_MAX)
        return -22;
    unsigned previous = params[i].project, inherit = params[i].inherit;
    params[i].project = a.project;
    params[i].inherit = !!a.flags;
    int rc = workspace_store(file);
    if (rc) {
        params[i].project = previous;
        params[i].inherit = inherit;
        return rc;
    }
    if (dir)
        publish_dir(file);
    return 0;
}
