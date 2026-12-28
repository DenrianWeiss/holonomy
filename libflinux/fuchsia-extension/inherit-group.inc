// SPDX-License-Identifier: GPL-2.0-only
// Linux inode_init_owner: SGID on a directory controls the group of new
// entries. Only child directories automatically propagate the mode bit.
// Called for creation, never when importing, restoring or moving an inode.
static void inherit_parent_group(struct file *child) {
    const char *slash = strrchr(child->path, '/');
    if (!slash || slash == child->path)
        return;
    int parent = workspace_find(child->path, (size_t)(slash - child->path));
    if (parent < 0 || (params[parent].file.mode & 0172000u) != 0042000u)
        return;
    int i = param_index(child);
    if (i < 0)
        return;
    params[i].gid = params[parent].gid;
    if ((child->mode & 0170000u) == 0040000u)
        child->mode |= 02000u;
}
