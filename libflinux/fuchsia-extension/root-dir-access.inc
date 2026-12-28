// SPDX-License-Identifier: GPL-2.0-only
// chroot and pivot_root keep a namespace key. Compare with the backing node
// after mount translation so aliases and "." use the same inode decision.
// Re-check the current subject and label on each open. A capability that
// overrides DAC never substitutes for SELinux dir { open read }.
static int rooted_directory_read(const struct file *file) {
    if (!*fs_view->root || !file->path)
        return 0;
    char root[512];
    strcpy(root, fs_view->root);
    int rc = resolve_mount(root);
    if (rc)
        return rc;
    if (strcmp(root, file->path))
        return 0;
    const char *subject = guest_domain();
    if (!subject || !*subject)
        return 0; // no guest policy domain in the non-SELinux runner
    char label[256];
    return !vfs_node_selinux_label(file, label) && security_dir_read(subject, label) ? 0 : -EACCES;
}
