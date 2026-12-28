#include "acl-store.inc"
// ARM64 listxattr/llistxattr/flistxattr share XATTR_LIST_MAX (64 KiB).
// Every key listed here must be readable by getxattr on the same node.
static long guest_list_xattr(const struct file *f, uintptr_t dest, uint64_t capacity) {
    if (!f)
        return -2;
    char label[256];
    int has_label = vfs_node_selinux_label(f, label) == 0 && label[0];
    static const char label_name[] = "security.selinux";
    static const char sehash_name[] = "security.sehash";
    int has_sehash = sehash_present(f);
    size_t bytes = (has_label ? sizeof label_name : 0) + (has_sehash ? sizeof sehash_name : 0);
    static const char *const acl_names[] = {"system.posix_acl_access", "system.posix_acl_default"};
    unsigned have_acl = 0;
    for (unsigned j = 0; j < 2; ++j) {
        if (j && (f->mode >> 12) != 4)
            continue;
        unsigned char data[VFS_ACL_VAL_MAX];
        unsigned mode = f->mode;
        long n = vfs_acl_read(f, j, data, &mode, NULL, NULL);
        if (n == -ENODATA)
            continue;
        if (n < 0)
            return n;
        have_acl |= 1u << j;
        bytes += strlen(acl_names[j]) + 1;
    }
    for (size_t i = 0; i < sizeof attrs / sizeof *attrs; ++i) {
        if (attrs[i].file != f)
            continue;
        size_t add = strlen(attrs[i].key) + 1;
        if (bytes > 65536 - add)
            return -7;
        bytes += add;
    }
    if (!capacity)
        return (long)bytes;
    if (capacity < bytes)
        return -34;
    if (!bytes)
        return 0;
    char *names = malloc(bytes);
    if (!names)
        return -12;
    size_t pos = 0;
    for (unsigned j = 0; j < 2; ++j) {
        if (!(have_acl & (1u << j)))
            continue;
        size_t n = strlen(acl_names[j]) + 1;
        memcpy(names + pos, acl_names[j], n);
        pos += n;
    }
    if (has_label) {
        memcpy(names + pos, label_name, sizeof label_name);
        pos += sizeof label_name;
    }
    if (has_sehash) {
        memcpy(names + pos, sehash_name, sizeof sehash_name);
        pos += sizeof sehash_name;
    }
    for (size_t i = 0; i < sizeof attrs / sizeof *attrs; ++i) {
        if (attrs[i].file != f)
            continue;
        size_t n = strlen(attrs[i].key) + 1;
        memcpy(names + pos, attrs[i].key, n);
        pos += n;
    }
    long rc = copyout(dest, names, bytes);
    free(names);
    return rc < 0 ? rc : (long)bytes;
}
