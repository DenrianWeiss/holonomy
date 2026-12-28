#include "storage-path.h"
static int vfs_node_selinux_label(const struct file *f, char out[256]) __attribute__((unused));
// The user namespace lives only on writable, in-memory guest inodes. Never
// translate a user xattr to a SELinux context or modify a host inode.
struct user_attr {
    const struct file *file;
    char key[256];
    unsigned char bytes[256];
    size_t length;
};
static struct user_attr attrs[4096];
static long user_attr_call(const struct file *f, const char *key, long nr, uint64_t *x) {
    if (!f)
        return -2;
    if (!key[5])
        return -22;
    if (strlen(key) > 255)
        return -34;
    int writing = nr <= FL_fsetxattr;
    int removing = nr >= FL_removexattr;
    if (!mutable_node(f) && !backing(f))
        return writing || removing ? -30 : -61;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (!storage_child(f->path) && strncmp(f->path, "/tmp/", 5))
        return -95;
    int index = param_index(f);
    unsigned fuid = index >= 0 ? params[index].uid : 0;
    unsigned fgid = index >= 0 ? params[index].gid : gid;
    int group_match = gid == fgid || guest_supplementary_group(fgid);
    unsigned bits = f->mode >> (uid == fuid ? 6 : group_match ? 3 : 0);
    if (uid && !(bits & (writing || removing ? 2 : 4)))
        return -13;
    struct user_attr *vacant = NULL, *a = NULL;
    for (size_t i = 0; i < 4096; i++) {
        if (!attrs[i].file && !vacant)
            vacant = attrs + i;
        if (attrs[i].file == f && !strcmp(attrs[i].key, key)) {
            a = attrs + i;
            break;
        }
    }
    if (writing) {
        if (x[4] > 2)
            return -22;
        if (a && x[4] == 1)
            return -17;
        if (!a && x[4] == 2)
            return -61;
        if (!a)
            a = vacant;
        if (!a)
            return -28;
        if (x[3] > sizeof a->bytes)
            return -7;
        unsigned char value[256];
        if (x[3] && __arch_copy_from_user(value, (void *)x[2], x[3]))
            return -14;
        a->file = f;
        strcpy(a->key, key);
        a->length = x[3];
        memcpy(a->bytes, value, a->length);
        return 0;
    }
    if (!a)
        return -61;
    if (removing) {
        memset(a, 0, sizeof *a);
        return 0;
    }
    if (!x[3])
        return a->length;
    if (x[3] < a->length)
        return -34;
    long rc = copyout(x[2], a->bytes, a->length);
    return rc < 0 ? -14 : rc;
}

#include "ipc28-xattr.inc"
