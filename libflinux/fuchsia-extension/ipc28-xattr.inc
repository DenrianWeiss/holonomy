// Linux fs/xattr.c security.sehash handling: arbitrary security.* blobs live in
// the filesystem xattr store and read back -ENODATA when absent (not EOPNOTSUPP).
// libselinux restorecon caches a 20-byte hash here; bounded slots hold up to 64B.
struct sehash_slot {
    const struct file *node;
    unsigned length;
    unsigned char bytes[64];
};
static struct sehash_slot sehash_slots[512];

static int sehash_slot_index(const struct file *node, int create) {
    if (!node)
        return -1;
    int vacant = -1;
    for (unsigned i = 0; i < sizeof sehash_slots / sizeof *sehash_slots; ++i) {
        if (!sehash_slots[i].node && vacant < 0)
            vacant = (int)i;
        if (sehash_slots[i].node == node)
            return (int)i;
    }
    return create ? vacant : -1;
}

static int sehash_present(const struct file *node) __attribute__((unused));
static int sehash_present(const struct file *node) {
    return sehash_slot_index(node, 0) >= 0;
}

static long sehash_xattr_call(const struct file *f, long nr, uint64_t *x) __attribute__((unused));
static long sehash_xattr_call(const struct file *f, long nr, uint64_t *x) {
    if (!f)
        return -2;
    int is_get = nr == FL_getxattr || nr == FL_lgetxattr || nr == FL_fgetxattr;
    int is_set = nr == FL_setxattr || nr == FL_lsetxattr || nr == FL_fsetxattr;
    int is_rm = nr == FL_removexattr || nr == FL_lremovexattr || nr == FL_fremovexattr;
    if (!is_get && !is_set && !is_rm)
        return -95;
    if (!is_get) {
        unsigned pid = 0, uid = 0, gid = 0;
        guest_ids(&pid, &uid, &gid);
        int pi = param_index(f);
        unsigned fuid = pi >= 0 ? params[pi].uid : uid;
        unsigned fgid = pi >= 0 ? params[pi].gid : gid;
        unsigned bits = f->mode >> (uid == fuid ? 6 : (gid == fgid || guest_supplementary_group(fgid)) ? 3 : 0);
        if (uid && !(bits & 2) && !guest_fowner_capable())
            return -13; // -EACCES ordinary setattr permission
    }
    if (is_set) {
        if (x[4] > 2)
            return -22;
        if (x[3] > sizeof sehash_slots[0].bytes)
            return -7;
    }
    int existing = sehash_slot_index(f, 0);
    if (is_set) {
        if (existing >= 0 && x[4] == 1)
            return -17; // -EEXIST
        if (existing < 0 && x[4] == 2)
            return -61; // -ENODATA
    }
    int slot = is_set ? (existing >= 0 ? existing : sehash_slot_index(f, 1)) : existing;
    if (is_get) {
        if (slot < 0)
            return -61; // -ENODATA when the inode has no stored sehash xattr
        unsigned length = sehash_slots[slot].length;
        if (!x[3])
            return length;
        if (x[3] < length)
            return -34; // -ERANGE, never truncate
        long rc = copyout(x[2], sehash_slots[slot].bytes, length);
        return rc < 0 ? -14 : rc;
    }
    if (is_rm) {
        if (slot < 0)
            return -61;
        memset(&sehash_slots[slot], 0, sizeof sehash_slots[slot]);
        return 0;
    }
    if (slot < 0)
        return -28; // -ENOSPC
    unsigned char value[sizeof sehash_slots[0].bytes];
    if (x[3] && (!x[2] || __arch_copy_from_user(value, (void *)x[2], x[3])))
        return -14;
    memset(&sehash_slots[slot], 0, sizeof sehash_slots[slot]);
    if (x[3])
        memcpy(sehash_slots[slot].bytes, value, x[3]);
    sehash_slots[slot].node = f;
    sehash_slots[slot].length = (unsigned)x[3];
    return 0;
}
