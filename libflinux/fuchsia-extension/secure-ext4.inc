// SPDX-License-Identifier: GPL-2.0-only
// Native supervisor side of the /sec_storage ext4 volume (ram2 mounted at
// /fl-secure). Runs only on the volume server thread via fl_volume_io.
// Never trusts guest paths: only validated relative paths below /fl-secure and
// mount containment (kp.mount == secure_mnt) are accepted.

#define SEC_SLOT_MAX 256
#define SEC_MOUNT_ROOT "/fl-secure"
#define SEC_BLOCK_SIZE 4096u

struct sec_slot {
    uint64_t ticket;
    void *file;
    unsigned append;
    char rel[FL_EXT4_PATH_MAX];
};
static struct sec_slot sec_slots[SEC_SLOT_MAX];
static uint64_t sec_ticket_seq;
static void *secure_mnt;
static int secure_mounted;

static int secure_ext4_bind(void) {
    struct kernel_path root;
    int rc = fs.kern_path(SEC_MOUNT_ROOT, 1, &root);
    if (rc)
        return rc;
    secure_mnt = root.mount;
    fs.path_put(&root);
    secure_mounted = secure_mnt != NULL;
    return secure_mounted ? 0 : -ENODEV;
}

static struct sec_slot *sec_slot_find(uint64_t id) {
    if (id < FL_EXT4_TICKET_BASE)
        return NULL;
    for (unsigned i = 0; i < SEC_SLOT_MAX; ++i)
        if (sec_slots[i].ticket == id && sec_slots[i].file)
            return &sec_slots[i];
    return NULL;
}

static struct sec_slot *sec_slot_new(void) {
    for (unsigned i = 0; i < SEC_SLOT_MAX; ++i)
        if (!sec_slots[i].file && !sec_slots[i].ticket)
            return &sec_slots[i];
    return NULL;
}

static long sec_full_path(const char *rel, char *full, size_t cap) {
    if (!fl_ext4_rel_valid(rel))
        return -EINVAL;
    if (!strcmp(rel, ".")) {
        if (cap <= strlen(SEC_MOUNT_ROOT))
            return -ENAMETOOLONG;
        strcpy(full, SEC_MOUNT_ROOT);
        return 0;
    }
    int n = snprintf(full, cap, "%s/%s", SEC_MOUNT_ROOT, rel);
    return n < 0 || (size_t)n >= cap ? -ENAMETOOLONG : 0;
}

// Resolve rel under /fl-secure and require the resolved mount to be secure_mnt,
// so symlinks or '..' cannot reach another filesystem or the supervisor root.
static long sec_kern_contained(const char *rel, int follow, struct kernel_path *kp) {
    char full[FL_EXT4_PATH_MAX + 64];
    long rc = sec_full_path(rel, full, sizeof full);
    if (rc)
        return rc;
    rc = fs.kern_path(full, follow ? 1 : 0, kp);
    if (!rc && kp->mount != secure_mnt) {
        fs.path_put(kp);
        return -ELOOP;
    }
    return rc;
}

static long sec_parent_contained(const char *rel) {
    char full[FL_EXT4_PATH_MAX + 64];
    long rc = sec_full_path(rel, full, sizeof full);
    if (rc)
        return rc;
    if (!strcmp(rel, "."))
        return -EBUSY;
    char *slash = strrchr(full, '/');
    if (!slash)
        return -EINVAL;
    *slash = 0;
    struct kernel_path pkp;
    rc = fs.kern_path(full, 1, &pkp);
    if (!rc && pkp.mount != secure_mnt) {
        fs.path_put(&pkp);
        return -ELOOP;
    }
    if (!rc) {
        uint64_t stat[32] = {0};
        rc = fs.vfs_getattr(&pkp, stat, 0x7ff, 0);
        uint16_t mode = 0;
        memcpy(&mode, (const unsigned char *)stat + 4, sizeof mode);
        if (!rc && (mode >> 12) != 4)
            rc = -ENOTDIR;
        fs.path_put(&pkp);
    }
    return rc;
}

static long sec_fill_stat_kp(const struct kernel_path *kp, struct fl_ext4_stat *out) {
    uint64_t kb[32] = {0};
    long rc = fs.vfs_getattr(kp, kb, 0x7ff, 0);
    if (rc)
        return rc;
    const unsigned char *p = (const unsigned char *)kb;
    memset(out, 0, sizeof *out);
    uint16_t mode = 0;
    memcpy(&mode, p + 4, sizeof mode);
    out->mode = mode;
    memcpy(&out->nlink, p + 8, 4);
    memcpy(&out->blksize, p + 12, 4);
    memcpy(&out->ino, p + 32, 8);
    memcpy(&out->dev, p + 40, 4);
    memcpy(&out->rdev, p + 44, 4);
    memcpy(&out->uid, p + 48, 4);
    memcpy(&out->gid, p + 52, 4);
    memcpy(&out->size, p + 56, 8);
    memcpy(&out->atime_sec, p + 64, 8);
    memcpy(&out->atime_nsec, p + 72, 8);
    memcpy(&out->mtime_sec, p + 80, 8);
    memcpy(&out->mtime_nsec, p + 88, 8);
    memcpy(&out->ctime_sec, p + 96, 8);
    memcpy(&out->ctime_nsec, p + 104, 8);
    memcpy(&out->blocks, p + 128, 8);
    return 0;
}

static long sec_block_io(int write, uint64_t offset, size_t len, void *buf) {
    uint64_t capacity = (uint64_t)FL_VOLUME_BLOCKS * 4096ULL;
    if (!secure_disk || offset > capacity || len > capacity - offset)
        return -EINVAL;
    if (!len)
        return write ? 0 : 0;
    unsigned char *b = buf;
    size_t done = 0;
    while (done < len) {
        uint64_t off = offset + done, block = off / SEC_BLOCK_SIZE;
        unsigned in_off = (unsigned)(off % SEC_BLOCK_SIZE);
        size_t chunk = SEC_BLOCK_SIZE - in_off;
        if (chunk > len - done)
            chunk = len - done;
        struct buffer *bh = fs.__bread_gfp(secure_disk->bdev, block, SEC_BLOCK_SIZE, 0);
        if (!bh || bh->size != SEC_BLOCK_SIZE || !bh->data) {
            if (bh)
                fs.__brelse(bh);
            return done && !write ? (long)done : -EIO;
        }
        long rc = 0;
        if (write) {
            memcpy((unsigned char *)bh->data + in_off, b + done, chunk);
            fs.mark_buffer_dirty(bh);
            rc = fs.sync_dirty_buffer(bh);
        } else
            memcpy(b + done, (const unsigned char *)bh->data + in_off, chunk);
        fs.__brelse(bh);
        if (rc < 0)
            return done && !write ? (long)done : rc;
        done += chunk;
    }
    return write ? 0 : (long)len;
}

// Mirrors unlink_object's native kern_path_locked/vfs_unlink/vfs_rmdir sequence:
// init_unlink/do_unlinkat is intercepted by a liblinux PAL override.
static long sec_unlink_full(const char *full, int is_dir) {
    struct kernel_path root, parent;
    int rc = fs.kern_path(SEC_MOUNT_ROOT, 1, &root);
    if (rc)
        return rc;
    rc = fs.mnt_want_write(root.mount);
    if (!rc) {
        void *child = fs.kern_path_locked(full, &parent);
        rc = (int)file_error(child);
        if (rc) {
            fs.mnt_drop_write(root.mount);
        } else {
            void *dir, *inode;
            memcpy(&dir, (char *)parent.dentry + 0x30, sizeof dir);
            memcpy(&inode, (char *)child + 0x30, sizeof inode);
            rc = parent.mount != secure_mnt ? -ELOOP : !inode ? -ENOENT :
                 is_dir ? fs.vfs_rmdir(identity_map, dir, child) :
                          fs.vfs_unlink(identity_map, dir, child, NULL);
            fs.done_path_create(&parent, child);
        }
    }
    fs.path_put(&root);
    return rc;
}

struct sec_dir_list {
    _Bool (*actor)(struct sec_dir_list *, const char *, int, int64_t, uint64_t, unsigned);
    int64_t pos;
    uint64_t start, next, seen;
    unsigned char *out;
    size_t cap, used;
    unsigned stop, error;
};

static _Bool sec_dir_emit(struct sec_dir_list *ctx, const char *name, int namelen,
                          int64_t off, uint64_t ino, unsigned type) {
    (void)off;
    if (ctx->stop || ctx->error)
        return 0;
    uint64_t ord = ++ctx->seen;
    if (ord <= ctx->start)
        return 1;
    if (!name || namelen <= 0 || namelen > 255) {
        ctx->error = EIO;
        ctx->stop = 1;
        return 0;
    }
    unsigned reclen = (19u + (unsigned)namelen + 1u + 7u) & ~7u;
    if ((size_t)reclen > ctx->cap - ctx->used) {
        if (!ctx->used)
            ctx->error = EINVAL;
        ctx->next = ord - 1;
        ctx->stop = 1;
        return 0;
    }
    unsigned char *e = ctx->out + ctx->used;
    memset(e, 0, reclen);
    uint64_t cookie = ord;
    uint16_t rl = (uint16_t)reclen;
    memcpy(e, &ino, 8);
    memcpy(e + 8, &cookie, 8);
    memcpy(e + 16, &rl, 2);
    e[18] = (unsigned char)(type & 15u);
    memcpy(e + 19, name, (size_t)namelen);
    ctx->used += reclen;
    ctx->next = ord;
    return 1;
}

struct sec_iattr {
    uint32_t valid;
    uint16_t mode, pad0;
    uint32_t uid, gid;
    int64_t size, asec, ansec, msec, mnsec, csec, cnsec;
};
_Static_assert(offsetof(struct sec_iattr, asec) == 24 &&
               offsetof(struct sec_iattr, msec) == 40, "Huawei 6.6 iattr layout");

static long sec_do_stat(uint64_t id, uint64_t offset, void *buf) {
    struct fl_ext4_stat st;
    struct kernel_path kp;
    long rc;
    if (id >= FL_EXT4_TICKET_BASE) {
        const struct sec_slot *slot = sec_slot_find(id);
        if (!slot)
            return -EBADF;
        char full[FL_EXT4_PATH_MAX + 64];
        rc = sec_full_path(slot->rel, full, sizeof full);
        if (rc)
            return rc;
        rc = fs.kern_path(full, 1, &kp);
        if (rc)
            return rc;
        if (kp.mount != secure_mnt) {
            fs.path_put(&kp);
            return -ELOOP;
        }
        rc = sec_fill_stat_kp(&kp, &st);
        fs.path_put(&kp);
        if (rc)
            return rc;
        memcpy(buf, &st, sizeof st);
        return 0;
    }
    const struct fl_ext4_path_arg *a = buf;
    char rel[FL_EXT4_PATH_MAX];
    memcpy(rel, a->path, sizeof rel);
    if (!fl_ext4_rel_valid(rel))
        return -EINVAL;
    rc = sec_kern_contained(rel, !(offset & FL_EXT4_AT_SYMLINK_NOFOLLOW), &kp);
    if (rc)
        return rc;
    rc = sec_fill_stat_kp(&kp, &st);
    fs.path_put(&kp);
    if (rc)
        return rc;
    memcpy(buf, &st, sizeof st);
    return 0;
}

static long sec_do_open(void *buf) {
    const struct fl_ext4_open_arg *a = buf;
    uint32_t flags = a->flags, mode = a->mode;
    char rel[FL_EXT4_PATH_MAX];
    memcpy(rel, a->path, sizeof rel);
    if (!fl_ext4_rel_valid(rel) || (flags & ~FL_EXT4_OPEN_MASK) || mode > 07777)
        return -EINVAL;
    if (!strcmp(rel, ".")) {
        struct kernel_path kp;
        long crc = sec_kern_contained(rel, 1, &kp);
        if (crc)
            return crc;
        fs.path_put(&kp);
    } else {
        struct kernel_path kp;
        long crc = sec_kern_contained(rel, !(flags & FL_EXT4_O_NOFOLLOW), &kp);
        if (!crc)
            fs.path_put(&kp);
        else if (crc == -ENOENT && (flags & FL_EXT4_O_CREAT))
            crc = sec_parent_contained(rel);
        if (crc)
            return crc;
    }
    struct kernel_path root;
    long rc = fs.kern_path(SEC_MOUNT_ROOT, 1, &root);
    if (rc)
        return rc;
    void *f = fs.file_open_root(&root, rel,
                                (int)((flags & FL_EXT4_OPEN_MASK) | FL_EXT4_O_LARGEFILE),
                                (unsigned short)(mode & 0777));
    fs.path_put(&root);
    long err = file_error(f);
    if (err)
        return err;
    struct sec_slot *slot = sec_slot_new();
    if (!slot) {
        fs.__fput_sync(f);
        return -ENFILE;
    }
    uint64_t ticket;
    do {
        ticket = FL_EXT4_TICKET_BASE + ++sec_ticket_seq;
    } while (sec_slot_find(ticket));
    slot->ticket = ticket;
    slot->file = f;
    slot->append = !!(flags & FL_EXT4_O_APPEND);
    strcpy(slot->rel, rel);
    memcpy(buf, &ticket, sizeof ticket);
    return 0;
}

static long sec_do_read(struct sec_slot *slot, uint64_t offset, size_t len, void *buf) {
    if (!len)
        return 0;
    int64_t pos = (int64_t)offset;
    return fs.kernel_read(slot->file, buf, len, &pos);
}

static long sec_do_write(struct sec_slot *slot, uint64_t offset, size_t len, const void *buf) {
    if (!len)
        return 0;
    int64_t pos = (int64_t)offset;
    if (slot->append) {
        char full[FL_EXT4_PATH_MAX + 64];
        struct kernel_path kp;
        long rc = sec_full_path(slot->rel, full, sizeof full);
        if (!rc)
            rc = fs.kern_path(full, 1, &kp);
        if (rc)
            return rc;
        if (kp.mount != secure_mnt) {
            fs.path_put(&kp);
            return -ELOOP;
        }
        struct fl_ext4_stat st;
        rc = sec_fill_stat_kp(&kp, &st);
        fs.path_put(&kp);
        if (rc)
            return rc;
        pos = (int64_t)st.size;
    }
    grow_file_pool((uint64_t)pos + len);
    size_t done = 0;
    while (done < len) {
        long w = fs.kernel_write(slot->file, (const char *)buf + done, len - done, &pos);
        if (w <= 0)
            return w < 0 ? w : -EIO;
        done += (size_t)w;
    }
    return 0;
}

static long sec_do_readdir(struct sec_slot *slot, uint64_t start, size_t len, void *buf) {
    if (!iterate_usb)
        return -ENOSYS;
    struct kernel_path root;
    long rc = fs.kern_path(SEC_MOUNT_ROOT, 1, &root);
    if (rc)
        return rc;
    void *f = fs.file_open_root(&root, slot->rel, FL_EXT4_O_DIRECTORY, 0);
    fs.path_put(&root);
    long err = file_error(f);
    if (err)
        return err;
    struct sec_dir_list ctx = {.actor = sec_dir_emit, .start = start, .next = start,
                               .out = (unsigned char *)buf + 8, .cap = len - 8};
    for (;;) {
        uint64_t before = ctx.seen;
        rc = iterate_usb(f, &ctx);
        if (rc || ctx.error || ctx.stop || ctx.seen == before)
            break;
    }
    fs.__fput_sync(f);
    if (rc)
        return rc;
    if (ctx.error)
        return -(int)ctx.error;
    uint64_t next = ctx.next;
    memcpy(buf, &next, 8);
    return (long)(8 + ctx.used);
}

static long sec_do_utimes(const void *buf) {
    const struct fl_ext4_utimes_arg *a = buf;
    char rel[FL_EXT4_PATH_MAX];
    memcpy(rel, a->path, sizeof rel);
    int64_t sec0 = a->sec0, nsec0 = a->nsec0, sec1 = a->sec1, nsec1 = a->nsec1;
    uint32_t flags = a->flags;
    if (!fl_ext4_rel_valid(rel) || (flags & ~FL_EXT4_AT_SYMLINK_NOFOLLOW))
        return -EINVAL;
    int ok0 = nsec0 == FL_EXT4_UTIME_NOW || nsec0 == FL_EXT4_UTIME_OMIT ||
              (nsec0 >= 0 && nsec0 < 1000000000LL);
    int ok1 = nsec1 == FL_EXT4_UTIME_NOW || nsec1 == FL_EXT4_UTIME_OMIT ||
              (nsec1 >= 0 && nsec1 < 1000000000LL);
    if (!ok0 || !ok1)
        return -EINVAL;
    struct kernel_path kp;
    long rc = sec_kern_contained(rel, !(flags & FL_EXT4_AT_SYMLINK_NOFOLLOW), &kp);
    if (rc)
        return rc;
    int64_t now[2] = {0, 0};
    if (fs.ktime_get_real_ts64)
        fs.ktime_get_real_ts64(now);
    struct sec_iattr ia;
    memset(&ia, 0, sizeof ia);
    ia.valid = 0x10u | 0x20u | 0x40u;
    ia.csec = now[0];
    ia.cnsec = now[1];
    if (nsec0 == FL_EXT4_UTIME_OMIT)
        ia.valid &= ~0x10u;
    else if (nsec0 == FL_EXT4_UTIME_NOW) {
        ia.asec = now[0];
        ia.ansec = now[1];
    } else {
        ia.asec = sec0;
        ia.ansec = nsec0;
    }
    if (nsec1 == FL_EXT4_UTIME_OMIT)
        ia.valid &= ~0x20u;
    else if (nsec1 == FL_EXT4_UTIME_NOW) {
        ia.msec = now[0];
        ia.mnsec = now[1];
    } else {
        ia.msec = sec1;
        ia.mnsec = nsec1;
    }
    rc = fs.mnt_want_write(kp.mount);
    if (!rc) {
        rc = fs.notify_change(identity_map, kp.dentry, &ia, NULL);
        fs.mnt_drop_write(kp.mount);
    }
    fs.path_put(&kp);
    return rc;
}

static long sec_xrel(uint64_t id, const char *arg_path, char *rel) {
    if (id >= FL_EXT4_TICKET_BASE) {
        const struct sec_slot *slot = sec_slot_find(id);
        if (!slot)
            return -EBADF;
        strcpy(rel, slot->rel);
        return 0;
    }
    if (id != 1)
        return -EINVAL;
    memcpy(rel, arg_path, FL_EXT4_PATH_MAX);
    return fl_ext4_rel_valid(rel) ? 0 : -EINVAL;
}

long secure_ext4_io(unsigned op, uint64_t id, uint64_t offset, void *buf, size_t len) {
    if (!secure_mounted)
        return -ENODEV;
    switch (op) {
    case FL_EXT4_INFO: {
        struct fl_ext4_info inf = {(uint64_t)FL_VOLUME_BLOCKS * 4096ULL, SEC_BLOCK_SIZE,
                                   FL_EXT4_BLOCKS, 0};
        memcpy(buf, &inf, sizeof inf);
        return 0;
    }
    case FL_EXT4_BREAD:
        return sec_block_io(0, offset, len, buf);
    case FL_EXT4_BWRITE:
        return sec_block_io(1, offset, len, buf);
    case FL_EXT4_STAT:
        return sec_do_stat(id, offset, buf);
    case FL_EXT4_OPEN:
        return sec_do_open(buf);
    case FL_EXT4_READ: {
        struct sec_slot *slot = sec_slot_find(id);
        return slot ? sec_do_read(slot, offset, len, buf) : -EBADF;
    }
    case FL_EXT4_WRITE: {
        struct sec_slot *slot = sec_slot_find(id);
        return slot ? sec_do_write(slot, offset, len, buf) : -EBADF;
    }
    case FL_EXT4_CLOSE: {
        struct sec_slot *slot = sec_slot_find(id);
        if (!slot)
            return -EBADF;
        fs.__fput_sync(slot->file);
        memset(slot, 0, sizeof *slot);
        return 0;
    }
    case FL_EXT4_FSYNC: {
        struct sec_slot *slot = sec_slot_find(id);
        return slot ? fs.vfs_fsync(slot->file, 0) : -EBADF;
    }
    case FL_EXT4_FTRUNC: {
        struct sec_slot *slot = sec_slot_find(id);
        if (!slot)
            return -EBADF;
        char full[FL_EXT4_PATH_MAX + 64];
        struct kernel_path kp;
        long rc = sec_full_path(slot->rel, full, sizeof full);
        if (!rc)
            rc = fs.kern_path(full, 1, &kp);
        if (rc)
            return rc;
        if (kp.mount != secure_mnt) {
            fs.path_put(&kp);
            return -ELOOP;
        }
        rc = fs.mnt_want_write(kp.mount);
        if (!rc) {
            rc = fs.do_truncate(identity_map, kp.dentry, (int64_t)offset, 0, slot->file);
            fs.mnt_drop_write(kp.mount);
        }
        fs.path_put(&kp);
        return rc;
    }
    case FL_EXT4_READDIR: {
        struct sec_slot *slot = sec_slot_find(id);
        return slot ? sec_do_readdir(slot, offset, len, buf) : -EBADF;
    }
    case FL_EXT4_MKDIR: {
        const struct fl_ext4_path_arg *a = buf;
        char rel[FL_EXT4_PATH_MAX];
        memcpy(rel, a->path, sizeof rel);
        if (!fl_ext4_rel_valid(rel) || (offset & ~07777ULL))
            return -EINVAL;
        long rc = sec_parent_contained(rel);
        char full[FL_EXT4_PATH_MAX + 64];
        if (rc || (rc = sec_full_path(rel, full, sizeof full)))
            return rc;
        return fs.init_mkdir(full, (unsigned short)offset);
    }
    case FL_EXT4_UNLINK: {
        const struct fl_ext4_path_arg *a = buf;
        char rel[FL_EXT4_PATH_MAX];
        memcpy(rel, a->path, sizeof rel);
        if (!fl_ext4_rel_valid(rel) || (offset && offset != FL_EXT4_AT_REMOVEDIR))
            return -EINVAL;
        if (!strcmp(rel, "."))
            return -EBUSY;
        long rc = sec_parent_contained(rel);
        char full[FL_EXT4_PATH_MAX + 64];
        if (rc || (rc = sec_full_path(rel, full, sizeof full)))
            return rc;
        return sec_unlink_full(full, offset != 0);
    }
    case FL_EXT4_CHMOD: {
        const struct fl_ext4_path_arg *a = buf;
        char rel[FL_EXT4_PATH_MAX], full[FL_EXT4_PATH_MAX + 64];
        memcpy(rel, a->path, sizeof rel);
        if (!fl_ext4_rel_valid(rel) || (offset & ~07777ULL))
            return -EINVAL;
        struct kernel_path kp;
        long rc = sec_kern_contained(rel, 1, &kp);
        if (rc)
            return rc;
        fs.path_put(&kp);
        if ((rc = sec_full_path(rel, full, sizeof full)))
            return rc;
        return fs.init_chmod(full, (unsigned short)offset);
    }
    case FL_EXT4_CHOWN: {
        const struct fl_ext4_chown_arg *a = buf;
        char rel[FL_EXT4_PATH_MAX], full[FL_EXT4_PATH_MAX + 64];
        memcpy(rel, a->path, sizeof rel);
        if (!fl_ext4_rel_valid(rel) || (a->flags & ~(uint32_t)FL_EXT4_AT_SYMLINK_NOFOLLOW))
            return -EINVAL;
        int nofollow = (a->flags & FL_EXT4_AT_SYMLINK_NOFOLLOW) != 0;
        struct kernel_path kp;
        long rc = sec_kern_contained(rel, !nofollow, &kp);
        if (rc)
            return rc;
        fs.path_put(&kp);
        if ((rc = sec_full_path(rel, full, sizeof full)))
            return rc;
        return fs.init_chown(full, a->uid, a->gid, nofollow ? (int)FL_EXT4_AT_SYMLINK_NOFOLLOW : 0);
    }
    case FL_EXT4_UTIMES:
        return sec_do_utimes(buf);
    case FL_EXT4_RENAME: {
        const struct fl_ext4_rename_arg *a = buf;
        char old_rel[FL_EXT4_PATH_MAX], new_rel[FL_EXT4_PATH_MAX];
        memcpy(old_rel, a->old_path, sizeof old_rel);
        memcpy(new_rel, a->new_path, sizeof new_rel);
        if (!fl_ext4_rel_valid(old_rel) || !fl_ext4_rel_valid(new_rel))
            return -EINVAL;
        if (!strcmp(old_rel, ".") || !strcmp(new_rel, "."))
            return -EBUSY;
        long rc = sec_parent_contained(old_rel);
        if (rc)
            return rc;
        rc = sec_parent_contained(new_rel);
        if (rc)
            return rc;
        char old_full[FL_EXT4_PATH_MAX + 64], new_full[FL_EXT4_PATH_MAX + 64];
        if ((rc = sec_full_path(old_rel, old_full, sizeof old_full)) ||
            (rc = sec_full_path(new_rel, new_full, sizeof new_full)))
            return rc;
        void *fn_old = fs.getname_kernel(old_full);
        long err = file_error(fn_old);
        if (err)
            return err;
        void *fn_new = fs.getname_kernel(new_full);
        err = file_error(fn_new);
        if (err) {
            fs.putname(fn_old);
            return err;
        }
        return fs.do_renameat2(-100, fn_old, -100, fn_new, (unsigned)offset);
    }
    case FL_EXT4_SYMLINK: {
        const struct fl_ext4_symlink_arg *a = buf;
        char rel[FL_EXT4_PATH_MAX], full[FL_EXT4_PATH_MAX + 64];
        memcpy(rel, a->path, sizeof rel);
        char target[FL_EXT4_PATH_MAX];
        memcpy(target, a->target, sizeof target);
        if (!fl_ext4_rel_valid(rel) || !target[0] || !fl_ext4_str_ok(target, sizeof target))
            return -EINVAL;
        if (!link_usb)
            return -ENOSYS;
        long rc = sec_parent_contained(rel);
        if (rc || (rc = sec_full_path(rel, full, sizeof full)))
            return rc;
        return link_usb(target, full);
    }
    case FL_EXT4_STATFS: {
        struct kernel_path root;
        long rc = fs.kern_path(SEC_MOUNT_ROOT, 1, &root);
        if (rc)
            return rc;
        struct guest_statfs st;
        memset(&st, 0, sizeof st);
        rc = fs.vfs_statfs(&root, &st);
        fs.path_put(&root);
        if (rc)
            return rc;
        st.type = 0xEF53;
        memcpy(buf, &st, sizeof st);
        return 0;
    }
    case FL_EXT4_XGET:
    case FL_EXT4_XLIST: {
        const struct fl_ext4_xget_arg *a = buf;
        uint32_t max_out = a->max_out, flags = a->flags;
        char name[128], rel[FL_EXT4_PATH_MAX];
        memcpy(name, a->name, sizeof name);
        long rc = sec_xrel(id, a->path, rel);
        if (rc)
            return rc;
        if (max_out > FL_EXT4_BULK_SIZE || (flags & ~(uint32_t)FL_EXT4_AT_SYMLINK_NOFOLLOW))
            return -EINVAL;
        if (op == FL_EXT4_XGET && (!name[0] || !fl_ext4_str_ok(name, sizeof name)))
            return -EINVAL;
        struct kernel_path kp;
        rc = sec_kern_contained(rel, !(flags & FL_EXT4_AT_SYMLINK_NOFOLLOW), &kp);
        if (rc)
            return rc;
        long n = op == FL_EXT4_XGET ?
            fs.vfs_getxattr(identity_map, kp.dentry, name, buf, max_out) :
            fs.vfs_listxattr(kp.dentry, buf, max_out);
        fs.path_put(&kp);
        return n;
    }
    case FL_EXT4_XSET: {
        const struct fl_ext4_xset_arg *a = buf;
        uint32_t size = a->size, flags = a->flags;
        char name[128], rel[FL_EXT4_PATH_MAX];
        memcpy(name, a->name, sizeof name);
        long rc = sec_xrel(id, a->path, rel);
        if (rc)
            return rc;
        uint32_t xflags = flags & 0xffu;
        if (size > FL_EXT4_XATTR_VALUE_MAX || xflags > 2 || (flags & ~(0xffu | FL_EXT4_AT_SYMLINK_NOFOLLOW)) ||
            !name[0] || !fl_ext4_str_ok(name, sizeof name))
            return -EINVAL;
        struct kernel_path kp;
        rc = sec_kern_contained(rel, !(flags & FL_EXT4_AT_SYMLINK_NOFOLLOW), &kp);
        if (rc)
            return rc;
        rc = fs.mnt_want_write(kp.mount);
        if (!rc) {
            rc = fs.vfs_setxattr(identity_map, kp.dentry, name, a->val, size, (int)xflags);
            fs.mnt_drop_write(kp.mount);
        }
        fs.path_put(&kp);
        return rc;
    }
    case FL_EXT4_XREMOVE: {
        const struct fl_ext4_xget_arg *a = buf;
        uint32_t flags = a->flags;
        char name[128], rel[FL_EXT4_PATH_MAX];
        memcpy(name, a->name, sizeof name);
        long rc = sec_xrel(id, a->path, rel);
        if (rc)
            return rc;
        if (!name[0] || !fl_ext4_str_ok(name, sizeof name) ||
            (flags & ~(uint32_t)FL_EXT4_AT_SYMLINK_NOFOLLOW))
            return -EINVAL;
        struct kernel_path kp;
        rc = sec_kern_contained(rel, !(flags & FL_EXT4_AT_SYMLINK_NOFOLLOW), &kp);
        if (rc)
            return rc;
        rc = fs.mnt_want_write(kp.mount);
        if (!rc) {
            rc = fs.vfs_removexattr(identity_map, kp.dentry, name);
            fs.mnt_drop_write(kp.mount);
        }
        fs.path_put(&kp);
        return rc;
    }
    case FL_EXT4_READLINK: {
        char rel[FL_EXT4_PATH_MAX];
        if (id >= FL_EXT4_TICKET_BASE) {
            const struct sec_slot *slot = sec_slot_find(id);
            if (!slot)
                return -EBADF;
            strcpy(rel, slot->rel);
        } else {
            memcpy(rel, ((const struct fl_ext4_path_arg *)buf)->path, sizeof rel);
        }
        if (!fl_ext4_rel_valid(rel))
            return -EINVAL;
        struct kernel_path kp;
        long rc = sec_kern_contained(rel, 0, &kp);
        if (rc)
            return rc;
        long n = fs.vfs_readlink(kp.dentry, buf, (int)offset);
        fs.path_put(&kp);
        return n;
    }
    default:
        return -EINVAL;
    }
}

static void sec_ext4_close_all(void) {
    for (unsigned i = 0; i < SEC_SLOT_MAX; ++i)
        if (sec_slots[i].file) {
            fs.__fput_sync(sec_slots[i].file);
            memset(&sec_slots[i], 0, sizeof sec_slots[i]);
        }
}
