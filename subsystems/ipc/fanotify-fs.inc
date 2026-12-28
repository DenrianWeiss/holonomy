// SPDX-License-Identifier: GPL-2.0-only
// FAN_MARK_FILESYSTEM covers the shared workspace superblock. Allocate a
// directory handle lazily on first report, not once per event. The pathname
// index follows subtree renames. The id index is stable until unlink/flush.
enum { FAN_BUCKETS = 256 };
struct fan_dir {
    struct fan_dir *path_next, *id_next;
    uint64_t id;
    char path[512];
};
struct fan_fs {
    unsigned mask;
    struct fan_dir *path[FAN_BUCKETS], *id[FAN_BUCKETS];
};
static unsigned fan_hash(const char *path, size_t len) {
    unsigned h = 0;
    for (size_t i = 0; i < len; i++)
        h = h * 33u + (unsigned char)path[i];
    return h % FAN_BUCKETS;
}
static struct fan_dir **fan_index(struct fan_fs *fs, const char *path, size_t len) {
    struct fan_dir **p = &fs->path[fan_hash(path, len)];
    while (*p && (strncmp((*p)->path, path, len) || (*p)->path[len]))
        p = &(*p)->path_next;
    return p;
}
static uint64_t fan_dir_id(struct fan_fs *fs, const char *path, size_t len) {
    struct fan_dir **p = fan_index(fs, path, len);
    if (*p)
        return (*p)->id;
    struct fan_dir *d = calloc(1, sizeof *d);
    if (!d)
        return 0;
    memcpy(d->path, path, len);
    d->id = ++fan_object;
    unsigned bucket = d->id % FAN_BUCKETS;
    d->id_next = fs->id[bucket];
    fs->id[bucket] = d;
    *p = d;
    return d->id;
}
static void fan_drop_dir(struct fan_fs *fs, struct fan_dir **slot) {
    struct fan_dir *d = *slot;
    *slot = d->path_next;
    struct fan_dir **p = &fs->id[d->id % FAN_BUCKETS];
    while (*p != d)
        p = &(*p)->id_next;
    *p = d->id_next;
    free(d);
}
static void fan_move_dirs(struct fan_fs *fs, const char *path, const char *dest) {
    size_t n = strlen(path), len = strlen(dest);
    struct fan_dir *pending = NULL;
    for (unsigned i = 0; i < FAN_BUCKETS; i++) {
        struct fan_dir **slot = &fs->path[i];
        while (*slot) {
            struct fan_dir *d = *slot;
            if (strncmp(d->path, path, n) || (d->path[n] && d->path[n] != '/')) {
                slot = &d->path_next;
                continue;
            }
            size_t tail = strlen(d->path + n) + 1;
            if (len + tail > sizeof d->path) {
                fan_drop_dir(fs, slot);
                continue;
            }
            *slot = d->path_next;
            memmove(d->path + len, d->path + n, tail);
            memcpy(d->path, dest, len);
            d->path_next = pending;
            pending = d;
        }
    }
    while (pending) {
        struct fan_dir *d = pending;
        pending = d->path_next;
        struct fan_dir **slot = fan_index(fs, d->path, strlen(d->path));
        if (*slot)
            fan_drop_dir(fs, slot);
        d->path_next = *slot;
        *slot = d;
    }
}
static void fan_fs_destroy(struct fan_group *q) {
    if (!q->fs)
        return;
    for (unsigned i = 0; i < FAN_BUCKETS; ++i)
        while (q->fs->path[i])
            fan_drop_dir(q->fs, &q->fs->path[i]);
    free(q->fs);
    q->fs = NULL;
}
static int fan_fs_apply(struct fan_group *q, unsigned flags, unsigned mask) {
    if (!(q->flags & 0x80000000u))
        return -EPERM;
    if (flags & 128) {
        fan_fs_destroy(q);
        return 0;
    }
    if (flags & 2) {
        if (!q->fs)
            return -ENOENT;
        q->fs->mask &= ~mask;
        if (!(q->fs->mask & 0xfff))
            fan_fs_destroy(q);
        return 0;
    }
    if (q->watch)
        return -EOPNOTSUPP;
    if (!q->fs) {
        q->fs = calloc(1, sizeof *q->fs);
        if (!q->fs)
            return -ENOMEM;
    }
    q->fs->mask |= mask;
    return 0;
}
