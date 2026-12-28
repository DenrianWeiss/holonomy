// SPDX-License-Identifier: GPL-2.0-only
// All accesses are under the registry gate. Only bucket heads move during
// growth. Neither directory cookies nor pointers held across volume RPCs do.
static struct boot_dir {
    char name[512];
    struct ws_acl *access_acl, *default_acl;
    zx_koid_t publisher;
    unsigned next, older, newer;
#ifdef FL_CORE_IMAGES
    uint64_t revision, object, relabeling;
    // Distinguish a failed relabel (unchanged revision) from no attempt.
    uint64_t label_epoch;
#ifdef FL_EXCLUSIVE_DIRECTORY_LABELS
    uint64_t verified_revision;
#endif
#endif
    struct hub_dir dir;
} *boot_dirs;
static unsigned dir_high;

// Zero terminates both the bucket chains and the free list. An empty slot
// belongs only to the free list, ordered to preserve lowest-cookie reuse.
static unsigned *dir_heads, dir_bucket_count, dir_free;

static unsigned directory_hash(const char *name, size_t n) {
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < n; ++i)
        hash = (hash ^ (unsigned char)name[i]) * 16777619u;
    return hash % dir_bucket_count;
}

static unsigned directory_bucket(const char *name) {
    return directory_hash(name, strlen(name));
}

// The second half of dir_heads indexes immediate parents. Keep cookies
// ascending even after a rename or low-slot reuse. The head's older link
// gives the last element so append and the full rehash stay O(1) per item.
static unsigned *directory_family(const char *name) {
    const char *slash = strrchr(name, '/');
    return dir_heads + dir_bucket_count + directory_hash(name, slash ? (size_t)(slash - name) : 0);
}

static void directory_child_insert(struct boot_dir *entry) {
    unsigned *head = directory_family(entry->name);
    unsigned id = (unsigned)(entry - boot_dirs) + 1;
    if (!*head) {
        *head = entry->older = entry->newer = id;
        return;
    }
    unsigned next = *head;
    if (id > next && id < boot_dirs[next - 1].older) {
        while (next < id)
            next = boot_dirs[next - 1].newer;
    }
    unsigned prev = boot_dirs[next - 1].older;
    entry->older = prev;
    entry->newer = next;
    boot_dirs[prev - 1].newer = boot_dirs[next - 1].older = id;
    if (id < *head)
        *head = id;
}

static void directory_child_remove(struct boot_dir *entry) {
    unsigned *head = directory_family(entry->name);
    unsigned id = (unsigned)(entry - boot_dirs) + 1;
    if (*head == id)
        *head = entry->newer == id ? 0 : entry->newer;
    boot_dirs[entry->older - 1].newer = entry->newer;
    boot_dirs[entry->newer - 1].older = entry->older;
    entry->older = entry->newer = 0;
}

// start is the zero-based next slot. A result is a one-based link valid
// only while holding gate. Always compare the name to resolve collisions.
static inline unsigned directory_child_at(const char *path, size_t n, unsigned start,
                                           unsigned *cursor) {
    if (!dir_bucket_count || start >= dir_high)
        return 0;
    unsigned k = *cursor ? *cursor : dir_heads[dir_bucket_count + directory_hash(path, n)];
    while (k) {
        const struct boot_dir *child = &boot_dirs[k - 1];
        *cursor = child->newer > k ? child->newer : 0;
        if (k > start && !strncmp(child->name, path, n) && child->name[n] == '/' &&
            child->name[n + 1] && !strchr(child->name + n + 1, '/'))
            return k;
        k = *cursor;
    }
    return 0;
}

static void directory_index(struct boot_dir *entry) {
    directory_child_insert(entry);
    unsigned *head = &dir_heads[directory_bucket(entry->name)];
    entry->next = *head;
    *head = (unsigned)(entry - boot_dirs) + 1;
}

static void directory_unindex(struct boot_dir *entry) {
    unsigned *link = &dir_heads[directory_bucket(entry->name)];
    while (*link && &boot_dirs[*link - 1] != entry)
        link = &boot_dirs[*link - 1].next;
    if (*link) {
        *link = entry->next;
        directory_child_remove(entry);
    }
    entry->next = 0;
}

static void directory_release(struct boot_dir *entry) {
    directory_unindex(entry);
    free(entry->access_acl);
    free(entry->default_acl);
    unsigned slot = (unsigned)(entry - boot_dirs) + 1;
    unsigned *link = &dir_free;
    while (*link && *link < slot)
        link = &boot_dirs[*link - 1].next;
    *entry = (struct boot_dir){.next = *link};
    *link = slot;
}

static struct boot_dir *directory_slot(const char *path, int create) {
    if (dir_bucket_count) {
        for (unsigned k = dir_heads[directory_bucket(path)]; k; k = boot_dirs[k - 1].next)
            if (!strcmp(path, boot_dirs[k - 1].name))
                return &boot_dirs[k - 1];
    }
    if (!create)
        return NULL;
    if (dir_free) {
        struct boot_dir *entry = &boot_dirs[dir_free - 1];
        dir_free = entry->next;
        entry->next = 0;
        return entry;
    }
    unsigned limit = HUB_DIR_LIMIT;
    if (dir_high >= limit || (!boot_dirs && !(boot_dirs = hub_slot_storage(sizeof *boot_dirs))))
        return NULL;
    if (dir_high == dir_bucket_count) {
        unsigned n = dir_bucket_count ? dir_bucket_count : 64;
        n = n > limit / 2 ? limit : 2 * n;
        unsigned *heads = calloc(n, 2 * sizeof *heads);
        if (!heads)
            return NULL;
        free(dir_heads);
        dir_heads = heads;
        dir_bucket_count = n;
        for (unsigned i = 0; i < dir_high; ++i)
            if (boot_dirs[i].name[0])
                directory_index(&boot_dirs[i]);
    }
    return &boot_dirs[dir_high++];
}
