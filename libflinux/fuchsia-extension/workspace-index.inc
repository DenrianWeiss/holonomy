// Guest gate serializes mutations. Keep slots stable across renames and
// descriptor lifetimes. Zero is the end of a chain, slot IDs start at one.
enum { WORKSPACE_BUCKETS = 8192 };
static unsigned path_heads[WORKSPACE_BUCKETS], available_slot;
#define WORKSPACE_HASH_INIT UINT32_C(2166136261)
static inline uint32_t workspace_hash_byte(uint32_t hash, unsigned char byte) {
    return (hash ^ byte) * 16777619u;
}
static unsigned path_bucket(const char *name, size_t len) {
    uint32_t hash = WORKSPACE_HASH_INIT;
    for (size_t i = 0; i < len; ++i)
        hash = workspace_hash_byte(hash, (unsigned char)name[i]);
    return hash % WORKSPACE_BUCKETS;
}
static int workspace_find_bucket(const char *path, size_t len, unsigned bucket) {
    for (unsigned k = path_heads[bucket]; k; k = params[k - 1].next_path)
        if (!strncmp(params[k - 1].path, path, len) && !params[k - 1].path[len])
            return k - 1;
    return -1;
}
static int workspace_find(const char *path, size_t len) {
    return workspace_find_bucket(path, len, path_bucket(path, len));
}
// liblinux/arch/liblinux/fs/misc.c delegates getdents64 to the PAL.
// As with Starnix DirentSink, a directory cookie is an offset, not a raw
// pointer. Index parent buckets by ascending slot so readdir can continue
// from any cookie after a delete, rename or reuse. The caller still checks
// the whole name, so a hash collision cannot expose a different directory.
static unsigned child_heads[WORKSPACE_BUCKETS];

static unsigned parent_bucket(const char *path) {
    const char *slash = strrchr(path, '/');
    return path_bucket(path, slash ? (size_t)(slash - path) : 0);
}

static void child_insert(unsigned i) {
    unsigned *head = &child_heads[parent_bucket(params[i].path)];
    unsigned id = i + 1;
    if (!*head) {
        *head = params[i].older_child = params[i].newer_child = id;
        return;
    }
    // Circular links give O(1) append in the common, increasing-slot case.
    unsigned next = *head;
    if (id > next && id < params[next - 1].older_child) {
        while (next < id)
            next = params[next - 1].newer_child;
    }
    unsigned prev = params[next - 1].older_child;
    params[i].older_child = prev;
    params[i].newer_child = next;
    params[prev - 1].newer_child = params[next - 1].older_child = id;
    if (id < *head)
        *head = id;
}

static void child_remove(unsigned i) {
    unsigned *head = &child_heads[parent_bucket(params[i].path)];
    unsigned prev = params[i].older_child, next = params[i].newer_child;
    if (*head == i + 1)
        *head = next == i + 1 ? 0 : next;
    params[prev - 1].newer_child = next;
    params[next - 1].older_child = prev;
    params[i].older_child = params[i].newer_child = 0;
}

// The cursor lives only within a single gate-held getdents call. No
// observation survives unlock or a guest lseek. Returned IDs are one-based.
static unsigned child_next(const char *path, size_t len, unsigned start, unsigned *cursor) {
    if (!*cursor)
        *cursor = child_heads[path_bucket(path, len)];
    while (*cursor && *cursor <= start) {
        unsigned next = params[*cursor - 1].newer_child;
        if (next <= *cursor)
            return 0;
        *cursor = next;
    }
    return *cursor;
}

static void workspace_index(unsigned i) {
    child_insert(i);
    unsigned bucket = path_bucket(params[i].path, strlen(params[i].path));
    params[i].next_path = path_heads[bucket];
    path_heads[bucket] = i + 1;
}
static void workspace_unindex(const struct file *file) {
    unsigned bucket = path_bucket(file->path, strlen(file->path));
    unsigned *p = &path_heads[bucket];
    while (*p) {
        unsigned i = *p - 1;
        if (&params[i].file == file) {
            child_remove(i);
            *p = params[i].next_path;
            params[i].next_path = 0;
            return;
        }
        p = &params[i].next_path;
    }
}
static void workspace_sample(unsigned count, int error) {
    static unsigned failures;
    if (error && ++failures > 8 && (failures & (failures - 1)))
        return;
    if (!error && (count < 4096 || count % 1024))
        return;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    char line[112];
    snprintf(line, sizeof line, "FL_WORKSPACE pid=%u slots=%u limit=%u rc=%d\n",
             pid, count, HUB_DIR_LIMIT, error);
    zx_debug_write(line, strlen(line));
}
