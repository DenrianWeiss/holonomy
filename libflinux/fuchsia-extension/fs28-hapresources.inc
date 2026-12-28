// SPDX-License-Identifier: GPL-2.0-only
// Some modules read their unpacked resources with ordinary open/readdir
// instead of a resource manager. Build a read-only index on the first probe.
// The caller handles installed files first and excludes installer probes.
enum { HAP_RES_NODES = 512, HAP_RES_INDEX_LIMIT = 2 * 1024 * 1024,
       HAP_RES_DATA_LIMIT = 16 * 1024 * 1024 };
struct hap_resource_tree {
    struct hap_resource_tree *next;
    unsigned archive;
    size_t count, prefix, charge;
    char root[512];
    struct file nodes[HAP_RES_NODES];
    struct fl_zip_member members[HAP_RES_NODES];
};

static struct hap_resource_tree *hap_resource_trees;
static size_t hap_resource_index_bytes, hap_resource_data_bytes;

// Index implicit directories exactly once. Reject ambiguous file/directory
// pairs, duplicate files, and malformed components before publishing the tree.
static int hap_resource_add(void *opaque, const struct fl_zip_member *m) {
    struct hap_resource_tree *tree = opaque;
    const unsigned char *name = m->name;
    size_t n = m->name_len;
    if (n < 10 || memcmp(name, "resources/", 10))
        return 0;
    if (n >= sizeof tree->root - tree->prefix || memchr(name, 0, n) || memchr(name, '\\', n))
        return -1;
    size_t start = 0;
    for (size_t i = 0; i <= n; ++i) {
        if (i != n && name[i] != '/')
            continue;
        if (i == n && start == n)
            return 0;
        size_t len = i - start;
        if (!len || len > 255 || (len == 1 && name[start] == '.') ||
            (len == 2 && !memcmp(name + start, "..", 2)))
            return -1;
        start = i + 1;
        size_t j = 0;
        for (; j < tree->count; ++j) {
            const char *existing = tree->nodes[j].path + tree->prefix;
            if (strlen(existing) == i && !memcmp(existing, name, i))
                break;
        }
        if (j < tree->count) {
            if (i == n || tree->nodes[j].mode != 0040555)
                return -1;
            continue;
        }
        size_t bytes = tree->prefix + i + 1;
        if (j == HAP_RES_NODES || bytes > HAP_RES_INDEX_LIMIT - hap_resource_index_bytes - tree->charge)
            return -1;
        char *path = malloc(bytes);
        if (!path)
            return -1;
        memcpy(path, tree->root, tree->prefix);
        memcpy(path + tree->prefix, name, i);
        path[bytes - 1] = 0;
        tree->charge += bytes;
        tree->nodes[j] = (struct file){.path = path, .mode = i < n ? 0040555 : 0100444,
                                       .size = i < n ? 0 : m->usize};
        if (i == n)
            tree->members[j] = *m;
        ++tree->count;
    }
    return 0;
}

static struct hap_resource_tree *hap_resource_index(const char *path) {
    if (!path || !strstr(path, "/resources") || strlen(path) >= 512)
        return NULL;
    const char *member;
    int exact;
    int id = fl_haplib_archive_for(path, &exact, &member);
    // Opt in only packages verified to expect installd resource extraction.
    if (id < 0 || strcmp(fl_haplib_archives[id].bundle, "com.ohos.FusionSearch"))
        return NULL;
    size_t prefix = member - path;
    for (struct hap_resource_tree *t = hap_resource_trees; t; t = t->next)
        if (t->archive == (unsigned)id && t->prefix == prefix && !memcmp(t->root, path, prefix))
            return t;
    const struct file *hap = lookup(fl_haplib_archives[id].hap_path);
    if (!hap || !hap->data || sizeof(struct hap_resource_tree) > HAP_RES_INDEX_LIMIT - hap_resource_index_bytes)
        return NULL;
    struct hap_resource_tree *t = malloc(sizeof *t);
    if (!t)
        return NULL;
    t->count = 0;
    t->charge = sizeof *t;
    t->archive = id;
    t->prefix = prefix;
    memcpy(t->root, path, prefix);
    if (fl_zip_walk(hap->data, hap->size, NULL, NULL, hap_resource_add, t) || !t->count) {
        while (t->count)
            free((void *)t->nodes[--t->count].path);
        free(t);
        return NULL;
    }
    hap_resource_index_bytes += t->charge;
    t->next = hap_resource_trees;
    hap_resource_trees = t;
    return t;
}

static const struct file *hap_resource_children(const char *path, size_t *count) {
    struct hap_resource_tree *t = hap_resource_index(path);
    if (!t)
        return NULL;
    *count = t->count;
    return t->nodes;
}

static const struct file *hap_resource_lookup(const char *path) {
    struct hap_resource_tree *t = hap_resource_index(path);
    if (!t)
        return NULL;
    for (size_t i = 0; i < t->count; ++i) {
        struct file *node = &t->nodes[i];
        if (strcmp(node->path, path))
            continue;
        if (node->data || node->mode == 0040555)
            return node;
        const struct fl_zip_member *m = &t->members[i];
        const struct file *hap = lookup(fl_haplib_archives[t->archive].hap_path);
        if (!hap || m->usize > HAP_RES_DATA_LIMIT - hap_resource_data_bytes)
            return NULL;
        hap_resource_data_bytes += m->usize;
        unlock_guest();
        unsigned char *data = malloc(m->usize ? m->usize : 1);
        int failed = !data || fl_zip_extract(hap->data, hap->size, m, data);
        lock_guest();
        if (failed || node->data) {
            hap_resource_data_bytes -= m->usize;
            free(data);
        } else {
            node->data = data;
        }
        return node->data ? node : NULL;
    }
    return NULL;
}
