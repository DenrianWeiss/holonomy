// SPDX-License-Identifier: GPL-2.0-only
// Some modules read their unpacked resources with ordinary open/readdir
// instead of a resource manager. Build a read-only index on the first probe.
// The caller handles installed files first and excludes installer probes.
// The loader opens entry.hap and feature.hap and also probes the extracted
// library directories. Keep the original signed archives intact. Library
// listings are metadata only: open still goes through the checked ELF reader.
enum { WEB_VIEW_NODES = 48 };
struct web_package_view {
    const char *root, *module;
    size_t count;
    struct file nodes[WEB_VIEW_NODES];
    char paths[WEB_VIEW_NODES][192];
};

static int web_add(struct web_package_view *v, const char *dir, const char *leaf,
                   unsigned mode, const unsigned char *data, size_t size) {
    if (v->count == WEB_VIEW_NODES)
        return -1;
    char *path = v->paths[v->count];
    int n = snprintf(path, sizeof v->paths[0], "%s%s%s", v->root, dir, leaf);
    if (n < 0 || (size_t)n >= sizeof v->paths[0])
        return -1;
    for (size_t i = 0; i < v->count; ++i)
        if (!strcmp(v->nodes[i].path, path))
            return -1;
    v->nodes[v->count++] = (struct file){path, data, size, mode};
    return 0;
}

static int web_library(void *opaque, const struct fl_zip_member *m) {
    struct web_package_view *v = opaque;
    static const char prefix[] = "libs/arm64-v8a/";
    size_t skip = sizeof prefix - 1;
    if (m->name_len <= skip || memcmp(m->name, prefix, skip))
        return 0;
    size_t n = m->name_len - skip;
    char leaf[96], dir[64];
    if (n >= sizeof leaf || memchr(m->name + skip, '/', n) || memchr(m->name + skip, 0, n))
        return -1;
    memcpy(leaf, m->name + skip, n);
    leaf[n] = 0;
    snprintf(dir, sizeof dir, "/%s/libs/arm64/", v->module);
    if (web_add(v, dir, leaf, 0100555, NULL, m->usize))
        return -1;
    return web_add(v, "/libs/arm64/", leaf, 0100555, NULL, m->usize);
}

static struct web_package_view *web_view_for(const char *path) {
    static struct web_package_view *views[FL_WEB_ROOTS][2];
    if (!path || strncmp(path, "/data/", 6) || !strstr(path, "arkwebcore"))
        return NULL;
    int sandbox = !strncmp(path, "/data/storage/", 14);
    int id = fl_web_root_for(path, sandbox);
    if (id < 0)
        return NULL;
    if (views[id][sandbox])
        return views[id][sandbox];
    const struct fl_web_root *r = &fl_web_roots[id];
    struct web_package_view *v = malloc(sizeof *v);
    if (!v)
        return NULL;
    v->root = sandbox ? r->sandbox : r->public_path;
    v->count = 0;
    int entry = 0;
    if (web_add(v, "", "", 0040555, NULL, 0) ||
        web_add(v, "", "/libs", 0040555, NULL, 0) ||
        web_add(v, "", "/libs/arm64", 0040555, NULL, 0))
        goto bad;
    for (unsigned i = 0; i < FL_HAPLIB_ARCHIVE_COUNT; ++i) {
        const struct fl_haplib_archive *a = &fl_haplib_archives[i];
        if (strcmp(a->bundle, r->bundle))
            continue;
        const struct file *hap = lookup(a->hap_path);
        if (!hap || !hap->data || !fl_manifest_matches(hap, a))
            continue;
        v->module = a->module;
        char dir[48];
        snprintf(dir, sizeof dir, "/%s", a->module);
        if (web_add(v, dir, ".hap", 0100444, hap->data, hap->size) ||
            web_add(v, dir, "", 0040555, NULL, 0) ||
            web_add(v, dir, "/libs", 0040555, NULL, 0) ||
            web_add(v, dir, "/libs/arm64", 0040555, NULL, 0) ||
            web_add(v, dir, "/resources", 0040555, NULL, 0) ||
            fl_zip_walk(hap->data, hap->size, NULL, NULL, web_library, v))
            goto bad;
        entry |= !strcmp(a->module, "entry");
    }
    if (entry)
        return views[id][sandbox] = v;
bad:
    free(v);
    return NULL;
}

static const struct file *web_package_node(const char *path) {
    struct web_package_view *v = web_view_for(path);
    if (v)
        for (size_t i = 0; i < v->count; ++i) {
            const struct file *f = &v->nodes[i];
            if ((f->data || f->mode == 0040555) && !strcmp(path, f->path))
                return f;
        }
    return NULL;
}

static const struct file *hap_mount_directory(const char *path) {
    const struct file *node = web_package_node(path);
    return node && node->mode == 0040555 ? node : NULL;
}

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
    if (id < 0 || (strcmp(fl_haplib_archives[id].bundle, "com.ohos.FusionSearch") && !web_view_for(path)))
        return NULL;
    size_t prefix = member - path;
    for (struct hap_resource_tree *t = hap_resource_trees; t; t = t->next)
        if (t->archive == (unsigned)id && t->prefix == prefix && !memcmp(t->root, path, prefix))
            return t;
    const struct file *hap = lookup(fl_haplib_archives[id].hap_path);
    if (!hap || !hap->data ||
        (fl_haplib_archives[id].manifest_crc && !fl_manifest_matches(hap, &fl_haplib_archives[id])) ||
        sizeof(struct hap_resource_tree) > HAP_RES_INDEX_LIMIT - hap_resource_index_bytes)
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
    if (!t) {
        struct web_package_view *v = web_view_for(path);
        if (!v)
            return NULL;
        *count = v->count;
        return v->nodes;
    }
    *count = t->count;
    return t->nodes;
}

static const struct file *hap_resource_lookup(const char *path) {
    struct hap_resource_tree *t = hap_resource_index(path);
    if (!t)
        return web_package_node(path);
    for (size_t i = 0; i < t->count; ++i) {
        struct file *node = &t->nodes[i];
        if (strcmp(node->path, path))
            continue;
        if (node->data || node->mode == 0040555)
            return node;
        const struct fl_zip_member *m = &t->members[i];
        const struct file *hap = lookup(fl_haplib_archives[t->archive].hap_path);
        // Stored members can be served directly from the immutable pager
        // after CRC verification. ICU and resources.pak exceed 16 MiB together.
        if (hap && m->method == 0 && m->usize == m->csize) {
            const unsigned char *bytes = hap->data + m->data_off;
            unlock_guest();
            uint32_t crc = fl_zip_crc32(bytes, m->usize);
            lock_guest();
            if (crc != m->crc)
                return NULL;
            node->data = bytes;
            return node;
        }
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
