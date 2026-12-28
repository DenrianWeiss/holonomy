// Links created by guest init exist only in the volatile workspace. No
// host paths or host descriptors are followed. Keep the raw target for
// readlink and interpret relative targets at the link's parent.
static unsigned link_count;

static int install_link(struct file *file, const char *target) {
    if (!*target || strlen(target) >= 512 || link_count == HUB_DIR_LIMIT)
        return -22;
    int i = workspace_find(file->path, strlen(file->path));
    if (i < 0 || file != &params[i].file)
        return -22;
    if ((file->mode >> 12) != 10)
        ++link_count;
    strcpy((char *)params[i].target, target);
    file->data = params[i].target;
    workspace_size(file, strlen(target));
    file->mode = 0120777;
    return 0;
}

static const struct file *workspace_link(const char *path) {
    int i = workspace_find(path, strlen(path));
    return i >= 0 && params[i].file.mode >> 12 == 10 ? &params[i].file : NULL;
}

static int expand_links_slow(char path[512], int follow_last) {
    char todo[512], rest[512];
    strcpy(todo, path);
    unsigned links = 0;
    size_t n = 0;
    while (*todo) {
        const char *p = todo;
        while (*p == '/')
            p++;
        size_t len = strcspn(p, "/");
        if (!len)
            break;
        strcpy(rest, p + len);
        if (len == 2 && !strncmp(p, "..", 2)) {
            while (n && path[--n] != '/')
                ;
        } else if (len != 1 || *p != '.') {
            size_t parent = n;
            if (n + len + 2 > 512)
                return -36;
            path[n++] = '/';
            memcpy(path + n, p, len);
            n += len;
            path[n] = 0;
            const struct file *link = (*rest || follow_last) ? workspace_link(path) : NULL;
            if (link) {
                if (++links > 40)
                    return -40;
                if (link->size + strlen(rest) >= 512)
                    return -36;
                char next_todo[512];
                memcpy(next_todo, link->data, link->size);
                size_t rlen = strlen(rest);
                memcpy(next_todo + link->size, rest, rlen + 1);
                memcpy(todo, next_todo, link->size + rlen + 1);
                n = link->data[0] == '/' ? 0 : parent;
                continue;
            }
        }
        strcpy(todo, rest);
    }
    if (!n)
        path[n++] = '/';
    path[n] = 0;
    return 0;
}

// musl realpath probes every prefix. Walk canonical paths once, extending
// the workspace hash as we go. Every component is still checked under the
// guest gate. Keep no directory, permission or link decision across calls.
static int workspace_plain_path(const char *path, int follow_last) {
    uint32_t hash = workspace_hash_byte(WORKSPACE_HASH_INIT, '/');
    size_t start = 1;
    for (size_t i = 1; ; ++i) {
        unsigned char ch = path[i];
        if (ch == '/' || !ch) {
            size_t len = i - start;
            if (!len || (path[start] == '.' &&
                         (len == 1 || (len == 2 && path[start+1] == '.'))))
                return 0;
            if (ch || follow_last) {
                int slot = workspace_find_bucket(path, i, hash % WORKSPACE_BUCKETS);
                if (slot >= 0 && (params[slot].file.mode >> 12) == 10)
                    return 0;
            }
            if (!ch)
                return 1;
            start = i + 1;
        }
        hash = workspace_hash_byte(hash, ch);
    }
}

static int expand_links(char path[512], int follow_last) {
    if (*path != '/')
        return -22;
    if (!link_count && !strstr(path, "/."))
        return 0;
    if (workspace_plain_path(path, follow_last))
        return 0;
    return expand_links_slow(path, follow_last);
}
