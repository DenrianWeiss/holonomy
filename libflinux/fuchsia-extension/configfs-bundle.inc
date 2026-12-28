static const char *const bundle_groups[] = {"/config/hmdfs", "/config/sharefs"};

static const char *bundle_group(const char *path) {
    if (strncmp(path, "/config/", 8))
        return NULL;
    for (unsigned i = 0; i < sizeof bundle_groups / sizeof *bundle_groups; ++i) {
        const char *root = bundle_groups[i];
        size_t n = strlen(root);
        if (strncmp(path, root, n))
            continue;
        if (!path[n])
            return root;
        if (path[n] != '/')
            continue;
        const char *item = path + n + 1;
        if (*item && strlen(item) <= 255 && strcmp(item, ".") && strcmp(item, "..") && !strchr(item, '/'))
            return root;
    }
    return NULL;
}

static int bundle_config_scope(const char *path) {
    return !strncmp(path, "/config/hmdfs/", sizeof "/config/hmdfs/" - 1) ||
           !strncmp(path, "/config/sharefs/", sizeof "/config/sharefs/" - 1);
}

static int bundle_config_visible(void) {
    const struct guest_bind *m = covering_mount("/config", 0);
    return m && m->mount_kind == GM_BIND && !strcmp(m->source, "/config") && !strcmp(m->target, "/config");
}

static int bundle_config_metadata(void) {
    if (!bundle_config_visible())
        return -ENOENT;
    if (covering_mount("/config", 0)->mount_flags & 1)
        return -EROFS;
    return initial_task() ? 0 : -EPERM;
}

static int bundle_config_mount(void) {
    for (unsigned i = 0; i < sizeof bundle_groups / sizeof *bundle_groups; ++i) {
        const char *root = bundle_groups[i];
        if (workspace_find(root, strlen(root)) >= 0)
            continue;
        int rc;
        struct file *f = workspace_result(root, CONFIGFS_DIR, &rc);
        if (!f)
            return rc;
        int slot = param_index(f);
        f->mode = 0040755;
        params[slot].uid = params[slot].gid = 0;
        strcpy(params[slot].label, "u:object_r:config_file:s0");
    }
    return 0;
}

static int bundle_config_check(const char *path, int remove) {
    const char *root = bundle_group(path);
    if (!root || !bundle_config_visible())
        return -ENOENT;
    if (covering_mount("/config", 0)->mount_flags & 1)
        return -EROFS;
    if (!strcmp(path, root))
        return remove ? -EPERM : -EEXIST;
    struct file *parent = workspace(root, 0);
    return parent ? access_mode(parent, 3, 0x200) : -ENOENT;
}

static int bundle_config_mkdir(const char *path, unsigned mode) {
    int rc = bundle_config_check(path, 0);
    if (rc)
        return rc;
    if (workspace(path, 0))
        return -EEXIST;
    struct file *dir = workspace_result(path, CONFIGFS_DIR, &rc);
    if (!dir)
        return rc;
    dir->mode = 0040000 | guest_creation_mode(mode & 0777);
    strcpy(params[param_index(dir)].label, "u:object_r:config_file:s0");
    return workspace_created(dir);
}
