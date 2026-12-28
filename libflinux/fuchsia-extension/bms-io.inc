// OpenHarmony process_remove_bundle() and DeleteUninstallTmpDir() collapse
// failed existence checks, iteration and removal into service-level errors.
// Classify the fixed roots only. A missing profile is a legitimate result.
static void installer_probe_sample(const char *path, long nr, long rc, unsigned flags) {
    enum { profile_roots = 6 };
    static const char *const roots[] = {
        "/data/service/el0/profiles/developer/", "/data/service/el0/profiles/debug/",
        "/data/service/el1/profiles/release/", "/data/service/el1/profiles/debug/",
        "/data/service/el1/public/profiles/release/", "/data/service/el1/public/profiles/debug/",
        "/data/app/el1/", "/data/app/el2/",
        "/data/app/el3/", "/data/app/el4/"
    };
    unsigned root = 0;
    while (root < sizeof roots / sizeof *roots && strncmp(path, roots[root], strlen(roots[root])))
        ++root;
    if (root == sizeof roots / sizeof *roots)
        return;
    const char *leaf = strrchr(path, '/') + 1;
    const char *kind;
    if (root < profile_roots)
        kind = !strcmp(leaf, "profile.p7b") ? "profile" : "profile-dir";
    else if (!strcmp(leaf, "base") || !strcmp(leaf, "database") ||
             !strcmp(path, "/data/app/el1/bundle/public"))
        kind = !strcmp(leaf, "base") ? "base" : !strcmp(leaf, "database") ? "database" : "public";
    else if (nr == FL_openat && (flags & 0x10000) && rc < 0)
        kind = "directory";
    else
        return;
    static struct probe { const char *kind; long nr, error; unsigned root, count; } probes[96];
    long error = rc < 0 ? rc : 0;
    for (unsigned i = 0; i < sizeof probes / sizeof *probes; ++i) {
        struct probe *p = &probes[i];
        if (!p->count)
            *p = (struct probe){kind, nr, error, root, 0};
        if (p->root != root || p->nr != nr || p->error != error || strcmp(p->kind, kind))
            continue;
        unsigned n = ++p->count;
        if (n && !(n & (n - 1))) {
            char msg[160];
            snprintf(msg, sizeof msg, "FL_INSTALL_PROBE root=%s kind=%s nr=%ld error=%ld samples=%u\n",
                     roots[root], kind, nr, error, n);
            zx_debug_write(msg, strlen(msg));
        }
        return;
    }
}

// Report only fixed file roles. Never log database data, table names,
// unknown filenames or caller-provided SQL.
static void bms_sample(const char *path, long nr, long rc, unsigned flags) {
    static const char prefix[] = "/data/service/el1/public/bms/";
    if (!path || rc == -EFAULT || rc == -ENAMETOOLONG || strncmp(path, "/data/", 6))
        return;
    if ((nr == FL_newfstatat || nr == FL_faccessat || nr == FL_unlinkat || nr == FL_openat) &&
        !strcmp(guest_domain(), "u:r:installs:s0")) {
        installer_probe_sample(path, nr, rc, flags);
        return;
    }
    if (strncmp(path, prefix, sizeof prefix - 1) ||
        strcmp(guest_domain(), "u:r:foundation:s0"))
        return;
    const char *name = strrchr(path, '/') + 1;
    static const char *const roles[] = {
        "bmsdb.db", "bmsdb.db-wal", "bmsdb.db-shm", "bmsdb.db-journal",
        "bundle_user_info.json", "bundleResource.db", "bundleResource.db-shm",
        "bundleResource.db-wal", "bundleResource.db-journal", "backup_config.conf",
        "app_temp", "app_copy_temp", "bundle_manager_service", "bundle_resources",
        "version.txt", "thirdPartyAppList.json", "other"
    };
    unsigned role = 0;
    while (role + 1 < sizeof roles / sizeof roles[0] && strcmp(name, roles[role]))
        role++;
    static const char *const suffix[] = {
        ".db", ".db-wal", ".db-shm", ".db-journal", ".json", ".conf", ".xml",
        ".txt", ".lock", ".tmp", ".bak", ".hap", ".hsp"
    };
    const unsigned names = sizeof roles / sizeof *roles;
    const char *label = roles[role];
    if (role == names - 1) {
        size_t len = strlen(name);
        for (unsigned i = 0; i < sizeof suffix / sizeof *suffix; i++) {
            size_t n = strlen(suffix[i]);
            if (len >= n && !strcmp(name + len - n, suffix[i])) {
                role = names + i;
                label = suffix[i];
                break;
            }
        }
    }
    // Partition failed opens by operation and known subtree. Do not resolve
    // the parent again here, since doing so can import a remote directory.
    static const char *const areas[] = {"root", "manager", "resources", "temp", "copy", "nested"};
    static const char *const modes[] = {"read", "write", "create", "directory", "path"};
    unsigned area = 0, mode = 0;
    if (nr == FL_openat && rc == -2) {
        const char *rel = path + sizeof prefix - 1;
        static const char manager[] = "bundle_manager_service/";
        if (!strncmp(rel, manager, sizeof manager - 1)) {
            rel += sizeof manager - 1;
            area = !strncmp(rel, "app_temp/", 9) ? 3 :
                   !strncmp(rel, "app_copy_temp/", 14) ? 4 : 1;
        } else if (!strncmp(rel, "bundle_resources/", 17))
            area = 2;
        else if (strchr(rel, '/'))
            area = 5;
        mode = (flags & 0x200000) ? 4 : (flags & 0x10000) ? 3 :
               (flags & 64) ? 2 : !!(flags & (3 | 512));
    }
    static struct bucket { unsigned role, count, area, mode; long nr, error; } samples[384];
    long error = rc < 0 ? rc : 0;
    for (unsigned i = 0; i < sizeof samples / sizeof *samples; i++) {
        struct bucket *b = &samples[i];
        if (!b->count)
            *b = (struct bucket){role, 0, area, mode, nr, error};
        if (b->role != role || b->nr != nr || b->error != error ||
            b->area != area || b->mode != mode)
            continue;
        unsigned n = ++b->count;
        if (!(n & (n - 1))) {
            if (n == 1 && nr == FL_openat && rc == -2 && area == 1)
                pending_bms_topic = "manager ENOENT";
            char msg[160], detail[48] = {0};
            if (nr == FL_openat && rc == -2)
                snprintf(detail, sizeof detail, " area=%s mode=%s", areas[area], modes[mode]);
            snprintf(msg, sizeof msg, "FL_BMS_IO role=%s nr=%ld error=%ld samples=%u%s\n",
                     label, nr, error, n, detail);
            zx_debug_write(msg, strlen(msg));
        }
        return;
    }
}

void bms_io_sample(const char *path, long nr, long rc) {
    bms_sample(path, nr, rc, 0);
}
