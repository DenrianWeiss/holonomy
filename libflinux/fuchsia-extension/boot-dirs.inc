#include "../ipc/storage-mount-path.h"
#include <errno.h>
// A service can be forked before PID 1 finishes provisioning /data. Import
// missing parent metadata on demand, without sharing any regular file VMO.
static int storage_label_subject(void);
static int installer_label_subject(void) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    return uid == 3060 && !strcmp(exe_path, "/system/bin/sa_main") &&
           !strcmp(guest_domain(), "u:r:installs:s0");
}

// Only these supervisors publish to the boot registry. Unpublished mounts
// retain local workspace semantics. A rejected mutation must not be
// followed by clearing the local name or by a delete notification.
static int shared_directory(const char *path) {
    if (!storage_tree(path))
        return 0;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    return pid == 1 || (!strncmp(path, "/data/", 6) &&
                        (storage_label_subject() || installer_label_subject())) ||
           (storage_mount_tree(path) && storage_label_subject());
}
static int change_shared_directory(const char *path, const char *dest, int exclusive, int *changed) {
    if (!shared_directory(path))
        return 0;
    int rc = dest ? hub_directory_move(path, dest, exclusive) : hub_directory_update(path, NULL);
    if (!rc && changed)
        *changed = 1;
    if (rc == -ENODEV || rc == -ENOENT)
        return 0; // No publication. The directory exists only in the local workspace.
    if (rc) {
        static unsigned failures;
        unsigned n = ++failures;
        if (!(n & (n - 1))) {
            char line[96];
            snprintf(line, sizeof line, "FL_DIR_CHANGE rename=%d rc=%d n=%u\n", !!dest, rc, n);
            zx_debug_write(line, strlen(line));
        }
    }
    return rc;
}
static int publish_dir(const struct file *f) {
    if (!f || f->mode >> 12 != 4 || !storage_tree(f->path))
        return -EINVAL;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (pid != 1 && !storage_label_subject() && !installer_label_subject())
        return -EPERM;
    int i = param_index(f);
    if (i < 0)
        return -EINVAL;
    struct hub_dir dir = {.mode = f->mode, .uid = params[i].uid, .gid = params[i].gid};
    dir.project = params[i].project;
    dir.inherit = params[i].inherit;
    dir.hmfs_flags = params[i].hmfs_flags;
    strcpy(dir.label, params[i].label);
    int rc = hub_directory_update(f->path, &dir);
    int tree = storage_mount_tree(f->path);
    if (tree && (pid == 1 || storage_label_subject())) {
        static unsigned samples[7][2];
        unsigned n = ++samples[tree][rc != 0];
        if (!(n & (n - 1))) {
            char msg[112];
            snprintf(msg, sizeof msg, "FL_DIR_PUBLISH pid=%u tree=%d rc=%d n=%u\n", pid, tree, rc, n);
            zx_debug_write(msg, strlen(msg));
        }
    }
    return rc;
}

// Consult PID 1 only on an exact storage miss, including stat before mkdir.
// A local file, symlink or immutable entry must win over the registry.
static struct file *install_imported_dir(const char *path, const struct hub_dir *meta, int *error) {
    int rc;
    struct file *f = workspace_result(path, WS_METADATA, &rc);
    if (!f) {
        *error = rc;
        return NULL;
    }
    *error = 0;
    unsigned i = ((uintptr_t)f - (uintptr_t)&params[0].file) / sizeof params[0];
    f->mode = meta->mode;
    params[i].uid = meta->uid;
    params[i].gid = meta->gid;
    params[i].project = meta->project;
    params[i].inherit = meta->inherit;
    params[i].hmfs_flags = meta->hmfs_flags;
    strcpy(params[i].label, meta->label);
    return f;
}

static struct file *import_dir_result(const char *path, int *error) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    *error = 0;
    if (pid == 1 || !storage_tree(path))
        return NULL;
    struct hub_dir info;
    int rc = hub_directory_read(path, &info);
    if (rc == -ENOENT || rc == -ENODEV)
        return NULL;
    if (rc) {
        *error = rc;
        static unsigned failures;
        unsigned n = ++failures;
        if (!(n & (n - 1))) {
            char msg[112];
            snprintf(msg, sizeof msg, "FL_DIR_READ pid=%u tree=%d rc=%d n=%u\n",
                     pid, storage_tree(path), rc, n);
            zx_debug_write(msg, strlen(msg));
        }
        return NULL;
    }
    return install_imported_dir(path, &info, error);
}

static struct file *import_dir(const char *path) {
    int ignored;
    return import_dir_result(path, &ignored);
}

// Only print literals from the system layout. Unknown components can
// contain account and application names, so report their depth only.
static void missing_storage_parent(const char *parent) {
    static unsigned samples;
    if (samples >= 12 || !storage_label_subject())
        return;
    static const char *const roots[] = {
        "/data/local", "/data/app", "/data/app/el1", "/data/app/el2",
        "/data/service", "/data/service/el0", "/data/service/el0/storage_daemon",
        "/data/service/el0/storage_daemon/sd", "/data/service/el1",
        "/data/service/el1/public", "/data/service/el1/public/storage_daemon",
        "/data/service/el1/public/storage_daemon/sd",
        "/data/service/el1/public/storage_daemon/radar",
        "/data/service/el1/public/storage_daemon/share", "/data/service/el2",
        "/data/service/el3", "/data/service/el4", "/data/service/el5",
        "/data/virt_service/rgm_hmos", "/data/virt_service/rgm_hmos/anco_hmos_data",
        "/data/external/mtp", "/data/local/vol_tmp", "/data/local/burn_tmp",
        "/data/virt_service", "/mnt/data", "/mnt/user", "/storage/media",
    };
    const char *name = "other";
    for (unsigned i = 0; i < sizeof roots / sizeof *roots; ++i)
        if (!strcmp(parent, roots[i])) {
            name = roots[i];
            break;
        }
    unsigned depth = 0;
    for (const char *p = parent; *p; ++p)
        depth += *p == '/';
    char msg[144];
    snprintf(msg, sizeof msg, "FL_STORAGE_PARENT missing=%s tree=%d depth=%u sample=%u\n",
             name, storage_tree(parent), depth, ++samples);
    zx_debug_write(msg, strlen(msg));
}

// A flat index must not admit an unreachable child. The mount roots
// themselves may be implicit in a guest with an empty immutable index.
static int storage_parent(const char *path) {
    if (!storage_child(path))
        return 0;
    char parent[512];
    strcpy(parent, path);
    *strrchr(parent, '/') = 0;
    const struct file *dir = lookup(parent);
    if (!dir)
        dir = workspace(parent, 0);
    if (!dir && !storage_child(parent))
        return 0;
    if (!dir) {
        int rc;
        dir = import_dir_result(parent, &rc);
        if (rc)
            return rc;
    }
    if (!dir) {
        missing_storage_parent(parent);
        return -2;
    }
    return dir->mode >> 12 == 4 ? 0 : -20;
}

static int prepare_dir_parents(const char *path, char parent_label[256]) {
    // PID 1 may already have labeled the parent locally. import_dir()
    // excludes PID 1 from registry calls and never invents missing labels.
    if (!storage_child(path))
        return 0;
    // mkdir has already resolved and checked the direct parent. Only
    // its SID can be inherited. For installer data directories a local
    // parent is authoritative, so avoid reimporting unrelated ancestors.
    // Keep the full walk for implicit roots, symlinks and remote misses.
    if (!strncmp(path, "/data/app/", 10) && installer_label_subject()) {
        const char *slash = strrchr(path, '/');
        int i = workspace_find(path, (size_t)(slash - path));
        if (i >= 0 && params[i].file.mode >> 12 == 4) {
            strcpy(parent_label, params[i].label);
            return 0;
        }
    }
    char part[512];
    strcpy(part, path);
    for (char *p = part + 1; (p = strchr(p, '/')); ++p) {
        *p = 0;
        parent_label[0] = 0;
        struct file *f = workspace(part, 0);
        if (!f && !lookup_link(part)) {
            int rc;
            f = import_dir_result(part, &rc);
            if (rc)
                return rc;
        }
        if (f && f->mode >> 12 == 4) {
            unsigned i = ((uintptr_t)f - (uintptr_t)&params[0].file) / sizeof params[0];
            strcpy(parent_label, params[i].label);
        }
        *p = '/';
    }
    return 0;
}

// Honor only the storage service identity declared in the commercial init
// profile. A process-supplied attr/exec string alone is not authorization.
static int storage_label_subject(void) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    return uid == 0 && gid == 0 && !strcmp(exe_path, "/system/bin/storage_daemon") &&
           !strcmp(guest_domain(), "u:r:storage_daemon:s0");
}

// Do not log paths, package names, xattr values or SELinux contexts.
static void installer_label_sample(unsigned op, int kind, long result) {
    static unsigned samples[5][2][3];
    unsigned index = result < 0 ? (result == -ENODATA ? 1 : 2) : 0;
    unsigned n = ++samples[op][kind == 8][index];
    if (!(n & (n - 1))) {
        char text[112];
        snprintf(text, sizeof text, "FL_INSTALL_LABEL op=%u kind=%d rc=%ld samples=%u\n",
                 op, kind, result, n);
        zx_debug_write(text, strlen(text));
    }
}
