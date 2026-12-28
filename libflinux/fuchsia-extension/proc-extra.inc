// SPDX-License-Identifier: GPL-2.0-only
#include "proc-global.h"
int fl_proc_ext_is_dir(const char *path);
int fl_proc_ext_meta_get(const char *path, unsigned *mode, unsigned *uid, unsigned *gid);
// Procfs is a guest view. Never follow a name through the launcher's
// /proc/self, even if a numeric PID or an fd happens to coincide.
static int proc_number(const char *s, unsigned *out) {
    if (*s < '0' || *s > '9' || (*s == '0' && s[1]))
        return 0;
    unsigned value = 0;
    while (*s) {
        unsigned digit = *s++ - '0';
        if (digit > 9 || value > (UINT32_MAX - digit) / 10)
            return 0;
        value = value * 10 + digit;
    }
    *out = value;
    return 1;
}

static unsigned proc_own_pid(void) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    return pid;
}

static const char *proc_suffix(const char *path) {
    if (strncmp(path, "/proc/", 6))
        return NULL;
    const char *p = path + 6;
    if (!strncmp(p, "self", 4))
        p += 4;
    else if (!strncmp(p, "thread-self", 11))
        p += 11;
    else {
        char pid[16];
        int n = snprintf(pid, sizeof pid, "%u", proc_own_pid());
        if (strncmp(p, pid, n))
            return NULL;
        p += n;
    }
    return !*p || *p == '/' ? p : NULL;
}

static int proc_task_dir(const char *suffix) {
    unsigned tid;
    if (!suffix || strncmp(suffix, "/task/", 6) || !proc_number(suffix + 6, &tid))
        return 0;
    unsigned ids[FL_SECONDARY_THREADS + 1];
    unsigned n = proc_task_ids(ids, FL_SECONDARY_THREADS + 1);
    for (unsigned i = 0; i < n; ++i)
        if (ids[i] == tid)
            return 1;
    return 0;
}

static const char *const proc_dirs[] = {
    "/proc", "/proc/sys", "/proc/sys/kernel", "/proc/sys/kernel/random", "/proc/sys/fs",
    "/proc/sys/fs/inotify", "/proc/sys/fs/verity", "/proc/sys/hguard", "/proc/sys/vm",
    "/proc/sys/net", "/proc/sys/net/core", "/proc/sys/net/ipv4", "/proc/net", "/proc/pressure",
    "/proc/bootdevice", NULL
};
static const char *const proc_local[] = {
    "/proc/sys/kernel/pid_max", "/proc/sys/kernel/threads-max", "/proc/sys/fs/nr_open", NULL
};
static const char *const proc_task_names[] = {
    "cgroup", "stat", "statm", "comm", "status", "limits", "schedstat", "io", "cmdline", "maps",
    "mounts", "mountinfo", "mountstats", "oom_score_adj", "fd", "fdinfo", "task", "ns",
    "attr", "exe", "cwd", "root", NULL
};
static int proc_path_dir(const char *path) {
    for (unsigned i = 0; proc_dirs[i]; ++i)
        if (!strcmp(path, proc_dirs[i]))
            return 1;
    if (fl_proc_ext_is_dir(path))
        return 1;
    const char *s = proc_suffix(path);
    if (s)
        return !*s || !strcmp(s, "/task") || !strcmp(s, "/fd") || !strcmp(s, "/fdinfo") ||
               !strcmp(s, "/ns") || !strcmp(s, "/attr") || proc_task_dir(s);
    unsigned pid;
    return proc_number(path + 6, &pid) && pid && pid < FL_PID_LIMIT && proc_next_pid(pid) == pid;
}

static unsigned proc_index(const char *path) {
    if (strncmp(path, "/proc/", 6))
        return 0;
    const char *s = proc_suffix(path);
    for (unsigned i = 1; i < FL_P_COUNT; ++i)
        if (!strcmp(path, fl_proc_paths[i]) ||
            (s && !strncmp(s, "/net/", 5) && !strcmp(s, fl_proc_paths[i] + 5)))
            return i;
    return 0;
}

static int proc_text(const char *path, char **text) {
    unsigned id = proc_index(path);
    if (id == FL_P_INOTIFY_QUEUE || id == FL_P_INOTIFY_WATCHES || id == FL_P_PIPE_MAX) {
        size_t value = I_QUEUE;
        if (id == FL_P_INOTIFY_WATCHES)
            value = sizeof(((struct notify_queue *)0)->watches) / sizeof(struct notify_watch);
        if (id == FL_P_PIPE_MAX) {
            zx_handle_t a, b;
            zx_info_socket_t info;
            if (zx_socket_create(0, &a, &b))
                return -ENOMEM;
            int rc = zx_object_get_info(a, ZX_INFO_SOCKET, &info, sizeof info, NULL, NULL);
            zx_handle_close(a);
            zx_handle_close(b);
            if (rc)
                return -EIO;
            value = info.rx_buf_max;
        }
        *text = malloc(32);
        return *text ? snprintf(*text, 32, "%zu\n", value) : -ENOMEM;
    }
    if (id == FL_P_PRESSURE_MEMORY || id == FL_P_PRESSURE_CPU || id == FL_P_PRESSURE_IO) {
#ifdef FL_CORE_IMAGES
        *text = malloc(256);
        return *text ? guest_psi_read(0, 0, *text, 256) : -ENOMEM;
#else
        return -ENOENT;
#endif
    }
    if (id) {
#ifdef FL_CORE_IMAGES
        unsigned used = 0;
        for (;;) {
            if (used >= 1024 * 1024)
                return -EOVERFLOW;
            char *next = realloc(*text, used + FL_PROC_PAGE);
            if (!next)
                return -ENOMEM;
            *text = next;
            int n = hub_proc_read(id, used, next + used);
            if (n < 0)
                return n;
            used += n;
            if (n < (int)FL_PROC_PAGE)
                return used;
        }
#else
        return -ENOENT;
#endif
    }
    const char *s = proc_suffix(path);
    char *buf = *text = malloc(8192);
    if (!buf)
        return -ENOMEM;
    if (s && !strcmp(s, "/cgroup")) {
        struct cg_req req = {.action = CG_SELF, .text = buf, .size = 8192};
        return guest_cgroup(path, &req);
    }
    if (!strcmp(path, proc_local[0]))
        return snprintf(buf, 8192, "%u\n", FL_PID_LIMIT);
    if (!strcmp(path, proc_local[1]))
        return snprintf(buf, 8192, "%u\n", guest_threads_max());
    if (!strcmp(path, proc_local[2]))
        return snprintf(buf, 8192, "%u\n", MAXFD);
    if (s && !strncmp(s, "/fdinfo/", 8)) {
        unsigned fd;
        if (!proc_number(s + 8, &fd) || fd >= MAXFD || !handles[fd].file)
            return -ENOENT;
        unsigned h = description(fd);
        int n = snprintf(buf, 8192, "pos:\t%zu\nflags:\t0%o\n",
                        (size_t)handles[h].pos, (unsigned)handles[h].flags |
                        (handles[fd].cloexec ? 0x80000u : 0));
        struct fl_dma *dma = dma_by_fd(fd);
        if (dma) {
            struct fl_dma_tags tags;
            int rc = fl_dma_snapshot(dma, &tags);
            if (rc)
                return rc;
            zx_info_handle_count_t refs = {.handle_count = 1};
            if (dma->metadata && zx_object_get_info(dma->metadata, ZX_INFO_HANDLE_COUNT,
                    &refs, sizeof refs, NULL, NULL))
                return -EIO;
            n += snprintf(buf + n, 8192 - n, "size:\t%zu\ncount:\t%u\nexp_name:\t%s\n",
                          dma->size, refs.handle_count, tags.exporter);
            if (tags.name[0])
                n += snprintf(buf + n, 8192 - n, "name:\t%s\n", tags.name);
        }
        if (handles[fd].file == &pidfd_node) {
            // Linux 6.6 pidfd_show_fdinfo. A zombie retains its PID until
            // reap. An old fd must never describe the next occupant.
            struct guest_pidfd_ref ref = handles[fd].pidfd;
            int sid, group;
            int target = !fl_session_query(ref.target, &sid, &group) &&
                         fl_session_generation(ref.target) == ref.generation ? ref.target : -1;
            n += snprintf(buf + n, 8192 - n, "Pid:\t%d\nNSpid:\t%d\n", target, target);
        }
        return n;
    }
    return proc_task_text(path, buf, 8192);
}

static unsigned proc_hash(const char *path) {
    unsigned hash = 2166136261u;
    for (; *path; ++path)
        hash = (hash ^ (unsigned char)*path) * 16777619u;
    return hash | 1;
}

#include "procfs-ext.inc"

static int proc_extra_path(const char *path, long nr, uint64_t *x) {
    if (strcmp(path, "/proc") && strncmp(path, "/proc/", 6))
        return -38;
    const char *s = proc_suffix(path);
    struct proc_comm_ref comm;
    int is_comm = proc_comm_path(path, &comm);
    char link[512] = {0};
    if (!strcmp(path, "/proc/self"))
        snprintf(link, sizeof link, "%u", proc_own_pid());
    else if (!strcmp(path, "/proc/thread-self"))
        snprintf(link, sizeof link, "%u/task/%u", proc_own_pid(), fl_signal_reader());
    else if (s && !strcmp(s, "/cwd"))
        strcpy(link, fs_view->cwd);
    else if (s && !strcmp(s, "/root"))
        strcpy(link, "/");
    else if (s && !strcmp(s, "/exe") && exe_path && strlen(exe_path) < sizeof link)
        strcpy(link, exe_path);
    if (*link && nr == FL_readlinkat)
        return x[3] ? copyout(x[2], link, x[3] < strlen(link) ? x[3] : strlen(link)) : -EINVAL;
    int symbolic = *link && nr == FL_newfstatat && (x[3] & 0x100);
    int dir = !symbolic && proc_path_dir(path);
    if (!dir && !symbolic && (self_proc(path) || (s && !strncmp(s, "/attr/", 6))))
        return -38;
    if (nr != FL_openat && nr != FL_faccessat && nr != FL_newfstatat && nr != FL_readlinkat)
        return -38;
    if (!dir && !symbolic && !proc_index(path) && !s &&
        strncmp(path, "/proc/sys/", 10) && (path[6] < '0' || path[6] > '9'))
        return -38;
    char *data = NULL;
    int len = dir || symbolic ? 0 : proc_text(path, &data);
    if (len < 0) {
        free(data);
        return len == -ENOENT ? -38 : len;
    }
    unsigned id = proc_index(path);
    int uts = id == FL_P_HOSTNAME || id == FL_P_DOMAINNAME;
    int psi = id == FL_P_PRESSURE_MEMORY || id == FL_P_PRESSURE_CPU || id == FL_P_PRESSURE_IO;
    int writable = (uts && initial_task()) || psi || is_comm;
    unsigned mode = symbolic ? 0120777 : dir ? 0040555 : uts || psi || is_comm ? 0100644 : 0100444;
    unsigned meta_uid = 0, meta_gid = 0;
    int meta_rc = 0;
    if (psi)
        fl_proc_ext_meta_get(path, &mode, &meta_uid, &meta_gid);
    else if (is_comm)
        meta_rc = proc_comm_owner(comm.id, &meta_uid, &meta_gid);
    if (meta_rc) {
        free(data);
        return meta_rc;
    }
    if (nr != FL_openat) {
        free(data);
        if (nr == FL_newfstatat) {
            uint64_t st[16] = {3, proc_hash(path), mode | (1UL << 32), 0, 0, 0,
                               symbolic ? strlen(link) : 0, 4096};
            if (id == FL_P_CMDLINE)
                st[3] = (uint64_t)guest_cmdline_gid() << 32;
            else if (psi)
                st[3] = meta_uid | ((uint64_t)meta_gid << 32);
            else if (is_comm)
                st[3] = meta_uid | ((uint64_t)meta_gid << 32);
            return copyout(x[2], st, sizeof st) < 0 ? -EFAULT : 0;
        }
        if (nr == FL_faccessat) {
            if (is_comm) {
                if (x[2] & ~7UL)
                    return -EINVAL;
                if (comm.own && comm.tid_node)
                    return x[2] & 1 ? -EACCES : 0;
                struct file pf = {path, NULL, 0, mode};
                return access_mode_as(&pf, (unsigned)x[2], 0, meta_uid, meta_gid);
            }
            if (psi) {
                struct file pf = {path, NULL, 0, mode};
                return x[2] & ~7UL ? -EINVAL : access_mode_as(&pf, (unsigned)x[2], 0, meta_uid, meta_gid);
            }
            return x[2] & ~7UL ? -EINVAL : (x[2] & (dir ? 2 : writable ? 1 : 3)) ? -EACCES : 0;
        }
        return -EINVAL;
    }
    unsigned flags = x[2];
    int psi_dac = 0;
    if (psi && !(flags & 0x200000)) {
        unsigned want = (flags & 3) == 2 ? 6u : (flags & 3) ? 2u : 4u;
        if (flags & 512)
            want |= 2u;
        struct file pf = {path, NULL, 0, mode};
        psi_dac = access_mode_as(&pf, want, 0x200, meta_uid, meta_gid);
    }
    int comm_dac = 0;
    if (is_comm && !(flags & 0x200000) && !(comm.own && comm.tid_node)) {
        unsigned want = (flags & 3) == 2 ? 6u : (flags & 3) ? 2u : 4u;
        if (flags & 512)
            want |= 2u;
        struct file pf = {path, NULL, 0, mode};
        comm_dac = access_mode_as(&pf, want, 0x200, meta_uid, meta_gid);
    }
    int fd = fd_find(3, 0);
    int rc = (flags & 192) == 192 ? -EEXIST : psi_dac ? psi_dac : comm_dac ? comm_dac :
             (*link && (flags & 0x20000) && !(flags & 0x200000)) ? -ELOOP :
             (!dir && (flags & 0x10000)) ? -ENOTDIR :
             (!writable && !(flags & 0x200000) && (flags & (3 | 512))) ? (dir ? -EISDIR : -EACCES) :
             (fd >= (int)guest_nofile_limit() || fd >= MAXFD) ? -EMFILE : 0;
    struct proc_mount_open *o = rc ? NULL : calloc(1, sizeof *o);
    if (!o || zx_event_create(0, &handles[fd].event)) {
        free(o);
        free(data);
        return rc ? rc : -ENOMEM;
    }
    zx_object_signal(handles[fd].event, 0, ZX_USER_SIGNAL_1);
    strcpy(o->name, path);
    o->node = (struct file){o->name, &pm_marker, 0, mode};
    o->view = mount_ns_retain();
    o->kind = dir ? PM_DIR : PM_TEXT;
    if (is_comm)
        o->comm = comm;
    o->maps = data;
    o->maps_size = len;
    fd_set_file(fd, &o->node);
    handles[fd].flags = flags & (0x200000 | 0x800 | 3);
    handles[fd].cloexec = flags & 0x80000;
    return fd;
}

static const char *proc_child(const char *dir, const char *path) {
    size_t n = strlen(dir);
    return !strncmp(dir, path, n) && path[n] == '/' && path[n + 1] &&
           !strchr(path + n + 1, '/') ? path + n + 1 : NULL;
}

// Directory offsets for volatile lists are based on the underlying numeric
// identifier, so closing a lower fd cannot skip the next live descriptor.
static const char *const proc_extra_list[] = {
    "/proc/self", "/proc/thread-self", "/proc/mounts", "/proc/keys",
    "/proc/sys/fs/verity/require_signatures", "/proc/sys/fs/fom",
    "/proc/sys/hguard/user_list", "/proc/sys/kernel/hung_task_timeout_secs", NULL
};
static int proc_dup_listed(const char *full) {
    if (proc_index(full))
        return 1;
    for (unsigned i = 0; proc_dirs[i]; ++i)
        if (!strcmp(full, proc_dirs[i]))
            return 1;
    for (unsigned i = 0; proc_local[i]; ++i)
        if (!strcmp(full, proc_local[i]))
            return 1;
    for (unsigned i = 0; proc_extra_list[i]; ++i)
        if (!strcmp(full, proc_extra_list[i]))
            return 1;
    return 0;
}

static int proc_entry(const char *path, size_t *cookie, char name[256], unsigned *type) {
    const char *s = proc_suffix(path);
    *type = 4;
    if (*cookie < 2) {
        strcpy(name, *cookie ? ".." : ".");
        return 1;
    }
    size_t pos = *cookie - 2;
    if (s && (!strcmp(s, "/fd") || !strcmp(s, "/fdinfo"))) {
        if (pos >= MAXFD)
            return 0;
        unsigned next = fd_find(pos, 1);
        if (next >= MAXFD)
            return 0;
        *type = s[3] ? 8 : 10;
        snprintf(name, 256, "%u", next);
        *cookie = next + 2;
        return 1;
    }
    if (s && !strcmp(s, "/task")) {
        unsigned ids[FL_SECONDARY_THREADS + 1], next = UINT32_MAX;
        unsigned n = proc_task_ids(ids, FL_SECONDARY_THREADS + 1);
        for (unsigned i = 0; i < n; ++i)
            if (ids[i] >= pos && ids[i] < next)
                next = ids[i];
        if (next == UINT32_MAX)
            return 0;
        snprintf(name, 256, "%u", next);
        *cookie = next + 2;
        return 1;
    }
    if (s && !strcmp(s, "/ns")) {
        if (pos)
            return 0;
        strcpy(name, "mnt");
        *type = 10;
        return 1;
    }
    if (s && !strcmp(s, "/attr")) {
        static const char *const attrs[] = {"current", "exec", "sockcreate"};
        if (pos >= sizeof attrs / sizeof attrs[0])
            return 0;
        strcpy(name, attrs[pos]);
        *type = 8;
        return 1;
    }
    if (s || (path[6] >= '0' && path[6] <= '9')) {
        static const char *const basic[] = {"stat", "statm", "comm", "status", NULL};
        static const char *const task[] = {"stat", "statm", "status", "comm", "io", "schedstat",
                                            "limits", "children", NULL};
        const char *const *list = !s ? basic : *s ? task : proc_task_names;
        for (unsigned i = 0; list[i]; ++i)
            if (pos == i) {
                strcpy(name, list[i]);
                *type = !strcmp(name, "exe") || !strcmp(name, "cwd") || !strcmp(name, "root") ? 10 :
                        !strcmp(name, "fd") || !strcmp(name, "fdinfo") || !strcmp(name, "task") ||
                        !strcmp(name, "attr") || !strcmp(name, "ns") ? 4 : 8;
                return 1;
            }
        return 0;
    }
    const char *const *lists[] = {proc_dirs, proc_local, fl_proc_paths + 1, proc_extra_list};
    for (unsigned j = 0; j < 4; ++j)
        for (unsigned i = 0; lists[j][i]; ++i) {
            const char *leaf = proc_child(path, lists[j][i]);
            if (!leaf || pos--)
                continue;
            strcpy(name, leaf);
            *type = !j || (j == 3 && i == 5) ? 4 : j == 3 && i < 3 ? 10 : 8;
            return 1;
        }
    if (!strncmp(path, "/proc", 5) && (path[5] == 0 || path[5] == '/')) {
        for (unsigned i = 0; i < PE_N_COUNT; ++i) {
            const struct proc_ext_node *e = &pe_nodes[i];
            if ((e->flags & (PE_F_NOLIST | PE_F_EXT)) || proc_dup_listed(e->path))
                continue;
            const char *leaf = proc_child(path, e->path);
            if (!leaf || pos--)
                continue;
            strcpy(name, leaf);
            *type = e->kind == PE_DIR ? 4 : 8;
            return 1;
        }
    }
    if (strcmp(path, "/proc") || pos >= FL_PID_LIMIT)
        return 0;
    unsigned pid = proc_next_pid(pos ? pos : 1);
    if (!pid)
        return 0;
    *cookie += pid - pos;
    snprintf(name, 256, "%u", pid);
    return 1;
}
static long proc_getdents(const char *path, unsigned fd, uint64_t *x) {
    size_t used = 0;
    for (;;) {
        struct { uint64_t ino, off; uint16_t len; uint8_t type; char name[256]; } d = {0};
        size_t pos = handles[fd].pos;
        unsigned type;
        if (pos >= 2 && cg_visible(path)) {
            struct proc_mount_open *o = (struct proc_mount_open *)handles[fd].file;
            struct cg_req req = {.action = CG_DIRECTORY, .text = d.name, .cookie = pos - 2,
                                 .inode = o->cg_inode, .mount_target = cg_vfs_mount_target(path)};
            int rc = guest_cgroup(path, &req);
            if (rc <= 0)
                return used ? (long)used : rc;
            type = req.mode;
            pos = req.cookie + 2;
        } else if (!proc_entry(path, &pos, d.name, &type))
            return used;
        d.ino = proc_hash(d.name);
        d.type = type;
        d.off = pos + 1;
        d.len = (19 + strlen(d.name) + 8) & ~7;
        if (d.len > x[2] - used)
            return used ? (long)used : -EINVAL;
        if (copyout(x[1] + used, &d, d.len) < 0)
            return used ? (long)used : -EFAULT;
        handles[fd].pos = d.off;
        used += d.len;
    }
}
