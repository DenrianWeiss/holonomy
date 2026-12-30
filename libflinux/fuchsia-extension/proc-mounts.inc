// SPDX-License-Identifier: GPL-2.0-only
// Follow Linux fs/proc_namespace.c. Pin the opening namespace and root, not
// a global string or a per-thread cursor. Access is serialized by guest gate.
enum proc_mount_kind { PM_MOUNTS, PM_INFO, PM_STATS, PM_MAPS, PM_NS, PM_COUNT, PM_TEXT, PM_DIR };
static const char *const pm_names[] = {"/proc/self/mounts", "/proc/self/mountinfo",
                                       "/proc/self/mountstats", "/proc/self/maps", "/proc/self/ns/mnt"};
struct proc_mount_open {
    struct file node;
    struct guest_mount_ns *view;
    enum proc_mount_kind kind;
    char root[512], name[512];
    char *maps;
    size_t maps_size;
    unsigned cg_inode, cg_tree, pe_id;
    struct proc_comm_ref comm;
#ifdef FL_CORE_IMAGES
    struct psi_trigger psi;
    unsigned psi_active;
#endif
};
static const unsigned char pm_marker;
static const unsigned char pe_marker;
static int proc_mount_node(const struct file *f) {
    return f && (f->data == &pm_marker || f->data == &pe_marker);
}
static void proc_mount_close(const struct file *f) {
    if (!proc_mount_node(f))
        return;
    FOR_OPEN_FD(int, i, 0)
        if (handles[i].file == f)
            return;
    struct proc_mount_open *o = (struct proc_mount_open *)f;
    free(o->maps);
    mount_ns_release(o->view);
    free(o);
}

static uint64_t pm_inode(struct guest_mount_ns *view) {
    if (!view->inode) {
        uint64_t id;
        zx_cprng_draw(&id, sizeof id);
        view->inode = (id & 0x7fffffff) | 0x80000000u;
    }
    return view->inode;
}
static long pm_stat(unsigned kind, int link, uintptr_t dst, struct guest_mount_ns *view) {
    unsigned mode = link ? 0120777 : (kind == PM_STATS ? 0100400 : 0100444);
    uint64_t st[16] = {3, 0x110000u + kind + (link ? PM_COUNT : 0), mode | (1UL << 32),
                       0, 0, 0, link ? 11 : 0, 4096};
    if (kind == PM_NS && !link) {
        st[0] = 4;
        st[1] = pm_inode(view);
    }
    return copyout(dst, st, sizeof st) < 0 ? -14 : 0;
}
static int pm_index(const char *path) {
    if (strncmp(path, "/proc/", 6))
        return -1;
    const int link = !strcmp(path, "/proc/mounts");
    const char *name = path + 6;
    if (link)
        name = "mounts";
    else if (!strncmp(name, "self/", 5))
        name += 5;
    else if (!strncmp(name, "thread-self/", 12))
        name += 12;
    else {
        const char *d = name;
        while (*d >= '0' && *d <= '9')
            ++d;
        if (d == name || *d != '/')
            return -1;
        name = d + 1;
    }
    unsigned k = 0;
    while (k < PM_COUNT && strcmp(name, pm_names[k] + 11))
        ++k;
    return k == PM_COUNT ? -1 : (int)k;
}

static int proc_mount_statfs(const char *path) {
    return !strcmp(path, "/proc") || !strncmp(path, "/proc/", 6) || pm_index(path) >= 0 || self_proc(path) ||
           oom_target(path) || !strcmp(path, "/proc/filesystems") ||
           !strcmp(path, "/proc/cmdline") || !strcmp(path, "/proc/thread-self");
}

static long proc_mount_path(const char *path, long nr, uint64_t *x) {
    int k = pm_index(path);
    if (k < 0)
        return -38;
    const int link = k == PM_NS || !strcmp(path, "/proc/mounts");
    if (nr == FL_readlinkat) {
        if (!link || !x[3])
            return -22;
        if (k == PM_NS) {
            char text[40];
            size_t n = snprintf(text, sizeof text, "mnt:[%llu]", (unsigned long long)pm_inode(fs_view));
            return copyout(x[2], text, x[3] < n ? x[3] : n);
        }
        return copyout(x[2], "self/mounts", x[3] < 11 ? x[3] : 11);
    }
    if (nr == FL_newfstatat)
        return pm_stat(k, link && (x[3] & 0x100), x[2], fs_view);
    if (nr == FL_faccessat)
        return x[2] & ~7UL ? -22 : (x[2] & 3) ? -13 : 0;
    if (nr != FL_openat)
        return -38;
    unsigned flags = x[2];
    if ((flags & 192) == 192)
        return -17;
    if (link && (flags & 0x20000) && !(flags & 0x200000))
        return -40;
    if (flags & 0x10000)
        return -20;
    if (!(flags & 0x200000) && (flags & (3 | 512)))
        return -13;
    int fd = 3;
    int limit = (int)guest_nofile_limit();
    fd = fd_find(fd, 0);
    if (fd >= limit)
        return -24;
    struct proc_mount_open *o = calloc(1, sizeof *o);
    if (!o)
        return -12;
    if (zx_event_create(0, &handles[fd].event)) {
        free(o);
        return -12;
    }
    zx_object_signal(handles[fd].event, 0, ZX_USER_SIGNAL_1);
    o->node.path = pm_names[k];
    o->node.data = &pm_marker;
    o->node.mode = k == PM_STATS ? 0100400 : 0100444;
    o->view = mount_ns_retain();
    if (k == PM_NS)
        pm_inode(o->view);
    o->kind = k;
    strcpy(o->root, guest_fs_root());
    fd_set_file(fd, &o->node);
    handles[fd].flags = flags & (0x200000 | 0x800);
    handles[fd].cloexec = flags & 0x80000;
    return fd;
}

// Emit only the requested byte range, including short reads in the middle
// of an octal escape. Never truncate the table to a fixed number of bytes.
struct pm_stream {
    uintptr_t out;
    size_t skip, left, done;
    int error;
    enum proc_mount_kind kind;
};
static void pm_emit(struct pm_stream *s, const char *v, size_t n) {
    if (!s->left)
        return;
    if (n <= s->skip) {
        s->skip -= n;
        return;
    }
    v += s->skip;
    n -= s->skip;
    s->skip = 0;
    if (n > s->left)
        n = s->left;
    if (s->out + s->done < s->out || copyout(s->out + s->done, v, n) < 0) {
        s->error = -14;
        s->left = 0;
        return;
    }
    s->left -= n;
    s->done += n;
}
static void pm_escape(struct pm_stream *s, const char *p) {
    while (*p && s->left) {
        size_t n = strcspn(p, " \t\n\\");
        pm_emit(s, p, n);
        p += n;
        if (*p) {
            unsigned c = (unsigned char)*p++;
            char escape[] = {'\\', '0' + (c >> 6), '0' + ((c >> 3) & 7), '0' + (c & 7)};
            pm_emit(s, escape, sizeof escape);
        }
    }
}
enum pm_fs { PM_ROM = 1, PM_TMP, PM_PROC, PM_SELINUX, PM_SYS, PM_CONFIG, PM_CGROUP, PM_LOG, PM_EXT4, PM_HMDFS, PM_SHAREFS };
static enum pm_fs pm_device(const char *path) {
    if (cg_path_visible(path) || cg_visible(path))
        return PM_CGROUP;
    if (below(path, "/proc"))
        return PM_PROC;
    if (below(path, "/sys/fs/selinux"))
        return PM_SELINUX;
    if (below(path, "/sys"))
        return PM_SYS;
    if (below(path, "/config"))
        return PM_CONFIG;
    if (guest_log_volume(path))
        return PM_LOG;
    if (storage_tree(path) || below(path, "/tmp") || below(path, "/dev"))
        return PM_TMP;
    return PM_ROM;
}
static void pm_row(struct pm_stream *s, unsigned id, unsigned parent, enum pm_fs fs,
                   const char *source, const char *target, unsigned shared, unsigned unbindable,
                   unsigned ext4_flags) {
    static const char *const types[] = {NULL, "romfs", "tmpfs", "proc", "selinuxfs", "sysfs", "configfs", "cgroup", "tmpfs", "ext4", "hmdfs", "sharefs"};
    char cg_ft[16], cg_fo[192], ext4_opts[160];
    const char *type = types[fs], *mode = fs == PM_ROM ? "ro" : "rw";
    // restorecon excludes mounts without seclabel. Only writable guest
    // workspaces implement security.selinux and policy-checked relabeling.
    // In mountinfo this belongs to the superblock, after the separator.
    const char *options = fs == PM_TMP ? "rw,seclabel" : mode;
    if (fs == PM_CONFIG) {
        mode = "rw,nosuid,nodev,noexec";
        if (s->kind != PM_INFO)
            options = mode;
    }
    if (fs == PM_CGROUP) {
        if (!cg_mount_format(target, cg_ft, sizeof cg_ft, cg_fo, sizeof cg_fo) &&
            !cg_mount_format(source, cg_ft, sizeof cg_ft, cg_fo, sizeof cg_fo)) {
            unsigned controller = cg_type(source);
            if (controller == 4)
                controller = cg_type(target);
            static const char *const mount_opts[] = {"rw,pids", "rw,memory", "rw,cpuset", "rw,cpu", "rw"};
            snprintf(cg_ft, sizeof cg_ft, "cgroup");
            snprintf(cg_fo, sizeof cg_fo, "%s", mount_opts[controller]);
        }
        type = cg_ft;
        options = cg_fo;
        mode = cg_fo[0] == 'r' && cg_fo[1] == 'o' ? "ro" : "rw";
    }
    if (fs == PM_EXT4 || fs == PM_HMDFS || fs == PM_SHAREFS) {
        size_t used = (size_t)snprintf(ext4_opts, sizeof ext4_opts, "%s",
                                       ext4_flags & 1 ? "ro" : "rw");
        static const struct { unsigned bit; const char *name; } fopt[] = {
            {2, "nosuid"}, {4, "nodev"}, {8, "noexec"}, {1024, "noatime"}
        };
        for (unsigned k = 0; k < sizeof fopt / sizeof fopt[0]; ++k)
            if ((ext4_flags & fopt[k].bit) && used + strlen(fopt[k].name) + 2 < sizeof ext4_opts) {
                ext4_opts[used++] = ',';
                size_t nl = strlen(fopt[k].name);
                memcpy(ext4_opts + used, fopt[k].name, nl + 1);
                used += nl;
            }
        mode = options = ext4_opts;
    }
    if (fs == PM_PROC && !strcmp(source, "/proc"))
        options = "rw,gid=3009,hidepid=2";
    if (fs == PM_LOG) {
        mode = "rw,nosuid,nodev,noatime";
        options = "rw,nosuid,nodev,noatime,seclabel";
    } else if (fs == PM_TMP && storage_flags(source) == 2) {
        mode = "rw,nosuid";
        options = "rw,nosuid,seclabel";
    } else if (fs == PM_TMP && storage_flags(source) == 14) {
        mode = "rw,nosuid,nodev,noexec";
        options = "rw,nosuid,nodev,noexec,seclabel";
    } else if (fs == PM_TMP && shm_pool(source)) {
        mode = "rw,nosuid,noexec";
        options = "rw,nosuid,noexec,seclabel,size=1048576k";
    }
    char buf[128];
    if (s->kind == PM_INFO) {
        pm_emit(s, buf, snprintf(buf, sizeof buf, "%u %u 0:%u ", id, parent, fs));
        const char *root = fs == PM_HMDFS || fs == PM_SHAREFS ? "/" : source;
        if (fs == PM_HMDFS) {
            unsigned user, kind;
            if (hm_target(target, &user, &kind)) {
                if (kind == HM_MEDIA)
                    root = "/device_view";
                else if (kind == HM_CLOUD)
                    root = "/cloud_merge_view";
                else if (kind == HM_DOCS)
                    root = "/device_view/local/files/Docs";
            }
        }
        pm_escape(s, root);
        pm_emit(s, " ", 1);
        pm_escape(s, target);
        pm_emit(s, buf, snprintf(buf, sizeof buf, " %s", mode));
        if (shared)
            pm_emit(s, buf, snprintf(buf, sizeof buf, " shared:%u", shared));
        if (unbindable)
            pm_emit(s, " unbindable", 11);
        pm_emit(s, buf, snprintf(buf, sizeof buf, " - %s %s %s\n", type,
                                 fs == PM_EXT4 || fs == PM_HMDFS || fs == PM_SHAREFS ? source : type, options));
    } else if (s->kind == PM_STATS) {
        pm_emit(s, buf, snprintf(buf, sizeof buf, "device %s mounted on ", type));
        pm_escape(s, target);
        pm_emit(s, buf, snprintf(buf, sizeof buf, " with fstype %s\n", type));
    } else {
        if (fs == PM_EXT4 || fs == PM_HMDFS || fs == PM_SHAREFS) {
            pm_escape(s, source);
            pm_emit(s, " ", 1);
        }
        else
            pm_emit(s, buf, snprintf(buf, sizeof buf, "%s ", type));
        pm_escape(s, target);
        pm_emit(s, buf, snprintf(buf, sizeof buf, " %s %s 0 0\n", type, options));
    }
}
static const char *pm_relative(const char *path, const char *root) {
    if (!strcmp(root, "/"))
        return path;
    if (!below(path, root))
        return NULL;
    return path[strlen(root)] ? path + strlen(root) : "/";
}
static void pm_show(struct pm_stream *s, const struct proc_mount_open *o) {
    const struct guest_mount_ns *ns = o->view;
    static const struct { const char *path; enum pm_fs fs; } fixed[] = {
        {"/proc", PM_PROC}, {"/sys/fs/selinux", PM_SELINUX}, {"/data", PM_TMP},
        {"/mnt", PM_TMP}, {"/storage", PM_TMP}, {"/tmp", PM_TMP}, {CG_ROOT, PM_CGROUP}, {MEMCG_ROOT, PM_CGROUP},
        {CPUSET_ROOT, PM_CGROUP}, {CPUCTL_ROOT, PM_CGROUP},
#ifndef FL_BOARD_LOG_VOLUME
        {"/log", PM_LOG},
#endif
    };
    enum pm_fs fs = pm_device(o->root);
    unsigned root_group = 0, root_unbindable = 0;
    for (unsigned i = 0; i < ns->mount_count; ++i) {
        const struct guest_bind *m = &ns->mounts[i];
        if (!m->parent && !strcmp(m->target, o->root)) {
            root_group = m->group;
            fs = pm_device(m->source);
            root_unbindable = m->unbindable;
        }
    }
    pm_row(s, 1, 1, fs, "/", "/", root_group, root_unbindable, 0);
    for (unsigned i = 0; i < sizeof fixed / sizeof *fixed; ++i) {
        if (fixed[i].fs == PM_LOG && !workspace("/log", 0))
            continue;
        if (fixed[i].fs == PM_CGROUP && !cg_visible(fixed[i].path))
            continue;
        const char *target = pm_relative(fixed[i].path, o->root);
        unsigned replaced = 0;
        for (unsigned j = 0; j < ns->mount_count; ++j)
            if (!ns->mounts[j].parent && !strcmp(ns->mounts[j].target, fixed[i].path))
                replaced = 1;
        if (!replaced && target && strcmp(target, "/"))
            pm_row(s, 2 + i, 1, fixed[i].fs, "/", target, 0, 0, 0);
    }
    for (unsigned i = 0; i < ns->mount_count && s->left; ++i) {
        const struct guest_bind *m = &ns->mounts[i];
        // A child of a shared group has a backing path, not a guest path.
        // Present one row per visible peer, rooted at the peer's target.
        for (unsigned j = 0; j < (m->parent ? ns->mount_count : 1) && s->left; ++j) {
            unsigned parent = 1;
            const char *path = m->target;
            char translated[512];
            if (m->parent) {
                const struct guest_bind *peer = &ns->mounts[j];
                if (peer->group != m->parent || !below(path, peer->source))
                    continue;
                int n = snprintf(translated, sizeof translated, "%s%s", peer->target,
                                 path + strlen(peer->source));
                if (n < 0 || (size_t)n >= sizeof translated)
                    continue;
                path = translated;
                if (strcmp(peer->target, o->root) && pm_relative(peer->target, o->root))
                    parent = 16 + j;
            } else {
                for (unsigned k = 0; k < sizeof fixed / sizeof *fixed; ++k)
                    if (below(path, fixed[k].path) && pm_relative(fixed[k].path, o->root))
                        parent = 2 + k;
                for (unsigned k = i; k-- > 0;) {
                    const struct guest_bind *a = &ns->mounts[k];
                    if (!a->parent && below(path, a->target) && pm_relative(a->target, o->root)) {
                        parent = !strcmp(a->target, o->root) ? 1 : 16 + k;
                        break;
                    }
                }
            }
            const char *target = pm_relative(path, o->root);
            if (!target || !strcmp(target, "/"))
                continue;
            const char *source = m->mount_kind == GM_EXT4 ?
                "/dev/block/by-name/secure_storage" : pm_relative(m->source, o->root);
            unsigned id = m->parent ? 0x10000u + i * 0x10000u + j : 16 + i;
            enum pm_fs mfs = m->mount_kind == GM_EXT4 ? PM_EXT4 :
                m->mount_kind == GM_SHAREFS ? PM_SHAREFS :
                (cg_fs_magic(m->target) ? PM_CGROUP : pm_device(m->source));
            pm_row(s, id, parent, mfs, source ? source : "/", target, m->group, m->unbindable,
                   m->mount_flags);
        }
    }
#ifdef FL_CORE_IMAGES
    // Report device mounts in the system view only. Never disclose lower
    // storage paths to a rooted application namespace.
    if (tasks && !strcmp(o->root, "/")) {
        for (unsigned u = 0; u < HM_USERS && s->left; ++u) {
            unsigned active = atomic_load(&tasks->hm.active[u]);
            if (!active)
                continue;
            for (unsigned k = 0; k < HM_COUNT && s->left; ++k) {
                if (!(active & (1u << k)))
                    continue;
                char src[128], dst[128];
                // Bind aliases report the same superblock source. OH
                // MountPointToList uses this prefix for reverse teardown.
                snprintf(src, sizeof src, hm_pairs[k >= HM_MEDIA ? HM_ACCOUNT : k].source, u);
                snprintf(dst, sizeof dst, hm_pairs[k].target, u);
                unsigned base = 0x4000000u + u * HM_COUNT;
                unsigned parent = k == HM_DOCS ? base + HM_CLOUD : k >= HM_MEDIA ? 6 : 5;
                pm_row(s, base + k, parent, k == HM_SHARE ? PM_SHAREFS : PM_HMDFS,
                       src, dst, 0, 0, 4);
            }
        }
    }
    // FunctionFS has a per-instance superblock outside the ordinary
    // bind list. Keep the mount paths relative to this reader's root.
    unsigned mask = tasks ? atomic_load(&tasks->ffs_mounts) : 0;
    for (unsigned i = 0; i < 2 && s->left; ++i) {
        if (!(mask & (1u << i)))
            continue;
        const char *name = i ? "hdc" : "adb";
        const char *target = pm_relative(i ? "/dev/usb-ffs/hdc" : "/dev/usb-ffs/adb", o->root);
        if (!target || !strcmp(target, "/"))
            continue;
        char line[128];
        int n;
        if (s->kind == PM_INFO)
            n = snprintf(line, sizeof line, "%u 1 0:%u / %s rw - functionfs %s rw\n",
                         12 + i, 12 + i, target, name);
        else if (s->kind == PM_STATS)
            n = snprintf(line, sizeof line, "device %s mounted on %s with fstype functionfs\n", name, target);
        else
            n = snprintf(line, sizeof line, "%s %s functionfs rw 0 0\n", name, target);
        pm_emit(s, line, n);
    }
#endif
    // Also present registered cgroup mounts whose namespace record is owned by the
    // runner mount wrapper rather than the generic namespace mount table.
    for (unsigned slot = 0; slot < CG_MOUNT_SLOTS && s->left; ++slot) {
        char mtarget[256], mft[16], mopts[192];
        if (!cg_mount_row_info(slot, mtarget, sizeof mtarget, mft, sizeof mft, mopts, sizeof mopts))
            continue;
        int duplicate = 0;
        for (unsigned i = 0; i < sizeof fixed / sizeof *fixed; ++i)
            if (!strcmp(fixed[i].path, mtarget))
                duplicate = 1;
        for (unsigned j = 0; j < ns->mount_count; ++j)
            if (!strcmp(ns->mounts[j].target, mtarget))
                duplicate = 1;
        if (duplicate)
            continue;
        const char *target = pm_relative(mtarget, o->root);
        if (!target || !strcmp(target, "/"))
            continue;
        pm_row(s, 0x20000u + slot * 16u, 1, PM_CGROUP, mtarget, target, 0, 0, 0);
    }
}

#include "proc-maps.inc"

#include "pids-vfs.inc"
#include "proc-extra.inc"
static long proc_mount_fd(const struct file *file, long nr, uint64_t *x) {
    if (!proc_mount_node(file))
        return -38;
    struct proc_mount_open *o = (struct proc_mount_open *)file;
    unsigned fd = description(x[0]);
    if (o->cg_inode) {
        int rc = cg_fd(o, fd, nr, x);
        if (rc != -38)
            return rc;
    }
    if (file->data == &pe_marker)
        return fl_proc_ext_fd(o, fd, nr, x);
    if (nr == FL_fstat && (o->kind == PM_DIR || o->kind == PM_TEXT)) {
        uint64_t st[16] = {3, proc_hash(o->name), file->mode | (1UL << 32), 0, 0, 0, 0, 4096};
        if (!strcmp(o->name, "/proc/cmdline"))
            st[3] = (uint64_t)guest_cmdline_gid() << 32;
        else {
            unsigned pm, uid, gid;
            if (fl_proc_ext_meta_get(o->name, &pm, &uid, &gid)) {
                st[2] = pm | (1UL << 32);
                st[3] = uid | ((uint64_t)gid << 32);
            }
        }
        return copyout(x[1], st, sizeof st) < 0 ? -EFAULT : 0;
    }
    if (nr == FL_fstat)
        return pm_stat(o->kind, 0, x[1], o->view);
    if (o->kind == PM_DIR && nr == FL_getdents64)
        return handles[fd].flags & 0x200000 ? -EBADF : proc_getdents(o->name, fd, x);
    if (o->kind == PM_DIR && (nr == FL_read || nr == FL_pread64 || nr == FL_readv))
        return -EISDIR;
    if (o->kind == PM_NS && (nr == FL_read || nr == FL_pread64 || nr == FL_readv))
        return -22;
    if (o->kind == PM_TEXT && (nr == FL_write || nr == FL_pwrite64)) {
        if (o->comm.id) {
            long rc = proc_comm_write(&o->comm, handles[fd].flags, (const void *)x[1], x[2]);
            if (rc == -ESRCH) {
                static unsigned misses;
                unsigned n = ++misses;
                if (n <= 4 || !(n & (n - 1))) {
                    char msg[160];
                    snprintf(msg, sizeof msg, "FL_PROC_COMM_ESRCH pid=%u fd=%u tid=%u gen=%llu samples=%u\n",
                             o->comm.id, (unsigned)x[0], o->comm.tid,
                             (unsigned long long)o->comm.generation, n);
                    zx_debug_write(msg, strlen(msg));
                }
            }
            if (rc > 0 && nr == FL_write)
                handles[fd].pos += rc;
            return rc;
        }
    }
#ifdef FL_CORE_IMAGES
    if (o->kind == PM_TEXT && mc_psi_name(o->name) && (nr == FL_write || nr == FL_pwrite64)) {
        if ((handles[fd].flags & 0x200000) || !(handles[fd].flags & 3))
            return -EBADF;
        if (!x[2])
            return -EINVAL;
        if (x[2] > 32)
            return -EINVAL;
        char buf[33] = {0};
        if (__arch_copy_from_user(buf, (const void *)x[1], x[2]))
            return -EFAULT;
        int rc = mc_psi_attach(fd, o, buf);
        if (rc)
            return rc;
        if (nr == FL_write)
            handles[fd].pos += x[2];
        return x[2];
    }
#endif
#ifdef FL_CORE_IMAGES
    if (o->kind == PM_TEXT && (nr == FL_write || nr == FL_pwrite64)) {
        unsigned id = proc_index(o->name);
        if ((id != FL_P_HOSTNAME && id != FL_P_DOMAINNAME) ||
            (handles[fd].flags & 0x200000) || !(handles[fd].flags & 3))
            return -EBADF;
        if (!initial_task())
            return -EACCES;
        if (!x[2])
            return 0;
        if ((nr == FL_write ? handles[fd].pos : x[3]) || x[2] > 65)
            return -EINVAL;
        char buf[66] = {0};
        if (__arch_copy_from_user(buf, (const void *)x[1], x[2]))
            return -EFAULT;
        buf[strcspn(buf, "\n")] = 0;
        int rc = hub_proc_set_uts(id, buf);
        if (rc)
            return rc;
        if (nr == FL_write)
            handles[fd].pos += x[2];
        return x[2];
    }
#endif
    if (nr == FL_write || nr == FL_pwrite64 || nr == FL_writev || nr == FL_pwritev)
        return -9;
    if (nr == FL_lseek && x[2] > 4)
        return -22;
    if (nr != FL_read && nr != FL_pread64 && nr != FL_lseek)
        return -38;
    if (handles[fd].flags & 0x200000)
        return -9;
    if (nr == FL_lseek)
        return -38; // Generic descriptor seek handles SET and CUR.
    size_t pos = nr == FL_read ? handles[fd].pos : x[3];
    if ((long)pos < 0)
        return -22;
    if ((handles[fd].flags & 3) == 1)
        return -EBADF;
    int regenerate = !pos && !o->cg_inode && o->kind == PM_TEXT &&
                     ((o->node.mode & 0200) || !strcmp(o->name, "/proc/self/cgroup"));
#ifdef FL_CORE_IMAGES
    regenerate |= !pos && !o->cg_inode && o->kind == PM_TEXT && mc_psi_name(o->name);
#endif
    if (regenerate) {
        char *data = NULL;
        int n;
        if (o->comm.id) {
            data = malloc(17);
            n = data ? proc_comm_read(&o->comm, data, 17) : -ENOMEM;
        } else {
            n = proc_text(o->name, &data);
        }
        if (n < 0) {
            free(data);
            return n;
        }
        free(o->maps);
        o->maps = data;
        o->maps_size = n;
    }
    struct pm_stream stream = {.out = x[1], .left = x[2], .skip = pos, .kind = o->kind};
    if (o->kind == PM_TEXT)
        pm_emit(&stream, o->maps, o->maps_size);
    else if (o->kind == PM_MAPS)
        pm_maps_read(&stream, o);
    else
        pm_show(&stream, o);
    if (nr == FL_read)
        handles[fd].pos += stream.done;
    return stream.done ? (long)stream.done : stream.error;
}

// fs/proc_namespace.c mounts_poll: always readable, also POLLPRI and
// POLLERR when the watched namespace changed since the previous poll.
static int proc_mount_poll(int fd, struct fl_pollfd *p, struct fl_poll_source *s) {
    if (!proc_mount_node(by_fd(fd)))
        return -38;
    if (handles[description(fd)].flags & 0x200000) {
        p->revents = 32;
        return 0;
    }
    s->handle = handles[fd].event;
    s->read = s->write = ZX_USER_SIGNAL_1;
    s->error = s->priority = ZX_USER_SIGNAL_0;
#ifdef FL_CORE_IMAGES
    struct proc_mount_open *o = (struct proc_mount_open *)handles[description(fd)].file;
    if (mc_psi_name(o->name)) {
        if (o->psi_active == 2) {
            p->revents = 2 | 32;
            s->error = s->priority = 0;
        } else if (!o->psi_active) {
            p->revents = 2 | 32;
            s->error = s->priority = 0;
        } else {
            if (atomic_exchange(&o->psi.pending, 0))
                p->revents = 2;
            zx_object_signal(handles[fd].event, ZX_USER_SIGNAL_0, 0);
            s->error = 0;
        }
    }
#endif
    return 0;
}

static void proc_mount_changed(void) {
    FOR_OPEN_FD(unsigned, i, 0) {
        if (description(i) != i || !proc_mount_node(handles[i].file))
            continue;
        const struct proc_mount_open *o = (const struct proc_mount_open *)handles[i].file;
        if (o->kind < PM_MAPS && o->view == fs_view)
            zx_object_signal(handles[i].event, 0, ZX_USER_SIGNAL_0);
    }
}
