// SPDX-License-Identifier: GPL-2.0-only
// Runner glue for procfs-ext nodes. Included once from proc-extra.inc after
// proc_hash, pm_emit and struct proc_mount_open are all defined.
#include "procfs-ext-core.inc"
#include "proc-table.h"
extern struct task_table *tasks;
int fl_realtime_sample(int64_t *real_ns, int64_t *mono_ns);
long pstore_console_snapshot(char *dst, size_t cap);
long file_call(long nr, uint64_t *x);

int proc_ext_dmesg_restrict(void);

static struct proc_ext_state *pe_state(void) {
    static struct proc_ext_state fallback;
    return tasks ? &tasks->proc_ext : &fallback;
}

int proc_ext_dmesg_restrict(void) {
    const struct proc_ext_node *nd = pe_find_node("/proc/sys/kernel/dmesg_restrict");
    if (!nd)
        return 0;
    uint64_t v[3] = {0};
    pe_scalar_get(pe_state(), (unsigned)(nd - pe_nodes), v);
    return v[0] != 0;
}

int fl_proc_ext_is_dir(const char *path) {
    const struct proc_ext_node *nd = pe_find_node(path);
    return nd && nd->kind == PE_DIR;
}

int fl_proc_ext_meta_get(const char *path, unsigned *mode, unsigned *uid, unsigned *gid) {
    int idx = pe_find_index(path);
    if (idx < 0)
        return 0;
    pe_meta_get(pe_state(), (unsigned)idx, mode, uid, gid);
    return 1;
}

uint32_t fl_proc_max_user_watches(void) {
    static int cached = -1;
    if (cached < 0)
        cached = pe_find_index("/proc/sys/fs/inotify/max_user_watches");
    if (cached < 0)
        return 524288;
    uint64_t v[3];
    pe_scalar_get(pe_state(), (unsigned)cached, v);
    return (uint32_t)v[0];
}

long fl_proc_ext_chmod_chown_path(const char *path, long nr, uint64_t *x, int trailing_slash) {
    if (nr != FL_fchmodat && nr != FL_fchownat)
        return -38;
    int idx = pe_find_index(path);
    if (idx < 0 || pe_nodes[idx].kind == PE_EXTERNAL)
        return -38;
    if (trailing_slash && pe_nodes[idx].kind != PE_DIR)
        return -ENOTDIR;
    if (nr == FL_fchownat && (x[4] & ~(0x100UL | 0x1000UL)))
        return -EINVAL;
    unsigned cuid = 0, cgid = 0;
    uint64_t caps = guest_access_ids(1, &cuid, &cgid);
    int rc = pe_meta_change(pe_state(), (unsigned)idx, nr == FL_fchmodat,
                            (unsigned)x[2], (unsigned)x[3], cuid, caps);
    return rc ? rc : 0;
}

long fl_proc_ext_chmod_chown_fd(const char *path, long nr, unsigned first, unsigned second) {
    if (nr != FL_fchmod && nr != FL_fchown)
        return -38;
    int idx = pe_find_index(path);
    if (idx < 0 || pe_nodes[idx].kind == PE_EXTERNAL)
        return -38;
    unsigned cuid = 0, cgid = 0;
    uint64_t caps = guest_access_ids(1, &cuid, &cgid);
    int rc = pe_meta_change(pe_state(), (unsigned)idx, nr == FL_fchmod, first, second, cuid, caps);
    return rc ? rc : 0;
}

// Read a full volume-backed /fl-proc file in 4 KiB pages. Returns byte count or
// negative errno; on success buffer is malloc'd and NUL-terminated.
static long pe_vol_read_all(unsigned id, char **out, size_t *len_out) {
    *out = NULL;
    *len_out = 0;
    size_t used = 0;
    char *buf = malloc(1);
    if (!buf)
        return -ENOMEM;
    for (size_t off = 0; off < 1024 * 1024; ) {
        char page[FL_PROC_PAGE];
        int n = hub_proc_ext_read(id, (unsigned)off, page);
        if (n < 0) {
            if (!used) {
                free(buf);
                return n;
            }
            break;
        }
        if (n > (int)FL_PROC_PAGE)
            n = FL_PROC_PAGE;
        char *next = realloc(buf, used + (size_t)n + 1);
        if (!next) {
            free(buf);
            return -ENOMEM;
        }
        buf = next;
        memcpy(buf + used, page, (size_t)n);
        used += (size_t)n;
        off += (size_t)n;
        if (n < (int)FL_PROC_PAGE)
            break;
    }
    buf[used] = 0;
    *out = buf;
    *len_out = used;
    return (long)used;
}

static long pe_copy_text(const char *src, size_t len, char **out, size_t *len_out) {
    char *buf = malloc(len + 1);
    if (!buf)
        return -ENOMEM;
    if (len)
        memcpy(buf, src, len);
    buf[len] = 0;
    *out = buf;
    *len_out = len;
    return (long)len;
}

static long pe_pstore_kmsg(char **out, size_t *len_out) {
    size_t cap = 65536;
    char *buf = malloc(cap + 1);
    if (!buf)
        return -ENOMEM;
    long n = pstore_console_snapshot(buf, cap);
    if (n < 0)
        n = 0;
    buf[n] = 0;
    *out = buf;
    *len_out = (size_t)n;
    return n;
}

static long pe_fib_trie_local(const struct proc_ext_node *nd, char **out, size_t *len_out) {
    char page[FL_PROC_PAGE];
    char *routes = NULL;
    size_t used = 0;
    for (size_t off = 0; off < 256 * 1024; ) {
        int n = hub_proc_read(FL_P_NETROUTE, (unsigned)off, page);
        if (n < 0)
            break;
        char *next = realloc(routes, used + (size_t)n + 1);
        if (!next)
            break;
        routes = next;
        memcpy(routes + used, page, (size_t)n);
        used += (size_t)n;
        routes[used] = 0;
        off += (size_t)n;
        if (n < (int)FL_PROC_PAGE)
            break;
    }
    size_t cap = 256 * 1024;
    char *trie = malloc(cap);
    if (!trie) {
        free(routes);
        return pe_copy_text(nd->def_str ? nd->def_str : "Main:\n",
                            strlen(nd->def_str ? nd->def_str : "Main:\n"), out, len_out);
    }
    long n = routes ? pe_fib_trie_from_routes(routes, used, trie, cap) : -ENOENT;
    free(routes);
    if (n >= 0) {
        trie[n] = 0;
        *out = trie;
        *len_out = (size_t)n;
        return n;
    }
    free(trie);
    return pe_copy_text("Main:\n", 6, out, len_out);
}

static long pe_vma_text(char **out, size_t *len_out) {
    struct snapshot_storage ss = {0};
    size_t total = 0;
    if (snapshot_maps(&ss, &total)) {
        free_snapshot_storage(&ss);
        return -EIO;
    }
    size_t cap = total * 64 + 256;
    if (cap > 1024 * 1024)
        cap = 1024 * 1024;
    char *buf = malloc(cap);
    if (!buf) {
        free_snapshot_storage(&ss);
        return -ENOMEM;
    }
    int kp_idx = pe_find_index("/proc/sys/kernel/kptr_restrict");
    uint64_t kv[3] = {2, 0, 0};
    if (kp_idx >= 0)
        pe_scalar_get(pe_state(), (unsigned)kp_idx, kv);
    size_t used = 0;
    for (size_t i = 0; i < total && used + 96 < cap; ++i) {
        const zx_info_maps_t *m = &ss.maps[i];
        if (m->type != ZX_INFO_MAPS_TYPE_MAPPING || !m->size)
            continue;
        unsigned long long lo = kv[0] ? 0ULL : (unsigned long long)m->base;
        unsigned long long hi = kv[0] ? 0ULL : (unsigned long long)(m->base + m->size);
        int n = snprintf(buf + used, cap - used, "0x%016llx-0x%016llx %7zu vmalloc pages=%zu\n",
                         lo, hi, m->size, (m->size + 4095) / 4096);
        if (n < 0 || (size_t)n >= cap - used)
            break;
        used += (size_t)n;
    }
    free_snapshot_storage(&ss);
    *out = buf;
    *len_out = used;
    return (long)used;
}

static long pe_unix_text(char **out, size_t *len_out) {
    size_t cap = 8192;
    char *buf = malloc(cap);
    if (!buf)
        return -ENOMEM;
    int n = snprintf(buf, cap, "Num       RefCount Protocol Flags    Type St Inode Path\n");
    size_t used = n > 0 ? (size_t)n : 0;
    for (unsigned i = 3; i < MAXFD && i < 65536; ++i) {
        if (handles[i].file != &socket_node || handles[i].netlink || description(i) != i)
            continue;
        char pathbuf[128] = {0};
        size_t plen = handles[i].length < sizeof(handles[i].address) ? handles[i].length
                                                                     : sizeof(handles[i].address) - 1;
        if (plen) {
            if (handles[i].address[0] == 0) {
                pathbuf[0] = '@';
                for (size_t k = 1; k < plen && k < sizeof(pathbuf) - 1; ++k) {
                    unsigned char c = handles[i].address[k];
                    pathbuf[k] = c >= 32 && c < 127 ? (char)c : '.';
                }
                pathbuf[plen < sizeof(pathbuf) ? plen : sizeof(pathbuf) - 1] = 0;
            } else {
                for (size_t k = 0; k < plen && handles[i].address[k] && k < sizeof(pathbuf) - 1; ++k) {
                    unsigned char c = handles[i].address[k];
                    pathbuf[k] = c >= 32 && c < 127 ? (char)c : '.';
                }
            }
        }
        unsigned type = handles[i].kind == 2 ? 2u : handles[i].kind == 5 ? 5u : 1u;
        unsigned st = handles[i].listening ? 0x10000u : 0u;
        unsigned flags_state = (handles[i].connected || handles[i].paired) ? 3u : 1u;
        char row[256];
        int rn = snprintf(row, sizeof row, "%016llx: %08u %08u %08x %04x %02x %5lu%s%s\n",
                          (unsigned long long)(i * 4096ULL + 0x100000000ULL), 2u, 0u, st, type,
                          flags_state, (unsigned long)(i + 1), pathbuf[0] ? " " : "", pathbuf);
        if (rn < 0)
            continue;
        if (used + (size_t)rn + 1 >= cap) {
            if (cap >= 1024 * 1024)
                break;
            size_t next_cap = cap * 2;
            char *next = realloc(buf, next_cap);
            if (!next)
                break;
            buf = next;
            cap = next_cap;
        }
        memcpy(buf + used, row, (size_t)rn);
        used += (size_t)rn;
    }
    buf[used] = 0;
    *out = buf;
    *len_out = used;
    return (long)used;
}

static int pe_summary_read(unsigned id, struct proc_summary *s) {
    if (!tasks || !id || id >= FL_PID_LIMIT)
        return -1;
    const struct proc_slot *slot = &tasks->proc[id];
    for (unsigned a = 0; a < 64; ++a) {
        unsigned before = atomic_load_explicit(&slot->sequence, memory_order_acquire);
        if (before & 1)
            continue;
        uint64_t words[PROC_WORDS];
        for (unsigned i = 0; i < PROC_WORDS; ++i)
            words[i] = atomic_load_explicit(&slot->words[i], memory_order_acquire);
        atomic_thread_fence(memory_order_acquire);
        unsigned after = atomic_load_explicit(&slot->sequence, memory_order_acquire);
        if (before == after) {
            if (!tasks->owner[id])
                return -1;
            memcpy(s, words, sizeof *s);
            return 0;
        }
    }
    return -1;
}

static long pe_uidtime_text(char **out, size_t *len_out) {
    size_t cap_samples = 128, count = 0;
    struct pe_uid_row *samples = malloc(cap_samples * sizeof *samples);
    if (!samples)
        return -ENOMEM;
    if (tasks) {
        for (unsigned start = 1, guard = 0; guard < 16384 && count < cap_samples; ++guard) {
            unsigned id = proc_next_pid(start);
            if (!id || id >= FL_PID_LIMIT)
                break;
            start = id + 1;
            struct proc_summary sum;
            if (pe_summary_read(id, &sum))
                continue;
            if (count == cap_samples)
                break;
            samples[count++] = (struct pe_uid_row){.uid = sum.uid[0], .u = sum.ticks, .s = 0};
        }
    }
    size_t cap = count * 40 + 64;
    char *text = malloc(cap);
    if (!text) {
        free(samples);
        return -ENOMEM;
    }
    long n = pe_uid_cputime_format(samples, count, text, cap);
    free(samples);
    if (n < 0) {
        free(text);
        return n;
    }
    text[n] = 0;
    *out = text;
    *len_out = (size_t)n;
    return n;
}

static long pe_local_text(unsigned idx, char **out, size_t *len_out) {
    const struct proc_ext_node *nd = &pe_nodes[idx];
    if (nd->kind == PE_U64 && !strcmp(nd->path, "/proc/rdr/stats/boot_time") &&
        !atomic_load(&pe_state()->dirty[idx])) {
        int64_t real = 0, mono = 0;
        if (!fl_realtime_sample(&real, &mono) && real > mono) {
            char boot[64];
            int bn = snprintf(boot, sizeof boot, "%llu\n", (unsigned long long)(mono / 1000000000));
            if (bn > 0)
                return pe_copy_text(boot, (size_t)bn, out, len_out);
        }
    }
    char tmp[8192];
    long n = pe_snapshot_local(pe_state(), idx, tmp, sizeof tmp);
    if (n < 0)
        return n;
    return pe_copy_text(tmp, (size_t)n, out, len_out);
}

// Produce a fresh content snapshot for a non-PSI node. Always succeeds with a
// sensible fallback for volume pseudo-files rather than faking ENOENT.
static long pe_read_node_text(unsigned idx, char **out, size_t *len_out) {
    *out = NULL;
    *len_out = 0;
    const struct proc_ext_node *nd = &pe_nodes[idx];
    struct proc_ext_state *st = pe_state();
    if (nd->kind == PE_U32 || nd->kind == PE_I32 || nd->kind == PE_U64) {
        uint32_t backend = atomic_load(&st->backend[idx]);
        if (!(nd->flags & PE_F_LOCAL) && nd->vol_rel && backend != 2) {
            char *vbuf = NULL;
            size_t vlen = 0;
            long vn = pe_vol_read_all((unsigned)idx + 1, &vbuf, &vlen);
            if (vn >= 0 && vbuf) {
                if (backend == 0) {
                    uint32_t zero = 0;
                    atomic_compare_exchange_strong(&st->backend[idx], &zero, 1u);
                }
                uint64_t vals[3];
                if (pe_parse_scalar_values(nd, vbuf, vlen, vals) == 0)
                    pe_scalar_commit(st, idx, vals);
                *out = vbuf;
                *len_out = vlen;
                return (long)vlen;
            }
            free(vbuf);
            if (backend == 0)
                atomic_store(&st->backend[idx], 2u);
        }
        return pe_local_text(idx, out, len_out);
    }
    if (nd->kind == PE_VFILE) {
        char *vbuf = NULL;
        size_t vlen = 0;
        long vn = pe_vol_read_all((unsigned)idx + 1, &vbuf, &vlen);
        int is_kmsg = nd->vol_rel && !strcmp(nd->vol_rel, "kmsg");
        if (vn >= 0 && vbuf) {
            if (vlen > 0 || (!is_kmsg && !nd->def_str)) {
                *out = vbuf;
                *len_out = vlen;
                return (long)vlen;
            }
            free(vbuf);
            if (is_kmsg)
                return pe_pstore_kmsg(out, len_out);
        } else {
            free(vbuf);
            if (is_kmsg)
                return pe_pstore_kmsg(out, len_out);
            if (!strcmp(nd->vol_rel, "net/fib_trie"))
                return pe_fib_trie_local(nd, out, len_out);
        }
        const char *d = nd->def_str ? nd->def_str : "";
        return pe_copy_text(d, strlen(d), out, len_out);
    }
    switch (nd->kind) {
    case PE_CID: {
        char tmp[FL_PROC_PAGE + 1];
        int n = hub_proc_read(FL_P_CID, 0, tmp);
        if (n > 0)
            return pe_copy_text(tmp, (size_t)n, out, len_out);
        const char *d = nd->def_str ? nd->def_str : "";
        return pe_copy_text(d, strlen(d), out, len_out);
    }
    case PE_STATIC:
        return pe_copy_text(nd->def_str ? nd->def_str : "", nd->def_str ? strlen(nd->def_str) : 0,
                            out, len_out);
    case PE_BUF:
        return pe_local_text(idx, out, len_out);
    case PE_VMA:
        return pe_vma_text(out, len_out);
    case PE_UNIX:
        return pe_unix_text(out, len_out);
    case PE_UIDTIME:
        return pe_uidtime_text(out, len_out);
    default:
        return pe_local_text(idx, out, len_out);
    }
}

static long pe_sysrq_exec(const char *ubuf, size_t n) {
    if (!n || n > 64)
        return -EINVAL;
    char text[65];
    memcpy(text, ubuf, n);
    text[n] = 0;
    unsigned char key = 0;
    int rc = pe_sysrq_parse(text, n, &key);
    if (rc)
        return rc;
    int action = pe_sysrq_action(key);
    if (action < 0)
        return action;
    char log[4096];
    size_t used = 0;
    if (action == PE_SYSRQ_HELP) {
        used = (size_t)snprintf(log, sizeof log,
                                "sysrq-trigger: real h=help m=memory-info t=tasks s=sync-barrier; other letters logged safely\n");
    } else if (action == PE_SYSRQ_MEM) {
        char page[FL_PROC_PAGE];
        int got = hub_proc_read(FL_P_MEMINFO, 0, page);
        if (got > 0) {
            size_t copy = (size_t)got < sizeof log - 64 ? (size_t)got : sizeof log - 64;
            memcpy(log, page, copy);
            used = copy;
            if (used && log[used - 1] != '\n')
                log[used++] = '\n';
        }
        if (!used || used + 80 < sizeof log) {
            unsigned long long phys = (unsigned long long)(zx_system_get_physmem() >> 20);
            used += (size_t)snprintf(log + used, sizeof log - used,
                                     "sysrq-m: guest physical memory=%llu MiB\n", phys);
        }
    } else if (action == PE_SYSRQ_SYNC) {
        atomic_thread_fence(memory_order_seq_cst);
        used = (size_t)snprintf(log, sizeof log, "sysrq-s: sync barriers completed on virtual filesystems\n");
    } else if (action == PE_SYSRQ_OTHER) {
        // Record and count benign virtual sysrq commands in shared state for read-back audit.
        static _Atomic unsigned long other_sysrq_count;
        unsigned long cnt = atomic_fetch_add(&other_sysrq_count, 1) + 1;
        used = (size_t)snprintf(log, sizeof log,
                                "sysrq-trigger: virtual sysrq command '%c' recorded (count=%lu)\n",
                                key, cnt);
    } else if (action == PE_SYSRQ_TASKS) {
        used = (size_t)snprintf(log, sizeof log, "sysrq-t: live guest tasks:\n");
        if (tasks) {
            for (unsigned start = 1, count = 0; count < 48 && used + 64 < sizeof log; ++count) {
                unsigned id = proc_next_pid(start);
                if (!id || id >= FL_PID_LIMIT)
                    break;
                start = id + 1;
                struct proc_summary sum;
                if (pe_summary_read(id, &sum))
                    continue;
                for (unsigned j = 0; j < sizeof sum.comm; ++j)
                    if (sum.comm[j] == '\n' || sum.comm[j] == '\r')
                        sum.comm[j] = ' ';
                sum.comm[sizeof sum.comm - 1] = 0;
                used += (size_t)snprintf(log + used, sizeof log - used, "pid=%u uid=%u comm=%s\n",
                                         id, sum.uid[0], sum.comm);
            }
        }
    }
    if (used) {
        pstore_console_append(log, used);
        zx_debug_write(log, used);
    }
    return 0;
}

long fl_proc_ext_fd(void *o_opaque, unsigned fd, long nr, uint64_t *x) {
    struct proc_mount_open *o = o_opaque;
    unsigned idx = o->pe_id;
    const struct proc_ext_node *nd = &pe_nodes[idx];
    unsigned h = description(fd);
    unsigned fl = handles[h].flags;
    if (nr == FL_fstat) {
        unsigned mode, uid, gid;
        pe_meta_get(pe_state(), idx, &mode, &uid, &gid);
        int dir = (o->kind == PM_DIR);
        uint64_t st[16] = {3, proc_hash(o->name),
                           mode | ((uint64_t)(dir ? 2 : 1) << 32), 0, 0, 0,
                           (nd->kind == PE_BUF || nd->kind == PE_STATIC) ? o->maps_size : 0, 4096, 0};
        st[3] = uid | ((uint64_t)gid << 32);
        return copyout(x[1], st, sizeof st) < 0 ? -EFAULT : 0;
    }
    if (fl & 0x200000) // O_PATH descriptor: only fstat and metadata ops allowed
        return -EBADF;
    if (nr == FL_getdents64) {
        if (o->kind != PM_DIR)
            return -ENOTDIR;
        size_t used = 0;
        size_t pos = handles[h].pos;
        size_t dirlen = strlen(o->name);
        for (;;) {
            struct { uint64_t ino, off; uint16_t len; uint8_t type; char name[256]; } d = {0};
            unsigned type = 4;
            size_t next = pos + 1;
            if (pos < 2) {
                strcpy(d.name, pos ? ".." : ".");
            } else {
                unsigned want_idx = (unsigned)(pos - 2), seen = 0;
                const char *leaf_found = NULL;
                unsigned found_type = 8;
                for (unsigned i = 0; i < PE_N_COUNT; ++i) {
                    const struct proc_ext_node *e = &pe_nodes[i];
                    if (e->kind == PE_PSI || (e->flags & PE_F_NOLIST))
                        continue;
                    const char *p = e->path;
                    if (strlen(p) <= dirlen || strncmp(o->name, p, dirlen) || p[dirlen] != '/' ||
                        strchr(p + dirlen + 1, '/'))
                        continue;
                    if (seen++ != want_idx)
                        continue;
                    leaf_found = p + dirlen + 1;
                    found_type = e->kind == PE_DIR ? 4u : 8u;
                    break;
                }
                if (!leaf_found)
                    return used ? (long)used : 0;
                strcpy(d.name, leaf_found);
                type = found_type;
            }
            d.ino = proc_hash(d.name);
            d.type = (uint8_t)type;
            d.off = next;
            d.len = (uint16_t)((19 + strlen(d.name) + 8) & ~7u);
            if (!x[2] || d.len > x[2] - used)
                return used ? (long)used : -EINVAL;
            if (copyout(x[1] + used, &d, d.len) < 0)
                return used ? (long)used : -EFAULT;
            handles[h].pos = next;
            used += d.len;
            pos = next;
        }
    }
    if (nr == FL_read || nr == FL_pread64) {
        if (o->kind == PM_DIR)
            return -EISDIR;
        if (nd->kind == PE_SYSRQ)
            return -EINVAL; // write-only sysrq-trigger fops (no .read)
        if ((fl & 3) == 1)
            return -EBADF;
        size_t pos = nr == FL_read ? handles[h].pos : (size_t)x[3];
        if ((nr == FL_pread64 && (int64_t)x[3] < 0) || !x[2])
            return 0;
        if (!pos || !o->maps) {
            char *data = NULL;
            size_t len = 0;
            long gn = pe_read_node_text(idx, &data, &len);
            if (gn < 0) {
                free(data);
                return gn;
            }
            free(o->maps);
            o->maps = data;
            o->maps_size = len;
        }
        struct pm_stream stream = {.out = x[1], .left = x[2], .skip = pos, .kind = PM_TEXT};
        pm_emit(&stream, o->maps, o->maps_size);
        if (nr == FL_read)
            handles[h].pos += stream.done;
        return stream.done ? (long)stream.done : stream.error;
    }
    if (nr == FL_write || nr == FL_pwrite64) {
        if (!(fl & 3))
            return -EBADF;
        size_t n = x[2];
        if (!n)
            return 0;
        if (n > 4096)
            return -EINVAL;
        size_t off = nr == FL_write ? handles[h].pos : (size_t)x[3];
        if (nr == FL_pwrite64 && (int64_t)x[3] < 0)
            return -EINVAL;
        char ubuf[4097];
        if (__arch_copy_from_user(ubuf, (const void *)x[1], n))
            return -EFAULT;
        ubuf[n] = 0;
        long rc;
        if (nd->kind == PE_SYSRQ) {
            rc = pe_sysrq_exec(ubuf, n);
        } else if ((nd->kind == PE_U32 || nd->kind == PE_I32 || nd->kind == PE_U64) &&
                   !(nd->flags & PE_F_LOCAL) && nd->vol_rel &&
                   atomic_load(&pe_state()->backend[idx]) != 2) {
            uint64_t vals[3];
            rc = pe_parse_scalar_values(nd, ubuf, n, vals);
            if (!rc && off)
                rc = -EINVAL;
            if (!rc) {
                int wrc = hub_proc_ext_write((unsigned)idx + 1, ubuf, (unsigned)n);
                if (wrc == 0) {
                    uint32_t zero = 0;
                    atomic_compare_exchange_strong(&pe_state()->backend[idx], &zero, 1u);
                    pe_scalar_commit(pe_state(), idx, vals);
                    rc = 0;
                } else {
                    // Kernel handler refused or node absent: keep consistent local state.
                    atomic_store(&pe_state()->backend[idx], 2u);
                    rc = pe_node_write_local(pe_state(), idx, ubuf, n, off);
                }
            }
        } else {
            rc = pe_node_write_local(pe_state(), idx, ubuf, n, off);
        }
        if (rc)
            return rc;
        if (nr == FL_write)
            handles[h].pos += n;
        return (long)n;
    }
    if (nr == FL_lseek) {
        if (x[2] > 1)
            return -EINVAL;
        int64_t base = x[2] == 0 ? 0 : (int64_t)handles[h].pos;
        if (__builtin_add_overflow(base, (int64_t)x[1], &base) || base < 0)
            return -EINVAL;
        handles[h].pos = (size_t)base;
        return base;
    }
    return -38;
}

long fl_proc_ext_path(const char *path, long nr, uint64_t *x, unsigned access_flags) {
    int idx = pe_find_index(path);
    if (idx < 0) {
        const char *s = proc_suffix(path);
        if (s && !strncmp(s, "/net/", 5) && strlen(s) < 500) {
            char full[512];
            int n = snprintf(full, sizeof full, "/proc%s", s);
            if (n > 0 && (size_t)n < sizeof full)
                idx = pe_find_index(full);
        }
        if (idx < 0)
            return -38;
        path = pe_nodes[idx].path;
    }
    const struct proc_ext_node *nd = &pe_nodes[idx];
    if (nd->kind == PE_EXTERNAL)
        return -38;
    int dir = nd->kind == PE_DIR;
    unsigned mode, uid, gid;
    pe_meta_get(pe_state(), (unsigned)idx, &mode, &uid, &gid);
    struct file vnode = {path, NULL, 0, mode};

    if (nd->kind == PE_PSI) {
        if (nr == FL_newfstatat) {
            uint64_t st[16] = {3, proc_hash(path), mode | (1UL << 32), 0, 0, 0, 0, 4096, 0};
            st[3] = uid | ((uint64_t)gid << 32);
            return copyout(x[2], st, sizeof st) < 0 ? -EFAULT : 0;
        }
        if (nr == FL_faccessat) {
            if (x[2] & ~7UL)
                return -EINVAL;
            return access_mode_as(&vnode, (unsigned)x[2], access_flags, uid, gid);
        }
        return -38; // openat handled by proc_extra_path PSI engine
    }

    if (nr == FL_newfstatat) {
        uint64_t st[16] = {3, proc_hash(path), mode | ((uint64_t)(dir ? 2 : 1) << 32), 0, 0, 0, 0, 4096, 0};
        st[3] = uid | ((uint64_t)gid << 32);
        return copyout(x[2], st, sizeof st) < 0 ? -EFAULT : 0;
    }
    if (nr == FL_faccessat) {
        if (x[2] & ~7UL)
            return -EINVAL;
        return access_mode_as(&vnode, (unsigned)x[2], access_flags, uid, gid);
    }
    if (nr != FL_openat)
        return -38;

    unsigned flags = x[2];
    if ((flags & 192) == 192)
        return -EEXIST;
    if ((flags & 3) == 3)
        return -EINVAL;
    if ((flags & 0x10000) && !dir)
        return -ENOTDIR;
    if (dir && (flags & (3 | 512)))
        return -EISDIR;
    if (!(flags & 0x200000)) { // Not O_PATH: apply Linux DAC against live mode/uid/gid
        unsigned want = (flags & 3) == 2 ? 6u : (flags & 3) ? 2u : 4u;
        int arc = access_mode_as(&vnode, want, 0x200, uid, gid);
        if (arc)
            return arc;
        if ((flags & 512) && (access_mode_as(&vnode, 2, 0x200, uid, gid) != 0))
            return -EACCES;
    }
    if (nd->kind == PE_BUF && (flags & 512))
        pe_buf_truncate(pe_state(), (unsigned)idx);

    // Lazy generation on first read keeps open cheap and write-only nodes clean.
    int fd = fd_find(3, 0);
    if (fd >= (int)guest_nofile_limit() || fd >= MAXFD)
        return -EMFILE;
    struct proc_mount_open *o = calloc(1, sizeof *o);
    if (!o)
        return -ENOMEM;
    if (zx_event_create(0, &handles[fd].event)) {
        free(o);
        return -ENOMEM;
    }
    zx_object_signal(handles[fd].event, 0, ZX_USER_SIGNAL_1);
    strcpy(o->name, path);
    o->node = (struct file){o->name, &pe_marker, 0, mode};
    o->view = mount_ns_retain();
    o->kind = dir ? PM_DIR : PM_TEXT;
    o->pe_id = (unsigned)idx;
    o->maps = NULL;
    o->maps_size = 0;
    fd_set_file(fd, &o->node);
    handles[fd].flags = flags & (0x200000 | 0x800 | 0x400 | 3);
    handles[fd].cloexec = flags & 0x80000;
    return fd;
}
