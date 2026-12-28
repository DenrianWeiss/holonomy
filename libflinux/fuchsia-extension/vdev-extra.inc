// SPDX-License-Identifier: GPL-2.0-only
// Table-driven virtual /dev char nodes and /sys attributes backed by shared
// task_table state. Existing bootfs/power/panel/TEE nodes win lookup; these
// handlers supply missing nodes, their metadata and char I/O.
#include <sched.h>
#include <stdatomic.h>
#include "vx-tables.h"
#include "socperf29.h"
#include "proc-table.h"

extern struct task_table *tasks;

#define VX_DEV_N (sizeof vx_dev_tab / sizeof *vx_dev_tab)
#define VX_FS_N (sizeof vx_fs_tab / sizeof *vx_fs_tab)
#define VX_DIR_N (sizeof vx_dir_tab / sizeof *vx_dir_tab)
_Static_assert(VX_DEV_N <= VX_DEV_STATE_MAX, "vx dev table capacity");
_Static_assert(VX_FS_N <= VX_FS_STATE_MAX, "vx sysfs table capacity");
_Static_assert(VX_DIR_N <= VX_DIR_STATE_MAX, "vx sysfs dir table capacity");

static struct file vx_fs_objs[VX_FS_N];
static struct file vx_dir_objs[VX_DIR_N];
static struct file vx_dev_objs[VX_DEV_N];
static atomic_uint vx_init_state;

static void vx_ensure_init(void) {
    unsigned expected = 0;
    if (!atomic_compare_exchange_strong(&vx_init_state, &expected, 1)) {
        while (atomic_load(&vx_init_state) != 2)
            sched_yield();
        return;
    }
    for (size_t i = 0; i < VX_FS_N; ++i)
        vx_fs_objs[i] = (struct file){vx_fs_tab[i].path, NULL, 0, vx_fs_tab[i].mode};
    for (size_t i = 0; i < VX_DIR_N; ++i)
        vx_dir_objs[i] = (struct file){vx_dir_tab[i].path, NULL, 0, vx_dir_tab[i].mode};
    for (size_t i = 0; i < VX_DEV_N; ++i)
        vx_dev_objs[i] = (struct file){vx_dev_tab[i].path, NULL, 0, vx_dev_tab[i].mode};
    atomic_store(&vx_init_state, 2);
}

static void vx_lock(struct vx_meta *m) {
    unsigned expected = 0;
    while (!atomic_compare_exchange_weak(&m->lock, &expected, 1)) {
        expected = 0;
        sched_yield();
    }
}
static void vx_unlock(struct vx_meta *m) {
    atomic_store(&m->lock, 0);
}

static int vx_dev_index(const char *path) {
    if (!path || strncmp(path, "/dev/", 5))
        return -1;
    size_t lo = 0, hi = VX_DEV_N;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int cmp = strcmp(path, vx_dev_tab[mid].path);
        if (!cmp)
            return (int)mid;
        if (cmp < 0)
            hi = mid;
        else
            lo = mid + 1;
    }
    return -1;
}
static int vx_fs_index(const char *path) {
    if (!path || path[0] != '/')
        return -1;
    size_t lo = 0, hi = VX_FS_N;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int cmp = strcmp(path, vx_fs_tab[mid].path);
        if (!cmp)
            return (int)mid;
        if (cmp < 0)
            hi = mid;
        else
            lo = mid + 1;
    }
    return -1;
}
static int vx_dir_index(const char *path) {
    if (!path || path[0] != '/')
        return -1;
    size_t lo = 0, hi = VX_DIR_N;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int cmp = strcmp(path, vx_dir_tab[mid].path);
        if (!cmp)
            return (int)mid;
        if (cmp < 0)
            hi = mid;
        else
            lo = mid + 1;
    }
    return -1;
}

static void vx_meta_view(const struct vx_meta *m, unsigned def_mode, unsigned *mode,
                         unsigned *uid, unsigned *gid) {
    uint32_t fl = atomic_load(&m->flags);
    uint32_t mm = atomic_load(&m->mode);
    uint64_t owner = atomic_load(&m->owner);
    *mode = mm ? mm : def_mode;
    *uid = (fl & VX_F_OWNER) ? (unsigned)owner : 0;
    *gid = (fl & VX_F_OWNER) ? (unsigned)(owner >> 32) : 0;
}

static long vx_meta_change(struct vx_meta *m, unsigned def_mode, int chmod,
                           unsigned first, unsigned second) {
    unsigned uid, gid;
    uint64_t caps = guest_access_ids(1, &uid, &gid);
    uint64_t old = atomic_load(&m->owner);
    uint32_t fl = atomic_load(&m->flags);
    unsigned u = (fl & VX_F_OWNER) ? (unsigned)old : 0;
    unsigned g = (fl & VX_F_OWNER) ? (unsigned)(old >> 32) : 0;
    if (chmod) {
        if (uid != u && !(caps & (1UL << 3)))
            return -EPERM;
        if (gid != g && !guest_supplementary_group(g) && !(caps & (1UL << 4)))
            first &= ~02000u;
        atomic_store(&m->mode, (def_mode & 0170000u) | (first & 07777u));
        return 0;
    }
    if (!(caps & 1) && (uid != u || (first != UINT32_MAX && first != u) ||
        (second != UINT32_MAX && second != g && second != gid && !guest_supplementary_group(second))))
        return -EPERM;
    if (first != UINT32_MAX)
        u = first;
    if (second != UINT32_MAX)
        g = second;
    for (;;) {
        uint64_t cur = atomic_load(&m->owner);
        uint64_t next = u | ((uint64_t)g << 32);
        if (atomic_compare_exchange_weak(&m->owner, &cur, next)) {
            atomic_fetch_or(&m->flags, VX_F_OWNER);
            return 0;
        }
    }
}

static long vx_chmod_chown(const char *path, long nr, uint64_t *x, int trailing_slash) {
    if (nr != FL_fchmodat && nr != FL_fchownat)
        return -38;
    if (nr == FL_fchownat && (x[4] & ~(0x100UL | 0x1000UL)))
        return -EINVAL;
    int di = vx_dir_index(path), fi = vx_fs_index(path), vi = vx_dev_index(path);
    if (di < 0 && fi < 0 && vi < 0)
        return -38;
    if (trailing_slash && di < 0)
        return -ENOTDIR;
    if (!tasks)
        return -ENODEV;
    int chmod = nr == FL_fchmodat;
    unsigned first = x[2], second = x[3];
    if (di >= 0) {
        struct vx_meta *m = &tasks->vx_dir[di];
        return vx_meta_change(m, vx_dir_tab[di].mode, chmod, first, second);
    }
    if (fi >= 0) {
        struct vx_meta *m = &tasks->vx_fs[fi];
        return vx_meta_change(m, vx_fs_tab[fi].mode, chmod, first, second);
    }
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
    const struct file *df = lookup_link(path);
    if (df && boot_device_index(df) >= 0)
        return device_change(df, chmod, first, second);
#endif
    return vx_meta_change(&tasks->vx_dev[vi], vx_dev_tab[vi].mode, chmod, first, second);
}

static long vx_chmod_chown_fd(const struct file *file, long nr, unsigned first, unsigned second) {
    if (!file || !file->path || (nr != FL_fchmod && nr != FL_fchown))
        return -38;
    int di = vx_dir_index(file->path), fi = vx_fs_index(file->path);
    if (di < 0 && fi < 0)
        return -38;
    if (!tasks)
        return -ENODEV;
    return di >= 0 ? vx_meta_change(&tasks->vx_dir[di], vx_dir_tab[di].mode, nr == FL_fchmod, first, second) :
                     vx_meta_change(&tasks->vx_fs[fi], vx_fs_tab[fi].mode, nr == FL_fchmod, first, second);
}

// Returns 1 when vx state supplies effective stat fields.
static int vx_file_stat(const struct file *file, uint64_t *st) {
    if (!file || !file->path || !tasks)
        return 0;
    int fi = vx_fs_index(file->path), di = vx_dir_index(file->path), vi = vx_dev_index(file->path);
    unsigned mode, uid, gid;
    if (fi >= 0) {
        vx_meta_view(&tasks->vx_fs[fi], vx_fs_tab[fi].mode, &mode, &uid, &gid);
        st[2] = mode | (1UL << 32);
        st[3] = uid | ((uint64_t)gid << 32);
        return 1;
    }
    if (di >= 0) {
        vx_meta_view(&tasks->vx_dir[di], vx_dir_tab[di].mode, &mode, &uid, &gid);
        st[2] = mode | (2UL << 32);
        st[3] = uid | ((uint64_t)gid << 32);
        return 1;
    }
    if (vi >= 0 && boot_device_index(file) < 0) {
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
        const struct file *df = lookup_link(file->path);
        struct file view;
        uint64_t ids;
        if (df && device_view(df, &view, &ids)) {
            st[2] = (st[2] & ~0xffffffffUL) | view.mode;
            st[3] = ids;
        } else
#endif
        {
            vx_meta_view(&tasks->vx_dev[vi], vx_dev_tab[vi].mode, &mode, &uid, &gid);
            st[2] = (st[2] & ~0xffffffffUL) | mode;
            st[3] = uid | ((uint64_t)gid << 32);
        }
        if (!st[4])
            st[4] = (10UL << 8) | (120u + (unsigned)vi % 100u);
        return 1;
    }
    if (vi >= 0 && (file->mode >> 12) == 2) {
        if (!st[4])
            st[4] = (10UL << 8) | (120u + (unsigned)vi % 100u);
        return 0;
    }
    return 0;
}

static long vx_fs_read(const struct file *f, unsigned fd, int fi, long nr, uint64_t *x) {
    unsigned lead = description(fd), flags = handles[lead].flags;
    if ((flags & 3u) == 1u)
        return -EBADF;
    if (!tasks)
        return -ENODEV;
    struct vx_meta *m = &tasks->vx_fs[fi];
    char buf[VX_STR_CAP + 16];
    size_t len;
    if (socperf_path(f->path) && fl_board_socperf_attr) {
        long count = fl_board_socperf_attr(f->path, 0, buf, sizeof buf);
        if (count < 0)
            return count;
        if ((size_t)count > sizeof buf)
            return -EIO;
        len = count;
    } else if (!strcmp(f->path, "/sys/power/wakeup_count")) {
        unsigned v = atomic_fetch_add(&m->value, 1) + 1;
        len = (size_t)snprintf(buf, sizeof buf, "%u\n", v);
    } else {
        vx_lock(m);
        if (atomic_load(&m->flags) & VX_F_STR) {
            len = atomic_load(&m->str_len);
            if (len >= sizeof buf)
                len = sizeof buf - 1;
            memcpy(buf, m->str, len);
        } else {
            len = strlen(vx_fs_tab[fi].defstr);
            if (len >= sizeof buf)
                len = sizeof buf - 1;
            memcpy(buf, vx_fs_tab[fi].defstr, len);
        }
        vx_unlock(m);
    }
    size_t pos = (nr == FL_read) ? handles[lead].pos : (size_t)x[3];
    if (!x[2] || pos >= len)
        return 0;
    size_t n = x[2] < len - pos ? x[2] : len - pos;
    if (copyout((long)x[1], buf + pos, n) < 0)
        return -EFAULT;
    if (nr == FL_read)
        handles[lead].pos = pos + n;
    atomic_fetch_add(&m->read_count, 1);
    return (long)n;
}

static long vx_fs_write(const struct file *f, unsigned fd, int fi, long nr, uint64_t *x) {
    unsigned lead = description(fd), flags = handles[lead].flags;
    if (!(flags & 3u))
        return -EBADF;
    if (!tasks)
        return -ENODEV;
    if (!x[2])
        return 0;
    if (x[2] >= VX_STR_CAP)
        return -E2BIG;
    char raw[VX_STR_CAP];
    if (__arch_copy_from_user(raw, (const void *)x[1], x[2]))
        return -EFAULT;
    if (memchr(raw, 0, x[2]))
        return -EINVAL;
    struct vx_meta *m = &tasks->vx_fs[fi];
    if (!strcmp(f->path, "/sys/power/state")) {
        char tmp[VX_STR_CAP];
        memcpy(tmp, raw, x[2]);
        tmp[x[2]] = 0;
        char *tok = tmp + strspn(tmp, " \t\r\n");
        size_t tl = strcspn(tok, " \t\r\n");
        char word[16];
        if (!tl || tl >= sizeof word)
            return -EINVAL;
        memcpy(word, tok, tl);
        word[tl] = 0;
        unsigned state = !strcmp(word, "freeze") ? 1 : !strcmp(word, "mem") ? 2 :
                         !strcmp(word, "disk") ? 3 : !strcmp(word, "standby") ? 4 : 0;
        if (!state)
            return -EINVAL;
#ifdef FL_CORE_IMAGES
        int suspended = extra_suspend(state);
        if (suspended)
            return suspended;
        if (nr == FL_write && (handles[lead].file != f || !handles[fd].file))
            return -EBADF;
#endif
        atomic_store(&m->value, state);
        atomic_fetch_add(&m->write_count, 1);
        if (nr == FL_write)
            handles[lead].pos += x[2];
        return (long)x[2];
    }
    if (socperf_path(f->path)) {
        // A VM cannot program the host's clocks. Only a board provider can
        // confirm an applied devfreq/cpufreq request.
        if (!fl_board_socperf_attr)
            return -EOPNOTSUPP;
        raw[x[2]] = 0;
        long n = fl_board_socperf_attr(f->path, 1, raw, x[2]);
        if (n < 0)
            return n;
        if ((size_t)n != x[2])
            return -EIO;
    } else {
        char line[VX_STR_CAP];
        int n = vx_text_line(line, sizeof line, raw, x[2]);
        if (n < 0)
            return n;
        if (!strcmp(f->path, "/sys/kbox/snapshot_clear"))
            atomic_fetch_add(&m->value, 1);
        vx_lock(m);
        memcpy(m->str, line, (size_t)n + 1);
        atomic_store(&m->str_len, (unsigned)n);
        atomic_fetch_or(&m->flags, VX_F_STR);
        vx_unlock(m);
    }
    if (nr == FL_write)
        handles[lead].pos += x[2];
    atomic_fetch_add(&m->write_count, 1);
    return (long)x[2];
}

#define VX_TUNSETIFF 0x400454cau
#define VX_TUNGETIFF 0x800454d2u

static long vx_tun_read(unsigned dev, int vi, unsigned fd, long nr, uint64_t *x) {
    unsigned lead = description(fd);
    if ((handles[lead].flags & 3u) == 1u)
        return -EBADF;
    struct vx_meta *m = &tasks->vx_dev[vi];
    size_t pos = (nr == FL_read) ? handles[lead].pos : (size_t)x[3];
    if (!x[2])
        return 0;
    vx_lock(m);
    uint32_t rp = m->rpos, wp = m->wpos;
    unsigned char *win = tasks->vx_win[dev];
    if (rp == wp) {
        vx_unlock(m);
        return 0;
    }
    uint16_t len;
    memcpy(&len, win + rp, sizeof len);
    if (len > VX_WIN_SIZE - 2)
        len = VX_WIN_SIZE - 2;
    size_t avail = x[2] < len ? x[2] : len;
    size_t start = (rp + 2) % VX_WIN_SIZE;
    unsigned char tmp[512];
    size_t done = 0;
    while (done < avail) {
        size_t chunk = avail - done < sizeof tmp ? avail - done : sizeof tmp;
        for (size_t k = 0; k < chunk; ++k)
            tmp[done + k] = win[(start + done + k) % VX_WIN_SIZE];
        if (copyout((long)(x[1] + done), tmp, chunk) < 0) {
            vx_unlock(m);
            return done ? (long)done : -EFAULT;
        }
        done += chunk;
    }
    uint32_t consumed = (uint32_t)((len + 2 + 3) & ~3u);
    m->rpos = (rp + consumed) % VX_WIN_SIZE;
    vx_unlock(m);
    if (nr == FL_read)
        handles[lead].pos = pos + done;
    atomic_fetch_add(&m->read_count, 1);
    return (long)done;
}

static long vx_tun_write(unsigned dev, int vi, unsigned fd, long nr, uint64_t *x) {
    (void)nr;
    unsigned lead = description(fd);
    if (!(handles[lead].flags & 3u))
        return -EBADF;
    size_t n = x[2];
    if (!n)
        return 0;
    if (n > 1400)
        n = 1400;
    unsigned char payload[1400];
    size_t got = 0;
    while (got < n) {
        size_t chunk = n - got < sizeof payload - got ? n - got : sizeof payload - got;
        if (__arch_copy_from_user(payload + got, (const void *)(x[1] + got), chunk))
            return got ? (long)got : -EFAULT;
        got += chunk;
    }
    struct vx_meta *m = &tasks->vx_dev[vi];
    vx_lock(m);
    uint32_t rp = m->rpos, wp = m->wpos;
    uint32_t used = wp >= rp ? wp - rp : VX_WIN_SIZE - (rp - wp);
    uint32_t rec = (uint32_t)((n + 2 + 3) & ~3u);
    if (used + rec >= VX_WIN_SIZE) {
        vx_unlock(m);
        return -EAGAIN; // Linux tun socket queue full: retry/EAGAIN, never ENOSPC.
    }
    unsigned char *win = tasks->vx_win[dev];
    uint16_t len = (uint16_t)n;
    for (uint32_t k = 0; k < rec; ++k) {
        uint32_t slot = (wp + k) % VX_WIN_SIZE;
        win[slot] = k == 0 ? (unsigned char)(len & 255) : k == 1 ? (unsigned char)(len >> 8) :
                    k < n + 2 ? payload[k - 2] : 0;
    }
    m->wpos = (wp + rec) % VX_WIN_SIZE;
    vx_unlock(m);
    atomic_fetch_add(&m->write_count, 1);
    return (long)n;
}

static long vx_fd_io(const struct file *file, long nr, uint64_t *x) {
    if (!file || !file->path)
        return -38;
    int fi = vx_fs_index(file->path);
    if (fi >= 0) {
        if (nr == FL_read || nr == FL_pread64)
            return vx_fs_read(file, (unsigned)x[0], fi, nr, x);
        if (nr == FL_write || nr == FL_pwrite64)
            return vx_fs_write(file, (unsigned)x[0], fi, nr, x);
        if (nr == FL_lseek) {
            unsigned lead = description((unsigned)x[0]);
            if (handles[lead].flags & 0x200000u)
                return -EBADF;
            int64_t off = (int64_t)x[1], next = 0;
            if (x[2] == 0) {
                next = off;
            } else if (x[2] == 1) {
                if (__builtin_add_overflow((int64_t)handles[lead].pos, off, &next))
                    return -EINVAL;
            } else if (x[2] == 2) {
                if (__builtin_add_overflow((int64_t)file->size, off, &next))
                    return -EINVAL;
            } else if (x[2] == 3 || x[2] == 4) {
                if (off < 0 || (uint64_t)off >= (uint64_t)file->size)
                    return -ENXIO;
                next = x[2] == 3 ? off : (int64_t)file->size;
            } else {
                return -EINVAL;
            }
            if (next < 0)
                return -EINVAL;
            handles[lead].pos = (size_t)next;
            return next;
        }
        if (nr == FL_fsync || nr == FL_fdatasync)
            return 0;
        return -38;
    }
    // A path can be in the metadata table and have a dedicated driver.
    // Only TUN owns a data plane here. Never synthesize device replies.
    int vi = vx_dev_index(file->path);
    if (vi < 0 || !(vx_dev_tab[vi].flags & VX_DEV_TUN) || !tasks)
        return -38;
    struct vx_meta *m = &tasks->vx_dev[vi];
    unsigned lead = description((unsigned)x[0]), hflags = handles[lead].flags;
    switch (nr) {
    case FL_read:
    case FL_pread64:
        if ((hflags & 3u) == 1u)
            return -EBADF;
        return vx_tun_read((unsigned)vi, vi, lead, nr, x);
    case FL_write:
    case FL_pwrite64:
        if (!(hflags & 3u))
            return -EBADF;
        return vx_tun_write((unsigned)vi, vi, lead, nr, x);
    case FL_lseek:
        return -ESPIPE;
    case FL_ioctl: {
        uint64_t cmd = (unsigned)x[1], argp = x[2];
        if (hflags & 0x200000u)
            return -EBADF;
        ++m->ioctl_count;
        m->last_cmd = cmd;
        m->last_arg = argp;
        if (cmd == VX_TUNSETIFF) {
            if (!argp)
                return -EFAULT;
            unsigned char ifr[40];
            if (__arch_copy_from_user(ifr, (const void *)argp, sizeof ifr))
                return -EFAULT;
            ifr[15] = 0;
            uint16_t tflags = (uint16_t)(ifr[16] | (ifr[17] << 8));
            if (!(tflags & 0x0001u) && !(tflags & 0x0002u))
                return -EINVAL;
            vx_lock(m);
            strncpy(m->str, (const char *)ifr, VX_STR_CAP - 1);
            m->str[VX_STR_CAP - 1] = 0;
            atomic_store(&m->str_len, (uint32_t)strlen(m->str));
            atomic_store(&m->value, tflags);
            vx_unlock(m);
            return 0;
        }
        if (cmd == VX_TUNGETIFF) {
            if (!argp)
                return -EFAULT;
            unsigned char ifr[40] = {0};
            vx_lock(m);
            uint32_t fl = atomic_load(&m->value);
            strncpy((char *)ifr, m->str, 15);
            ifr[16] = fl & 255;
            ifr[17] = (fl >> 8) & 255;
            vx_unlock(m);
            return copyout((long)argp, ifr, sizeof ifr) < 0 ? -EFAULT : 0;
        }
        return -ENOTTY;
    }
    case FL_fsync:
    case FL_fdatasync:
        return hflags & 0x200000u ? -EBADF : 0;
    default:
        return -38;
    }
}

static long vx_xattr(const char *path, const char *key, long nr, uint64_t *x, int list) {
    if (!path || !tasks)
        return -38;
    int fi = vx_fs_index(path), di = vx_dir_index(path), vi = vx_dev_index(path);
    if (fi < 0 && di < 0 && vi < 0)
        return -38;
    struct vx_meta *m = fi >= 0 ? &tasks->vx_fs[fi] : di >= 0 ? &tasks->vx_dir[di] : &tasks->vx_dev[vi];
    if (list) {
        static const char names[] = "security.selinux";
        if (!x[2])
            return (long)(sizeof names);
        if (x[2] < sizeof names)
            return -ERANGE;
        return copyout((long)x[1], names, sizeof names) < 0 ? -EFAULT : (long)sizeof names;
    }
    if (!key || strcmp(key, "security.selinux"))
        return -38;
    int is_get = nr == FL_getxattr || nr == FL_lgetxattr || nr == FL_fgetxattr;
    int is_remove = nr == FL_removexattr || nr == FL_lremovexattr || nr == FL_fremovexattr;
    if (is_get) {
        const char *def = path[1] == 's' ? "u:object_r:sysfs:s0" : "u:object_r:device:s0";
        char val[VX_LABEL_CAP];
        vx_lock(m);
        size_t vlen;
        if (atomic_load(&m->flags) & VX_F_LABEL) {
            vlen = strlen(m->selinux) + 1;
            memcpy(val, m->selinux, vlen);
        } else {
            vlen = strlen(def) + 1;
            memcpy(val, def, vlen);
        }
        vx_unlock(m);
        if (!x[3])
            return (long)vlen;
        if (x[3] < vlen)
            return -ERANGE;
        return copyout((long)x[2], val, vlen) < 0 ? -EFAULT : (long)vlen;
    }
    if (is_remove) {
        vx_lock(m);
        m->selinux[0] = 0;
        atomic_fetch_and(&m->flags, ~VX_F_LABEL);
        vx_unlock(m);
        return 0;
    }
    if (x[4] > 2)
        return -EINVAL;
    if (x[3] >= VX_LABEL_CAP)
        return -E2BIG;
    char val[VX_LABEL_CAP];
    if (x[3] && __arch_copy_from_user(val, (const void *)x[2], x[3]))
        return -EFAULT;
    val[x[3]] = 0;
    if (memchr(val, 0, x[3]))
        return -EINVAL;
    vx_lock(m);
    memcpy(m->selinux, val, x[3] + 1);
    atomic_fetch_or(&m->flags, VX_F_LABEL);
    vx_unlock(m);
    return 0;
}

static long vx_getdents(const struct file *file, unsigned fd, uint64_t *x) {
    unsigned di = (unsigned)vx_dir_index(file->path);
    if (di >= VX_DIR_N)
        return -38;
    if (!x[2])
        return 0;
    size_t plen = strlen(file->path);
    size_t nd = 0, nf = 0;
    for (size_t i = 0; i < VX_DIR_N; ++i) {
        const char *p = vx_dir_tab[i].path;
        if (strncmp(file->path, p, plen) || p[plen] != '/')
            continue;
        const char *leaf = p + plen + 1;
        if (*leaf && !strchr(leaf, '/'))
            ++nd;
    }
    for (size_t i = 0; i < VX_FS_N; ++i) {
        const char *p = vx_fs_tab[i].path;
        if (strncmp(file->path, p, plen) || p[plen] != '/')
            continue;
        const char *leaf = p + plen + 1;
        if (*leaf && !strchr(leaf, '/'))
            ++nf;
    }
    size_t total = 2 + nd + nf;
    size_t ord = handles[description(fd)].pos, used = 0;
    while (ord < total) {
        const char *name;
        unsigned type;
        uint64_t ino;
        size_t k = ord - 2, seen = 0;
        if (ord == 0) {
            name = ".";
            type = 4;
            ino = (uintptr_t)file;
        } else if (ord == 1) {
            name = "..";
            type = 4;
            ino = (uintptr_t)file;
        } else {
            name = NULL;
            type = 8;
            for (size_t i = 0; i < VX_DIR_N; ++i) {
                const char *p = vx_dir_tab[i].path;
                if (strncmp(file->path, p, plen) || p[plen] != '/')
                    continue;
                const char *leaf = p + plen + 1;
                if (!*leaf || strchr(leaf, '/'))
                    continue;
                if (seen++ == k) {
                    name = leaf;
                    type = 4;
                    ino = (uintptr_t)&vx_dir_objs[i];
                    break;
                }
            }
            if (!name) {
                size_t fidx = 0;
                for (size_t i = 0; i < VX_FS_N; ++i) {
                    const char *p = vx_fs_tab[i].path;
                    if (strncmp(file->path, p, plen) || p[plen] != '/')
                        continue;
                    const char *leaf = p + plen + 1;
                    if (!*leaf || strchr(leaf, '/'))
                        continue;
                    if (fidx++ == k - nd) {
                        name = leaf;
                        type = 8;
                        ino = (uintptr_t)&vx_fs_objs[i];
                        break;
                    }
                }
            }
            if (!name)
                break;
        }
        size_t nl = strlen(name) + 1;
        size_t reclen = (19 + nl + 7) & ~7UL;
        if (used + reclen > x[2])
            break;
        unsigned char rec[256] = {0};
        uint64_t ino_val = ino ? ino : ord + 1;
        int64_t next_off = (int64_t)(ord + 1);
        unsigned short rl = (unsigned short)reclen;
        memcpy(rec, &ino_val, 8);
        memcpy(rec + 8, &next_off, 8);
        memcpy(rec + 16, &rl, 2);
        rec[18] = (unsigned char)type;
        memcpy(rec + 19, name, nl);
        if (copyout((long)(x[1] + used), rec, reclen) < 0)
            return used ? (long)used : -EFAULT;
        used += reclen;
        ++ord;
    }
    handles[description(fd)].pos = ord;
    return (long)used;
}

// Handles missing virtual /dev and /sys nodes when normal lookup found nothing.
// Returns -38 for paths outside the virtual tables.
static int vx_char_open_blocked(const struct file *f) {
    if (!f || !f->path)
        return 0;
    int vi = vx_dev_index(f->path);
    if (vi < 0)
        return 0;
    unsigned fl = vx_dev_tab[vi].flags;
    return !(fl & (VX_DEV_META_ONLY | VX_DEV_TUN));
}

static long vx_path_io(const char *path, long nr, uint64_t *x, unsigned access_flags,
                       int trailing_slash) {
    int di = vx_dir_index(path), fi = vx_fs_index(path), vi = vx_dev_index(path);
    if (di < 0 && fi < 0 && vi < 0)
        return -38;
    if (!tasks)
        return -ENODEV;
    vx_ensure_init();
    unsigned def_mode = di >= 0 ? vx_dir_tab[di].mode : fi >= 0 ? vx_fs_tab[fi].mode : vx_dev_tab[vi].mode;
    struct vx_meta *m = di >= 0 ? &tasks->vx_dir[di] : fi >= 0 ? &tasks->vx_fs[fi] : &tasks->vx_dev[vi];
    unsigned mode, uid, gid;
    vx_meta_view(m, def_mode, &mode, &uid, &gid);
    struct file vf = {path, NULL, 0, mode};
    int dir = di >= 0;
    if (nr == FL_newfstatat) {
        if (trailing_slash && !dir)
            return -ENOTDIR;
        uint64_t st[16] = {0};
        st[0] = 1;
        st[1] = (uintptr_t)(dir ? (void *)&vx_dir_objs[di] : fi >= 0 ? (void *)&vx_fs_objs[fi] : (void *)&vx_dev_objs[vi]);
        st[2] = mode | ((dir ? 2UL : 1UL) << 32);
        st[3] = uid | ((uint64_t)gid << 32);
        st[6] = dir ? 0 : fi >= 0 ? strlen(vx_fs_tab[fi].defstr) : VX_WIN_SIZE;
        st[7] = 4096;
        st[8] = (st[6] + 511) / 512;
        if (!dir && (vi >= 0))
            st[4] = (10UL << 8) | (120u + (unsigned)vi % 100u);
        return copyout((long)x[2], st, sizeof st) < 0 ? -EFAULT : 0;
    }
    if (nr == FL_faccessat) {
        if (trailing_slash && !dir)
            return -ENOTDIR;
        return access_mode_as(&vf, x[2], access_flags & ~0x1000u, uid, gid);
    }
    if (nr == FL_openat) {
        if ((x[2] & 3u) == 3u)
            return -EINVAL;
        if (trailing_slash && !dir)
            return -ENOTDIR;
        if ((x[2] & 0x10000u) && !dir)
            return -ENOTDIR;
        if ((x[2] & 3u) && dir)
            return -EISDIR;
        if (!(x[2] & 0x200000u)) { // not O_PATH
            if (vi >= 0 && !(vx_dev_tab[vi].flags & (VX_DEV_META_ONLY | VX_DEV_TUN)))
                return -ENXIO;
            unsigned want = (x[2] & 3u) == 0 ? 4u : (x[2] & 3u) == 1 ? 2u : 6u;
            int ac = access_mode_as(&vf, want, 0x200, uid, gid);
            if (ac)
                return ac;
        }
        int i = fd_find(3, 0), end = (int)guest_nofile_limit();
        if (i >= end)
            return -EMFILE;
        const struct file *obj = dir ? &vx_dir_objs[di] : fi >= 0 ? &vx_fs_objs[fi] : &vx_dev_objs[vi];
        fd_set_file(i, obj);
        handles[i].cloexec = !!(x[2] & 0x80000u);
        handles[i].flags = x[2] & 0x37fc03u;
        handles[i].pos = 0;
        atomic_fetch_add(&m->open_count, 1);
        return i;
    }
    return -38;
}
