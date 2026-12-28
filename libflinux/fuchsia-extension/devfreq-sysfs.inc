// SPDX-License-Identifier: GPL-2.0-only
#include "devfreq-sysfs.h"
#include <errno.h>

static int devfreq_attr_path(const char *p) {
    if (!p)
        return 0;
    if (!strncmp(p, "/sys/class/devfreq/", sizeof("/sys/class/devfreq/") - 1))
        return 1;
    return !strcmp(p, "/sys/class/graphics/dpu_res/ddr_freq");
}

static int devfreq_is_ddr_gauge(const char *p) {
    return !strcmp(p, "/sys/class/graphics/dpu_res/ddr_freq") ||
           !strcmp(p, "/sys/class/devfreq/ddrfreq/ddr_bandwidth") ||
           !strcmp(p, "/sys/class/devfreq/ddrfreq/cur_freq");
}

static struct dev_attrs *devfreq_ddr_slot(void) {
    static int cached = -1;
    if (!tasks)
        return NULL;
    if (cached < 0) {
        size_t count = 0;
        const struct file *all = boot_sys_devices(&count);
        if (!all)
            return NULL;
        for (size_t i = 0; i < count; ++i) {
            if (all[i].path && !strcmp(all[i].path, "/sys/class/graphics/dpu_res/ddr_freq")) {
                int idx = boot_device_index(&all[i]);
                if (idx >= 0)
                    cached = idx;
                break;
            }
        }
        if (cached < 0)
            return NULL;
    }
    return &tasks->dev_attrs[cached];
}

static uint64_t devfreq_num_default(struct dev_attrs *a, uint64_t def) {
    uint64_t v = atomic_load(&a->stamp);
    if (!v && def) {
        uint64_t expected = 0;
        atomic_compare_exchange_strong(&a->stamp, &expected, def);
        v = atomic_load(&a->stamp);
    }
    return v;
}

static long devfreq_parse_u64(const char *buf, size_t len, uint64_t *out) {
    if (len && buf[len - 1] == '\n')
        --len;
    if (!len || len > 20)
        return -EINVAL;
    uint64_t v = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned d = (unsigned char)buf[i] - '0';
        if (d > 9 || v > (UINT64_MAX - d) / 10)
            return -EINVAL;
        v = v * 10 + d;
    }
    *out = v;
    return 0;
}

static long devfreq_attr_io(const struct file *f, unsigned fd, long nr, uint64_t *x) {
    unsigned lead = description(fd), flags = handles[lead].flags;
    int write = nr == FL_write || nr == FL_pwrite64;
    int seq = nr == FL_read || nr == FL_write;
    size_t off = seq ? handles[lead].pos : x[3];
    if ((flags & 0x200000) || (write ? !(flags & 3) : (flags & 3) == 1))
        return -EBADF;
    if ((long)off < 0)
        return -EINVAL;
    struct dev_attrs *a = device_attr(f);
    if (!a)
        return -ENODEV;
    const char *path = f->path;
    const char *key = strrchr(path, '/') + 1;
    int is_wo = !strcmp(key, "scene_para");

    if (write) {
        if (is_wo ? !(f->mode & 0222) : (!strcmp(key, "cur_freq") || !strcmp(key, "available_frequencies") ||
                                        !strcmp(key, "ddr_bandwidth")))
            return -EACCES;
        if (x[2] == 0)
            return 0;
        if (x[2] >= 256)
            return -E2BIG;
        char buf[256];
        if (__arch_copy_from_user(buf, (void *)x[1], x[2]))
            return -EFAULT;
        buf[x[2]] = 0;
        if (fl_board_devfreq_attr) {
            long n = fl_board_devfreq_attr(path, 1, buf, x[2]);
            return n < 0 ? n : (n > (long)x[2] ? -EIO : n);
        }
        if (is_wo) {
            atomic_store(&a->value, (unsigned)x[2]);
        } else {
            uint64_t v;
            int prc = devfreq_parse_u64(buf, x[2], &v);
            if (prc)
                return prc;
            struct dev_attrs *target = a;
            atomic_store(&target->stamp, v);
            atomic_store(&target->value, (unsigned)v);
        }
        if (seq)
            handles[lead].pos += x[2];
        return (long)x[2];
    }

    if (is_wo)
        return -EACCES;
    char text[256];
    long n = 0;
    if (fl_board_devfreq_attr) {
        n = fl_board_devfreq_attr(path, 0, text, sizeof text);
        if (n < 0)
            return n;
        if (n > (long)sizeof text)
            return -EIO;
    } else if (!strcmp(key, "available_frequencies")) {
        if (!strncmp(path, "/sys/class/devfreq/gpufreq/", 27))
            n = snprintf(text, sizeof text, "682000000 413000000 327000000\n");
        else if (!strncmp(path, "/sys/class/devfreq/l3c_devfreq/", 30))
            n = snprintf(text, sizeof text, "4260000000\n");
        else
            n = snprintf(text, sizeof text, "4260000000 3200000000 2092000000\n");
    } else if (devfreq_is_ddr_gauge(path)) {
        struct dev_attrs *ddr = devfreq_ddr_slot();
        if (!ddr)
            return -ENODEV;
        uint64_t v = devfreq_num_default(ddr, 4260000000ULL);
        n = snprintf(text, sizeof text, "%llu\n", (unsigned long long)v);
    } else {
        uint64_t v = atomic_load(&a->stamp);
        n = snprintf(text, sizeof text, "%llu\n", (unsigned long long)v);
    }
    if (off >= (size_t)n)
        return 0;
    size_t left = (size_t)n - off;
    size_t want = x[2] < left ? (size_t)x[2] : left;
    long copied = copyout(x[1], text + off, want);
    if (copied < 0)
        return copied;
    if (seq)
        handles[lead].pos += copied;
    return copied;
}
