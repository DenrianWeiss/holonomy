// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "device-limits.h"

// Match the Linux 6.6 cpu subsystem's cpulist ABI. The Zircon machine
// reports its virtual processors, not the number in the phone's init.cfg.
#define FL_CPU_ROOT "/sys/devices/system/cpu"
// QEMU virt -smp N uses one package and one hardware thread per core.
// Separate the virtual layout from the Linux topology node names.
enum { FL_MASK_BYTES = 9 * ((FL_SYS_CPU_MAX + 31) / 32) + 1 };
static inline void fl_cpu_mask(char *out, unsigned n, int core) {
    for (unsigned group = (n - 1) / 32 + 1; group; --group) {
        unsigned base = (group - 1) * 32;
        unsigned width = n - base > 32 ? 32 : n - base;
        uint32_t bits = UINT32_MAX >> (32 - width);
        if (core >= 0)
            bits &= (unsigned)core / 32 == group - 1 ? 1u << (core % 32) : 0;
        out += snprintf(out, 10, "%0*x%c", (int)((width + 3) / 4), bits, group > 1 ? ',' : '\n');
    }
}
struct fl_cpu_tree {
    size_t count;
    char list[24];
    char package[FL_MASK_BYTES], core[FL_SYS_CPU_MAX][FL_MASK_BYTES], id[FL_SYS_CPU_MAX][12];
    char names[FL_SYS_CPU_MAX][FL_CPU_PER_CORE][sizeof FL_CPU_ROOT + 48];
    struct file rows[FL_CPU_ROWS];
};

static inline void fl_cpu_tree_init(struct fl_cpu_tree *t, unsigned n) {
    t->count = 0;
    if (!n || n > FL_SYS_CPU_MAX)
        return;
    if (n == 1)
        strcpy(t->list, "0\n");
    else
        snprintf(t->list, sizeof t->list, "0-%u\n", n - 1);
    static const char *const paths[] = {
        FL_CPU_ROOT "/online", FL_CPU_ROOT "/present", FL_CPU_ROOT "/possible"
    };
    for (unsigned i = 0; i < 3; ++i)
        t->rows[t->count++] = (struct file){paths[i], (const unsigned char *)t->list,
                                             strlen(t->list), 0100444};
    t->rows[t->count++] = (struct file){FL_CPU_ROOT "/offline", (const unsigned char *)"\n", 1, 0100444};
    t->rows[t->count++] = (struct file){FL_CPU_ROOT "/cpufreq", NULL, 0, 0040755};
    // Preserve both cpufreq subtrees provided by the existing vx table.
    t->rows[t->count++] = (struct file){FL_CPU_ROOT "/cpu0/cpufreq", NULL, 0, 0040755};
    fl_cpu_mask(t->package, n, -1);
    static const char *const attrs[] = {
        "", "/online", "/topology", "/topology/physical_package_id", "/topology/core_id",
        "/topology/core_siblings", "/topology/core_siblings_list",
        "/topology/package_cpus", "/topology/package_cpus_list",
        "/topology/thread_siblings", "/topology/thread_siblings_list",
        "/topology/core_cpus", "/topology/core_cpus_list", "/topology/die_id"
    };
    _Static_assert(sizeof attrs / sizeof *attrs == FL_CPU_PER_CORE, "CPU path count");
    for (unsigned i = 0; i < n; ++i) {
        snprintf(t->id[i], sizeof t->id[i], "%u\n", i);
        fl_cpu_mask(t->core[i], n, (int)i);
        const char *values[] = {
            NULL, "1\n", NULL, "0\n", t->id[i],
            t->package, t->list, t->package, t->list,
            t->core[i], t->id[i], t->core[i], t->id[i], "0\n"
        };
        _Static_assert(sizeof values == sizeof attrs, "CPU data count");
        for (unsigned j = 0; j < FL_CPU_PER_CORE; ++j) {
            char *name = t->names[i][j];
            snprintf(name, sizeof t->names[i][j], FL_CPU_ROOT "/cpu%u%s", i, attrs[j]);
            const char *v = values[j];
            t->rows[t->count++] = (struct file){name, (const unsigned char *)v,
                                                 v ? strlen(v) : 0, v ? 0100444 : 0040755};
        }
    }
}

static inline const struct file *fl_cpu_find(const struct fl_cpu_tree *t, const char *suffix) {
    if (!t->count)
        return NULL;
    if (strncmp(suffix, "cpu", 3) || suffix[3] < '0' || suffix[3] > '9') {
        // cpufreq entries are enumeration-only. vx owns their lookup and IO.
        for (unsigned i = 0; i < 4; ++i)
            if (!strcmp(t->rows[i].path + sizeof FL_CPU_ROOT, suffix))
                return t->rows + i;
        return NULL;
    }
    const char *p = suffix + 3;
    if (*p == '0' && p[1] >= '0' && p[1] <= '9')
        return NULL;
    unsigned cpu = 0;
    while (*p >= '0' && *p <= '9') {
        cpu = cpu * 10 + (*p++ - '0');
        if (cpu >= (t->count - FL_CPU_FIXED) / FL_CPU_PER_CORE)
            return NULL;
    }
    const struct file *rows = t->rows + FL_CPU_FIXED + FL_CPU_PER_CORE * cpu;
    for (unsigned j = 0; j < FL_CPU_PER_CORE; ++j)
        if (!strcmp(rows[j].path + sizeof FL_CPU_ROOT, suffix))
            return rows + j;
    return NULL;
}
