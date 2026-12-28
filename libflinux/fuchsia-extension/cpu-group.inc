// SPDX-License-Identifier: GPL-2.0-only
#include "cpu-group.h"

static unsigned cg_cpu_all(void) {
#ifdef FL_CORE_IMAGES
    unsigned n = zx_system_get_num_cpus();
    return n && n <= CG_CPU_COUNT ? (1u << n) - 1 : 0;
#elif defined(FL_CPU_UNIT)
    return 15;
#else
    return 0;
#endif
}
#if defined(FL_CORE_IMAGES) || defined(FL_CPU_UNIT)
static int cg_apply(unsigned id, int set, unsigned old, unsigned next);
#else
static int cg_apply(unsigned id, int set, unsigned old, unsigned next) {
    (void)id; (void)set; (void)old; (void)next;
    return -EOPNOTSUPP;
}
#endif
static int cg_parse_list(const char *s, unsigned mask, unsigned *out) {
    unsigned bits = 0;
    if (!*s) {
        *out = 0;
        return 0;
    }
    for (;;) {
        if (*s < '0' || *s > '9')
            return -EINVAL;
        char *end;
        unsigned long first = strtoul(s, &end, 10), last = first;
        if (*end == '-') {
            if (*++end < '0' || *end > '9')
                return -EINVAL;
            last = strtoul(end, &end, 10);
        }
        if (last < first || last >= 32)
            return -EINVAL;
        bits |= (~0u << first) & (~0u >> (31 - last));
        if (!*end)
            break;
        if (*end != ',')
            return -EINVAL;
        s = end + 1;
    }
    if (bits & ~mask)
        return -ERANGE;
    *out = bits;
    return 0;
}
static int cg_print_list(unsigned mask, char *s, size_t n) {
    size_t done = 0;
    for (unsigned i = 0; i < 32; ++i) {
        if (!(mask & (1u << i)))
            continue;
        unsigned first = i;
        while (i + 1 < 32 && (mask & (1u << (i+1))))
            ++i;
        if (done >= n)
            return -EOVERFLOW;
        int written = snprintf(s + done, n - done, first == i ? "%s%u" : "%s%u-%u",
                               done ? "," : "", first, i);
        if (written < 0 || (size_t)written >= n - done)
            return -EOVERFLOW;
        done += written;
    }
    if (done + 2 > n)
        return -EOVERFLOW;
    s[done++] = '\n';
    s[done] = 0;
    return (int)done;
}
