// SPDX-License-Identifier: GPL-2.0-only
#include "proc-global.h"
// Only the launcher owns the Zircon stats resource. Export aggregate
// counters, never a resource handle or a supervisor process listing.
int fl_proc_stats(unsigned id, char *dst, size_t len) {
    if (!stats_info)
        return -ENODEV;
    if (id == FL_P_MEMINFO) {
        zx_info_kmem_stats_t k;
        if (zx_object_get_info(stats_info, ZX_INFO_KMEM_STATS, &k, sizeof k, NULL, NULL))
            return -ENODEV;
        uint64_t cache = k.vmo_reclaim_total_bytes;
        uint64_t available = k.free_bytes + cache;
        if (available > k.total_bytes)
            available = k.total_bytes;
        return snprintf(dst, len,
            "MemTotal:       %8lu kB\nMemFree:        %8lu kB\nMemAvailable:   %8lu kB\n"
            "Buffers:               0 kB\nCached:         %8lu kB\nSwapCached:            0 kB\n"
            "SwapTotal:             0 kB\nSwapFree:              0 kB\n"
            "AnonPages:      %8lu kB\nPageTables:     %8lu kB\n"
            "Unevictable:    %8lu kB\n",
            k.total_bytes >> 10, k.free_bytes >> 10, available >> 10, cache >> 10,
            k.vmo_bytes > cache ? (k.vmo_bytes - cache) >> 10 : 0,
            k.mmu_overhead_bytes >> 10, k.wired_bytes >> 10);
    }
    size_t n = 0, total = 0;
    zx_info_cpu_stats_t stats[64];
    if (zx_object_get_info(stats_info, ZX_INFO_CPU_STATS, stats, sizeof stats, &n, &total) ||
        !n || n != total)
        return -ENODEV;
    uint64_t ticks = zx_clock_get_monotonic() / 10000000, idle = 0, switches = 0, interrupts = 0;
    uint64_t per_cpu[64];
    for (size_t i = 0; i < n; ++i) {
        per_cpu[i] = stats[i].idle_time > 0 ? (uint64_t)stats[i].idle_time / 10000000 : 0;
        if (per_cpu[i] > ticks)
            per_cpu[i] = ticks;
        idle += per_cpu[i];
        switches += stats[i].context_switches;
        interrupts += stats[i].ints + stats[i].timer_ints;
    }
    if (id == FL_P_UPTIME)
        return snprintf(dst, len, "%lu.%02lu %lu.%02lu\n", ticks/100, ticks%100, idle/100, idle%100);
    // Zircon reports total non-idle time without a Linux user/kernel split.
    // Account that time once, in the system column, in USER_HZ (100).
    size_t used = snprintf(dst, len, "cpu  0 0 %lu %lu 0 0 0 0 0 0\n", n * ticks - idle, idle);
    for (size_t i = 0; i < n && used < len; ++i)
        used += snprintf(dst + used, len - used, "cpu%u 0 0 %lu %lu 0 0 0 0 0 0\n",
                         stats[i].cpu_number, ticks - per_cpu[i], per_cpu[i]);
    if (used >= len)
        return -EOVERFLOW;
    used += snprintf(dst + used, len - used, "intr %lu\nctxt %lu\n", interrupts, switches);
    int64_t real, mono;
    if (used < len && !fl_realtime_sample(&real, &mono) && real >= mono)
        used += snprintf(dst + used, len - used, "btime %ld\n", (real - mono) / 1000000000);
    return used;
}
