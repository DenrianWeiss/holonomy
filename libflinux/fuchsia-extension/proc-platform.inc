// SPDX-License-Identifier: GPL-2.0-only
#include "arm64-hwcap.h"
// Huawei's liblinux build omits several proc_create initcalls. Use the same
// public UTS fields as uname, and the virtual CPU set visible to sched_getcpu.
static int proc_platform(unsigned id, char *dst, size_t len) {
    switch (id) {
    case FL_P_VERSION: return snprintf(dst, len, "%s version %s %s\n", uts.sysname, uts.release, uts.version);
    case FL_P_OSTYPE: return snprintf(dst, len, "%s\n", uts.sysname);
    case FL_P_OSRELEASE: return snprintf(dst, len, "%s\n", uts.release);
    case FL_P_KVERSION: return snprintf(dst, len, "%s\n", uts.version);
    case FL_P_HOSTNAME: return snprintf(dst, len, "%s\n", uts.nodename);
    case FL_P_DOMAINNAME: return snprintf(dst, len, "%s\n", uts.domainname);
    case FL_P_SWAPS:
        return snprintf(dst, len, "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n");
    case FL_P_CPUINFO: {
        uint32_t flags = 0;
        if (zx_system_get_features(ZX_FEATURE_KIND_CPU, &flags))
            return -EIO;
        size_t used = 0;
        for (unsigned cpu = 0; cpu < zx_system_get_num_cpus() && used < len; ++cpu) {
            used += snprintf(dst + used, len - used, "processor\t: %u\nFeatures\t:", cpu);
            for (unsigned i = 0; i < FL_ARM64_FEATURE_COUNT && used < len; ++i)
                if (flags & fl_arm64_features[i].isa)
                    used += snprintf(dst + used, len - used, " %s", fl_arm64_features[i].name);
            if (used < len)
                used += snprintf(dst + used, len - used, "\nCPU architecture: 8\n\n");
        }
        return used;
    }
    default: return -ENODEV;
    }
}
