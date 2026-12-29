// SPDX-License-Identifier: GPL-2.0-only
#include "arm64-hwcap.h"
// GetKernelVersionInner reads uname.release. Keep the numeric Linux ABI
// prefix for version checks, then identify the kernel behind that ABI.
// Save the original liblinux build for /proc/version so the vDSO version
// isn't printed twice. The vDSO guarantees a NUL-terminated string.
static char linux_build[sizeof uts.version];
static void set_zircon_version(const char *version) {
    memcpy(linux_build, uts.version, sizeof linux_build);
    if (!version || !*version)
        return;
    memset(uts.version, 0, sizeof uts.version);
    snprintf(uts.version, sizeof uts.version, "Zircon %s", version);
    size_t prefix = strlen(uts.release);
    if (prefix + sizeof "-Zircon-" + strlen(version) > sizeof uts.release)
        prefix = strcspn(uts.release, "-+");
    if (prefix + sizeof "-Zircon-" >= sizeof uts.release)
        return;
    memset(uts.release + prefix, 0, sizeof uts.release - prefix);
    snprintf(uts.release + prefix, sizeof uts.release - prefix, "-Zircon-%s", version);
    for (char *p = uts.release + prefix; *p; ++p)
        if (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
            *p = '-';
}

// Huawei's liblinux build omits several proc_create initcalls. Use the same
// public UTS fields as uname, and the virtual CPU set visible to sched_getcpu.
static int proc_platform(unsigned id, char *dst, size_t len) {
    switch (id) {
    case FL_P_VERSION: return snprintf(dst, len, "%s version %s %s\n", uts.sysname, uts.release, linux_build);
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
