// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Linux 6.6 fanotify_init flag validation plus this port's supported FID scope.
// Kept free of zircon types so host tests exercise the exact syscall predicate.

#define FANF_CLOEXEC 0x00000001u
#define FANF_NONBLOCK 0x00000002u
#define FANF_CLASS_CONTENT 0x00000004u
#define FANF_CLASS_PRE_CONTENT 0x00000008u
#define FANF_UNLIMITED_QUEUE 0x00000010u
#define FANF_UNLIMITED_MARKS 0x00000020u
#define FANF_REPORT_PIDFD 0x00000080u
#define FANF_REPORT_TID 0x00000100u
#define FANF_REPORT_FID 0x00000200u
#define FANF_REPORT_DIR_FID 0x00000400u
#define FANF_REPORT_NAME 0x00000800u
#define FANF_REPORT_TARGET_FID 0x00001000u

#define FANF_CLASS_BITS 0x0cu
#define FANF_FID_BITS 0x1e00u
#define FANF_PERM_CLASSES (FANF_CLASS_CONTENT | FANF_CLASS_PRE_CONTENT)
#define FANF_ADMIN_INIT_FLAGS (FANF_PERM_CLASSES | FANF_REPORT_TID | FANF_REPORT_PIDFD | \
                               FANF_UNLIMITED_QUEUE | FANF_UNLIMITED_MARKS) // 0x1bc
#define FANF_INIT_FLAGS (FANF_ADMIN_INIT_FLAGS | FANF_FID_BITS | FANF_CLOEXEC | FANF_NONBLOCK) // 0x1fbf

// Content groups support read-only, VMO-backed workspace event descriptors.
static inline long fan_init_flags_check(unsigned flags, unsigned event_f_flags, int admin) {
    // Linux fanotify_init checks unprivileged restrictions before flag bitmasks.
    if (!admin && ((flags & FANF_ADMIN_INIT_FLAGS) || !(flags & FANF_FID_BITS)))
        return -1; // -EPERM
    if (flags & ~FANF_INIT_FLAGS)
        return -22; // -EINVAL (includes FAN_ENABLE_AUDIT without CONFIG_AUDITSYSCALL)
    if ((flags & FANF_REPORT_PIDFD) && (flags & FANF_REPORT_TID))
        return -22;
    if ((event_f_flags & ~0x1e5803u) || (event_f_flags & 3u) == 3u)
        return -22;
    unsigned class = flags & FANF_CLASS_BITS;
    if ((flags & FANF_FID_BITS) && class != 0)
        return -22;
    if ((flags & FANF_REPORT_NAME) && !(flags & FANF_REPORT_DIR_FID))
        return -22;
    if ((flags & FANF_REPORT_TARGET_FID) &&
        (!(flags & FANF_REPORT_NAME) || !(flags & FANF_REPORT_FID)))
        return -22;
    if (class == FANF_CLASS_BITS)
        return -22;
    if (class == FANF_CLASS_CONTENT && !(flags & ~0x37u) &&
        !(event_f_flags & ~(0x800u | 0x8000u | 0x20000u | 0x80000u)))
        return 0;
    if (class != 0)
        return -95;
    if ((flags & ~0x33u) != 0xc00u)
        return -95; // Only FAN_REPORT_DFID_NAME groups have queue/directory-id support.
    return 0;
}
