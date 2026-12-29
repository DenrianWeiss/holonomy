// Linux 6.6 clone flag validation for this runner's two creation paths.
// ARM64 syscall 220 ABI: clone(flags=x0, newsp=x1, parent_tid=x2, tls=x3, child_tid=x4).
#pragma once
#include <stdint.h>
#include <stddef.h>

enum {
    FL_CLONE_VM = 0x00000100,
    FL_CLONE_FS = 0x00000200,
    FL_CLONE_FILES = 0x00000400,
    FL_CLONE_SIGHAND = 0x00000800,
    FL_CLONE_PIDFD = 0x00001000,
    FL_CLONE_VFORK = 0x00004000,
    FL_CLONE_PARENT = 0x00008000,
    FL_CLONE_THREAD = 0x00010000,
    FL_CLONE_NEWNS = 0x00020000,
    FL_CLONE_SYSVSEM = 0x00040000,
    FL_CLONE_SETTLS = 0x00080000,
    FL_CLONE_PARENT_SETTID = 0x00100000,
    FL_CLONE_CHILD_CLEARTID = 0x00200000,
    FL_CLONE_DETACHED = 0x00400000,
    FL_CLONE_UNTRACED = 0x00800000,
    FL_CLONE_CHILD_SETTID = 0x01000000,
    FL_CLONE_NEWPID = 0x20000000,
    FL_CLONE_NEWNET = 0x40000000
};

// Threads cannot create a namespace. Process clones support PID and network.
#define FL_CLONE_NS_MASK 0x7e020000u

static inline int fl_clone_thread_flags_valid(uint64_t raw, uintptr_t stack) {
    uint32_t flags = (uint32_t)raw;
    if (!stack)
        return 0;
    if ((flags & 0x10f00u) != 0x10f00u)
        return 0;
    // Linux kernel/fork.c copy_process: CLONE_THREAD requires exit_signal 0 and
    // forbids CLONE_PIDFD. CLONE_PARENT with CLONE_THREAD is also invalid.
    if (flags & (0xffu | FL_CLONE_PARENT | FL_CLONE_PIDFD | FL_CLONE_NS_MASK))
        return 0;
    return 1;
}

// Non-CLONE_THREAD clone (fork and musl posix_spawn's CLONE_VM|CLONE_VFORK|SIGCHLD).
// Children live in their own Zircon process with a COW memory snapshot and the
// runner's SIGCHLD child table; unsupported sharing/parent combinations fail
// with EINVAL like invalid kernel combinations.
static inline int fl_clone_process_flags_valid(uint64_t raw) {
    uint32_t flags = (uint32_t)raw;
    if ((flags & 0xffu) != 17)
        return 0;
    if (flags & (FL_CLONE_THREAD | FL_CLONE_PARENT | FL_CLONE_PIDFD | FL_CLONE_SIGHAND |
                 (FL_CLONE_NS_MASK & ~(FL_CLONE_NEWPID | FL_CLONE_NEWNET))))
        return 0;
    return 1;
}
