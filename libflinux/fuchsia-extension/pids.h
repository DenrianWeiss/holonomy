// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <stdint.h>

enum cg_file { CG_DIR, CG_PROCS, CG_TASKS, CG_MAX, CG_CURRENT, CG_EVENTS, CG_DENIED, CG_EXTRA,
               CG_FILES };
#define CG_ROOT "/dev/pids"
#define MEMCG_ROOT "/dev/memcg"
#define CPUSET_ROOT "/dev/cpuset"
#define CPUCTL_ROOT "/dev/cpuctl"
#include <string.h>
static inline unsigned cg_type(const char *path) {
    static const char *const roots[] = {CG_ROOT, MEMCG_ROOT, CPUSET_ROOT, CPUCTL_ROOT};
    for (unsigned i = 0; i < 4; ++i) {
        size_t len = strlen(roots[i]);
        if (!strncmp(path, roots[i], len) && (!path[len] || path[len] == '/'))
            return i;
    }
    return 4;
}
int guest_controller_mounted(unsigned);
// Controller-specific legacy slots retained for source compatibility.
enum { MC_PRESSURE = CG_MAX, MC_OOM = CG_CURRENT, MC_CONTROL = CG_EVENTS,
       MC_USAGE = CG_DENIED, MC_PSI = CG_EXTRA };
enum cg_action { CG_MOUNT, CG_LOOKUP, CG_MKDIR, CG_REMOVE, CG_MODE, CG_OWNER, CG_READ,
                 CG_WRITE, CG_DIRECTORY, CG_SELF };

#define CG_MOUNT_F_V2 1u
#define CG_MOUNT_F_REMOUNT 32u
#define CG_MOUNT_SLOTS 32

// Shared hierarchy tree slots: 0..3 match cg_type indices for legacy controllers.
enum {
    CG_TREE_PIDS = 0, CG_TREE_MEMORY = 1, CG_TREE_CPUSET = 2, CG_TREE_CPU = 3,
    CG_TREE_BLKIO = 4, CG_TREE_FREEZER = 5, CG_TREE_WORKSET = 6, CG_TREE_DEVICES = 7,
    CG_TREE_STUNE = 8, CG_TREE_V2 = 9, CG_TREE_FIRST_NAMED = 10, CG_TREE_COUNT = 16
};

// Linux device_cgroup.h access bits (public for cg_devices_check callers).
enum { CG_DEV_ACC_MKNOD = 1, CG_DEV_ACC_READ = 2, CG_DEV_ACC_WRITE = 4 };

struct cg_req {
    enum cg_action action;
    unsigned mode, uid, gid, access, inode;
    unsigned group, serial;
    char *text;
    size_t size, cookie;
    // Appended fields: zero-initialized for all legacy designated initializers.
    unsigned flags;      // CG_MOUNT: mount(2) flags; internal bits are private to pids.inc
    unsigned tree;       // CG_LOOKUP/CG_READ/CG_WRITE/CG_DIRECTORY: resolved tree index
    unsigned fstype_v2;  // CG_MOUNT: nonzero for cgroup2 when .text omits an explicit type
    // VFS-selected cgroup mount target. NULL selects the global longest prefix match.
    const char *mount_target;
};

int guest_cgroup(const char *, struct cg_req *);
int guest_pids_mounted(void);
int guest_memory_mounted(void);

// Dynamic cgroup visibility and filesystem helpers for files.c and mount display.
int cg_path_visible(const char *path);
int cg_remove_mount_rec(const char *target);
const char *cg_vfs_mount_target(const char *path);
unsigned cg_fs_magic(const char *path);
int cg_mount_format(const char *path, char *fstype, size_t fsz, char *opts, size_t osz);
int cg_mount_row_info(unsigned slot, char *target, size_t tsz, char *fstype, size_t fsz,
                      char *opts, size_t osz);

// Device controller check: type is 'a'/'c'/'b' (or 4/2/1), access_mask uses CG_DEV_ACC_*.
// Returns 0 when permitted, -EPERM when denied, or a negative lookup error.
int cg_devices_check(const char *path_or_group, char type, unsigned major, unsigned minor,
                     unsigned access_mask);

// Cross-process freezer plumbing. The provider returns a newly duplicated Zircon
// process handle (caller closes it) for guest pid `id`, or 0 if unavailable.
// Either override the weak symbol or install a runtime provider callback.
unsigned guest_cgroup_process_handle(unsigned id);
void guest_cgroup_set_handle_provider(unsigned (*provider)(unsigned id));
void guest_cgroup_freeze_poll(void);
void cg_set_freeze_test_hook(int (*hook)(unsigned id, int freeze));

// PSI group/tree accessors shared with pressure.inc (groups live in shared VMO).
struct cg_group;
struct cg_group *guest_cgroup_group_ptr(unsigned tree, unsigned group, unsigned serial);
struct cg_group *guest_cgroup_group_at(unsigned tree, unsigned index);
unsigned guest_cgroup_tree_member(unsigned tree, unsigned id);
unsigned guest_cgroup_tree_used(unsigned tree);
int guest_cgroup_tree_mounted(unsigned tree);
int guest_psi_read_tree(unsigned tree, unsigned group, unsigned serial, char *text, size_t size);
