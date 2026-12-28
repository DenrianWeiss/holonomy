// Identity and the native permission snapshot originate from commercial init.
#include "native.h"
#include "permissions.h"
#include "hub.h"
#include <stdio.h>
#include <liblinux/terminal.h>
#include <zircon/syscalls.h>
#include "guest.h"
#include <liblinux/fl_port.h>
#include <string.h>
#include "spm-io.h"
// OpenHarmony Linux 6.6 dup_task_struct copies the caller's token.
// Changing the child identity never changes the parent's permission bits.
static _Thread_local uint64_t current, first_caller;
uint64_t native_first_id(void) { return first_caller; }
enum { ORDINARY, APP_CHILD, WEB_CHILD, HAP_ASSIGNED };
static _Thread_local int stage;
uint64_t native_id(void) { return current; }
static int in_domain(const char *domain) {
    return !strcmp(guest_domain(), domain);
}
static int spawn_image_role(void) {
    if (exe_path && !strcmp(exe_path, "/system/bin/appspawn") && in_domain("u:r:appspawn:s0"))
        return APP_CHILD;
    if (exe_path && !strcmp(exe_path, "/system/bin/nwebspawn") && in_domain("u:r:nwebspawn:s0"))
        return WEB_CHILD;
    return ORDINARY;
}
static int spawn_role(void) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (pid <= 1 || !fl_is_native_token((uint32_t)current))
        return ORDINARY;
    if (!uid && !guest_real_uid() && spawn_image_role() == APP_CHILD)
        return APP_CHILD;
    if (uid == 3081 && guest_real_uid() == 3081 && spawn_image_role() == WEB_CHILD)
        return WEB_CHILD;
    return ORDINARY;
}
int native_spawner(void) {
    return stage == ORDINARY && fl_session_parent() == 1 ? spawn_role() : ORDINARY;
}
// Only the supervisor-owned fork snapshot conveys the origin.
int native_inherit(uint64_t id, uint64_t first, int spawner) {
    if (current || first_caller || stage || spawner < ORDINARY || spawner > WEB_CHILD ||
        (spawner && !fl_is_native_token((uint32_t)id)))
        return -EPERM;
    current = id;
    first_caller = first;
    stage = spawner;
    return 0;
}
int native_hap_transition(void) {
    return stage == HAP_ASSIGNED && spawn_image_role() != ORDINARY;
}
void native_finish_transition(void) { stage = ORDINARY; }
static long set_self(uintptr_t arg) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    unsigned real = guest_real_uid();
    if (pid <= 1)
        return -EPERM;
    int init = !real && !uid && !current && exe_path && !strcmp(exe_path, "/system/bin/init") &&
               fl_session_parent() == 1 &&
               (in_domain("u:r:init:s0") || in_domain("u:r:chipset_init:s0"));
    int app = (stage == APP_CHILD || stage == WEB_CHILD) && stage == spawn_role();
    int owner = real == 3020 && uid == 3020 && in_domain("u:r:accesstoken_service:s0");
    if (!init && !app && !owner)
        return -EPERM;
    if (!arg)
        return -EINVAL;
    uint64_t id;
    if (__arch_copy_from_user(&id, (void *)arg, sizeof id))
        return -EFAULT;
    if (!(uint32_t)id)
        return -EINVAL;
    if (app) {
        // NWebSpawn checks the new HAP identity's renderFlag.
        if (((id >> 27) & 3) || (stage == WEB_CHILD && !(id & (1ULL << 25))))
            return -EPERM;
        stage = HAP_ASSIGNED;
    }
    current = id;
    return 0;
}
static long permissions(unsigned cmd, uintptr_t arg) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    int init = pid == 1 && !uid && exe_path && !strcmp(exe_path, "/system/bin/init") &&
               !strcmp(guest_domain(), "u:r:init:s0");
    struct fl_permission_data row = {0};
    struct fl_permission_op query = {0};
    if (!arg)
        return -EINVAL;
    if (cmd == FL_HAP_ADD || cmd == FL_HAP_REMOVE || cmd == FL_HAP_SET) {
        if (init && cmd == FL_HAP_ADD) {
            if (__arch_copy_from_user(&row, (void *)arg, sizeof row))
                return -EFAULT;
            return hub_native_register(&row);
        }
        if (uid != 3020 || guest_real_uid() != 3020 || !in_domain("u:r:accesstoken_service:s0"))
            return -EACCES;
        if (cmd == FL_HAP_SET) {
            if (__arch_copy_from_user(&query, (void *)arg, sizeof query))
                return -EFAULT;
            row.token = query.token;
        } else if (__arch_copy_from_user(&row, (void *)arg,
                                         cmd == FL_HAP_ADD ? sizeof row : sizeof row.token))
            return -EFAULT;
        int status = hub_hap_update(cmd, &row, query.code, query.granted);
        static unsigned calls[3][2];
        unsigned kind = cmd == FL_HAP_ADD ? 0 : cmd == FL_HAP_REMOVE ? 1 : 2;
        unsigned sample = __atomic_add_fetch(&calls[kind][!!status], 1, __ATOMIC_RELAXED);
        if (!(sample & (sample - 1))) {
            char line[96];
            snprintf(line, sizeof line, "FL_HAP_PERMISSION cmd=%x rc=%d samples=%u\n",
                     cmd, status, sample);
            zx_debug_write(line, strlen(line));
        }
        return status;
    }
    if (cmd == 0x400c4107u) {
        if (__arch_copy_from_user(&query, (void *)arg, sizeof query))
            return -EFAULT;
        return hub_permission_bit(query.token, query.code);
    } else if (__arch_copy_from_user(&row.token, (void *)arg, sizeof row.token)) {
        return -EFAULT;
    }
    if (!init && row.token != (uint32_t)current && !native_spawner() &&
        !(uid == 3020 && !strcmp(guest_domain(), "u:r:accesstoken_service:s0")))
        return -EACCES;
    int rc = hub_native_lookup(&row, (uint32_t)current);
    if (rc)
        return rc;
    return __arch_copy_to_user((void *)arg, &row, sizeof row) ? -EFAULT : 0;
}

static int spm_access(unsigned cmd, uintptr_t arg) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    unsigned role = spm_role_of(pid, uid, guest_domain());
    if (cmd != FL_SPM_VERSION) {
        if (!role || uid != guest_real_uid())
            return -EACCES;
        if (role == SPM_INIT && (!exe_path || strcmp(exe_path, "/system/bin/init")))
            return -EACCES;
        if (role > SPM_SPAWN_BASE && (stage != ORDINARY || fl_session_parent() != 1))
            return -EACCES;
    }
    return spm_ioctl(cmd, arg);
}

long native_ioctl(unsigned cmd, uintptr_t arg) {
    if (spm_command(cmd)) {
        long rc = spm_access(cmd, arg);
        static unsigned counts[10][2];
        unsigned n = __atomic_add_fetch(&counts[(cmd & 255) - 16][!!rc], 1, __ATOMIC_RELAXED);
        if (!(n & (n - 1))) {
            char line[96];
            snprintf(line, sizeof line, "FL_SPM cmd=%x rc=%ld samples=%u\n", cmd, rc, n);
            zx_debug_write(line, strlen(line));
        }
        return rc;
    }
    if (cmd == FL_HAP_ADD || cmd == FL_HAP_REMOVE || cmd == FL_HAP_SET ||
        cmd == 0x400c4107u || cmd == 0x4104410bu) {
        long rc = permissions(cmd, arg);
        static unsigned samples;
        unsigned n = __atomic_add_fetch(&samples, 1, __ATOMIC_RELAXED);
        if (!(n & (n - 1))) {
            char line[96];
            snprintf(line, sizeof line, "FL_NATIVE_PERMISSION cmd=%x rc=%ld samples=%u\n", cmd, rc, n);
            zx_debug_write(line, strlen(line));
        }
        return rc;
    }
    if (cmd == 0x80084103U || cmd == 0x40084104U) {
        // check_permission_for_ftokenid uses real UID or supplementary
        // membership. Commercial init.cfg assigns this device GID 3020.
        if (guest_real_uid() && !guest_supplementary_group(3020))
            return -EPERM;
        if (!arg)
            return -EFAULT;
        if (cmd == 0x80084103U)
            return __arch_copy_to_user((void *)arg, &first_caller, sizeof first_caller) ? -EFAULT : 0;
        uint64_t value;
        if (__arch_copy_from_user(&value, (void *)arg, sizeof value))
            return -EFAULT;
        first_caller = value;
        return 0;
    }
    if (cmd == 0x80084101U) {
        uint64_t id = native_id();
        return !arg ? -EINVAL : __arch_copy_to_user((void *)arg, &id, sizeof id) ? -EFAULT : 0;
    }
    return cmd == 0x40084102U ? set_self(arg) : -ENOTTY;
}
