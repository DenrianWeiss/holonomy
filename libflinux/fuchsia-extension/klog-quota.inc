// SPDX-License-Identifier: GPL-2.0-only
// Syslog(2) and quotactl(2) supervisor syscall glue. Included from identity.inc
// inside the supervisor gate (serialized per process).
#include "proc-global.h"
long pstore_console_snapshot(char *dst, size_t cap);
int proc_ext_dmesg_restrict(void);
int hub_quotactl(struct fl_quotactl_msg *msg);

static struct klog_state klog_syslog_st = {.console_on = 1, .console_level = 7};
static char klog_snap_buf[KLOG_BUFFER_SIZE];

static int klog_user_out(void *ctx, const void *src, size_t n) {
    return __arch_copy_to_user(ctx, src, n) ? -1 : 0;
}

static long klog_syscall_syslog(uint64_t *x) {
    int type = (int32_t)x[0];
    int len = (int32_t)x[2];
    unsigned long buf = (unsigned long)x[1];
    const char *snap = NULL;
    size_t snap_len = 0;
    if (type == SYSLOG_READ || type == SYSLOG_READ_ALL ||
        type == SYSLOG_READ_CLEAR || type == SYSLOG_CLEAR || type == SYSLOG_SIZE_UNREAD) {
        long n = pstore_console_snapshot(klog_snap_buf, sizeof klog_snap_buf);
        snap = klog_snap_buf;
        snap_len = n > 0 ? (size_t)n : 0;
    }
    int has_cap = !!(cred.effective & (KLOG_CAP_SYSLOG | KLOG_CAP_SYS_ADMIN));
    return klog_syslog_exec(&klog_syslog_st, type, len, buf != 0, snap, snap_len,
                            KLOG_BUFFER_SIZE, proc_ext_dmesg_restrict(), has_cap,
                            klog_user_out, (void *)buf);
}

static long klog_syscall_quotactl(uint64_t *x) {
    uint32_t cmd = (uint32_t)x[0];
    uint32_t id = (uint32_t)x[2];
    unsigned type = cmd & KQ_SUBCMD_MASK;
    if (type >= 3)
        return -KQ_EINVAL;
    struct fl_quotactl_msg msg;
    memset(&msg, 0, sizeof msg);
    msg.cmd = cmd;
    msg.id = id;
    if (!x[1]) {
        if ((cmd >> 8) != KQ_Q_SYNC)
            return -KQ_ENODEV;
    } else {
        char special[sizeof msg.special];
        long n = strncpy_from_user_nofault(special, (const void *)(uintptr_t)x[1], sizeof special - 1);
        if (n < 0 && n != -36)
            return n;
        special[sizeof special - 1] = 0;
        if (strnlen(special, sizeof special) >= sizeof special - 1)
            return -36; // -ENAMETOOLONG
        const char *mapped = kquota_map_special(special);
        if (!mapped)
            return -KQ_ENODEV;
        strcpy(msg.special, mapped);
    }
    int in_group = 0;
    if (type == 1) {
        unsigned ngroups = cred.count < sizeof cred.groups / sizeof *cred.groups ?
                           cred.count : (unsigned)(sizeof cred.groups / sizeof *cred.groups);
        for (unsigned i = 0; i < ngroups; ++i)
            if (cred.groups[i] == id) {
                in_group = 1;
                break;
            }
    }
    long pc = kquota_check_perm_ex(cmd, id, type, cred.effective, cred.uid, cred.gid, in_group);
    if (pc)
        return pc;
    unsigned in_sz = 0, out_sz = 0;
    int kind = 0;
    if (!kquota_cmd_sizes(cmd, &in_sz, &out_sz, &kind))
        return -KQ_EINVAL; // Linux do_quotactl() default: -EINVAL
    msg.out_len = out_sz;
    if (kind == 2) {
        if (!x[3])
            return -KQ_EFAULT;
        long n = strncpy_from_user_nofault((char *)msg.data, (const void *)(uintptr_t)x[3], 255);
        if (n < 0 && n != -36)
            return n;
        msg.data[255] = 0;
        msg.in_len = (uint32_t)strnlen((const char *)msg.data, sizeof msg.data);
        if (msg.in_len >= 255)
            return -36;
    } else if (in_sz || out_sz) {
        if (!x[3]) {
            msg.flags |= KQ_MSG_F_ADDR_NULL;
        } else if (in_sz && __arch_copy_from_user(msg.data, (const void *)(uintptr_t)x[3], in_sz)) {
            return -KQ_EFAULT;
        }
        msg.in_len = in_sz;
    }
    long rc = hub_quotactl(&msg);
    static unsigned samples;
    unsigned n = ++samples;
    if (n <= 8 || !(n & (n - 1)))
        LOG("FL_QUOTA pid=%d cmd=%x type=%u dev=%s result=%ld n=%u\n", pid, cmd >> 8, type, msg.special, rc, n);
    if (rc < 0)
        return rc;
    if (rc > 0) {
        if (rc != (long)out_sz)
            return -KQ_EIO;
        if (__arch_copy_to_user((void *)(uintptr_t)x[3], msg.data, out_sz))
            return -KQ_EFAULT;
    }
    return 0;
}
