// SPDX-License-Identifier: GPL-2.0-only
// Volume-process native quotactl forwarding onto mounted liblinux ext4.
static void *vol_quota_kernel;
static long (*vol_kquotactl_fn)(unsigned, const char *, unsigned, void *);

static long vol_kquotactl_call(unsigned cmd, const char *special, unsigned id, void *addr) {
    return vol_kquotactl_fn(cmd, special, id, addr);
}

static long fl_volume_quotactl_op(void *buf, size_t len) {
    if (!buf || len != sizeof(struct fl_quotactl_msg))
        return -22;
    if (!vol_kquotactl_fn) {
        if (!vol_quota_kernel)
            return -ENODEV;
        vol_kquotactl_fn = dlsym(vol_quota_kernel, "__liblinux_sys_quotactl");
        if (!vol_kquotactl_fn)
            return -95;
    }
    struct fl_quotactl_msg msg;
    memcpy(&msg, buf, sizeof msg);
    if (!memchr(msg.special, 0, sizeof msg.special))
        return -22;
    unsigned in_sz = 0, out_sz = 0;
    int kind = 0;
    if (!kquota_cmd_sizes(msg.cmd, &in_sz, &out_sz, &kind))
        return -22;
    if ((kind == 1 && msg.in_len != in_sz) ||
        (kind == 2 && msg.in_len > sizeof msg.data) ||
        msg.out_len != out_sz)
        return -22;
    msg.flags = (msg.flags & KQ_MSG_F_ADDR_NULL) ? KQ_MSG_F_ADDR_NULL : 0;
    long rc = kquota_serve_native(msg.cmd, msg.id, msg.in_len,
                                  !!(msg.flags & KQ_MSG_F_ADDR_NULL),
                                  msg.special, msg.data, sizeof msg.data,
                                  vol_kquotactl_call);
    // Query the same mounted superblock, once per device/type on missing
    // accounting. Keep the actual kernel errno, including inactive quotas.
    if (rc == -ESRCH && (msg.cmd >> 8) == KQ_Q_GETQUOTA) {
        static unsigned observed;
        unsigned type = msg.cmd & KQ_SUBCMD_MASK;
        const char *dev = kquota_map_special(msg.special);
        if (dev && type < 3) {
            unsigned bit = 1u << (3 * (dev[8] - '0') + type);
            if (!(observed & bit)) {
                observed |= bit;
                unsigned fmt = 0;
                long result = vol_kquotactl_call((KQ_Q_GETFMT << 8) | type, dev, 0, &fmt);
                char line[128];
                snprintf(line, sizeof line, "FL_QUOTA_STATE dev=%s type=%u getfmt=%ld format=%u\n",
                         dev, type, result, fmt);
                zx_debug_write(line, strlen(line));
            }
        }
    }
    if (rc <= 0)
        return rc;
    memcpy(buf, msg.data, (size_t)rc);
    return rc;
}
