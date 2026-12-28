// SPDX-License-Identifier: GPL-2.0-only
// Translate only the common part of the two ABIs. No guest pointer, SID,
// command number or credential object crosses the supervisor boundary.
static long native_chain(void *file, unsigned op, const void *buf, size_t len) {
    if (len != sizeof(struct fl_chain_request))
        return -EINVAL;
    struct fl_chain_request msg;
    memcpy(&msg, buf, sizeof msg);
    if (!msg.subject || !msg.issuer || msg.subject > 2048 || msg.issuer > 2048 ||
        msg.subject + msg.issuer > sizeof msg.names || msg.depth > 3 ||
        memchr(msg.names, 0, msg.subject + msg.issuer))
        return -EINVAL;
    if (!sign_kernel)
        return -EOPNOTSUPP;
    void *(*prepare)(void) = dlsym(sign_kernel, "prepare_creds");
    void (*init_cred)(void *) = dlsym(sign_kernel, "liblinux_ext_cred_init");
    void *(*enter)(void *) = dlsym(sign_kernel, "override_creds");
    void (*leave)(void *) = dlsym(sign_kernel, "revert_creds");
    void (*release)(void *) = dlsym(sign_kernel, "abort_creds");
    int (*check)(const char *) = dlsym(sign_kernel, "code_sign_check_caller");
    long (*dispatch)(void *, unsigned, unsigned long) = dlsym(sign_kernel, "code_sign_ioctl");
    if (!prepare || !init_cred || !enter || !leave || !release || !check || !dispatch)
        return -EOPNOTSUPP;
    struct {
        uint32_t subject_len, issuer_len;
        uintptr_t subject, issuer;
        uint32_t depth, type;
        unsigned char reserved[32];
    } args = {msg.subject, msg.issuer, (uintptr_t)msg.names, (uintptr_t)msg.names + msg.subject,
              msg.depth, msg.type, {0}};
    _Static_assert(sizeof args == 64, "OpenHarmony cert_chain_info");
    // Resolve the already authenticated guest domain using the active policy.
    // The vendor PAL imports the SID and an empty effective capability set.
    int (*resolve)(const char *, uint32_t, uint32_t *, unsigned) =
        dlsym(sign_kernel, "security_context_to_sid");
    if (!resolve)
        return -ENOSYS;
    const char *domain = "u:r:key_enable:s0";
    uint32_t sid = 0;
    long rc = resolve(domain, strlen(domain), &sid, 0xcc0u); // Linux 6.6 GFP_KERNEL
    if (rc || !sid)
        return rc ? rc : -EACCES;
    rc = fl_caps_domain(sid, 0);
    if (rc)
        return rc;
    void *cred = prepare();
    if (!cred)
        return -ENOMEM;
    const char *stage = "chain-context";
    rc = fl_caps_enter(sid, 0);
    if (!rc) {
        init_cred(cred);
        void *prior = enter(cred);
        stage = "chain-caller";
        rc = check(domain);
        if (!rc) {
            stage = "chain-ioctl";
            rc = dispatch(file, op == 25 ? 0x40406b01u : 0x40406b02u, (uintptr_t)&args);
        }
        leave(prior);
        fl_caps_leave();
    }
    release(cred);
    static unsigned samples;
    if (samples++ < 12)
        report(stage, rc);
    return rc;
}
