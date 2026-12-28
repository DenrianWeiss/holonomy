// SPDX-License-Identifier: GPL-2.0-only
#include "fbex_keyring.h"
// Linux arm64 guest syscall numbers.
enum { FL_add_key = 217, FL_request_key = 218, FL_keyctl = 219 };
#ifdef FL_CORE_IMAGES
#include "store-wire.h"
static TEEC_Result fbex_issue(const uint32_t id[3], uint8_t key[64]) {
    int rc = hub_tee_store(FL_STORE_CREATE, id, key);
    // Only a launcher built without a persistent provider returns ENOSYS.
    if (rc == -ENOSYS) {
        zx_cprng_draw(key, 64);
        return TEEC_SUCCESS;
    }
    if (rc == -EEXIST)
        return FL_FBEX_EXISTS;
    if (rc == -EACCES)
        return TEEC_ERROR_ACCESS_DENIED;
    return rc ? TEEC_ERROR_COMMUNICATION : TEEC_SUCCESS;
}
#endif
#ifdef FL_CRYPT_BOUND
#include "fbex-crypt.inc"
static struct fl_fbex_session fbex_ring = {.claim = fbex_claim, .release = fbex_release};
#else
static struct fl_fbex_session fbex_ring;
#endif
static const struct file fbex_node = {"/dev/fbex_uece", NULL, 0, 0020600};

static int fbex_access(void) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    return pid && fl_fbex_allowed(uid, guest_domain(), exe_path) ? 0 : -EACCES;
}

// Recheck credentials on every ioctl, including inherited descriptors.
// Like the vendor driver, return positive u32 FBE/TEE codes as long.
static long fbex_ioctl_layout(unsigned cmd, uintptr_t arg, bool access_control) {
#ifdef FL_CORE_IMAGES
    static struct fl_fbex_sim sim = {.issue = fbex_issue};
#else
    static struct fl_fbex_sim sim;
#endif
    int rc = fbex_access();
    if (rc)
        return rc;
    if (!arg)
        return FL_FBEX_NULL;
    size_t input_size = fl_fbex_input_size(cmd, access_control);
    if (!input_size)
        return FL_FBEX_UNSUPPORTED;
    struct fl_fbex_req_v1 packet = {0};
    struct fl_fbex_req *req = &packet.v0;
    uint32_t result = FL_FBEX_COPY;
    if (!__arch_copy_from_user(&packet, (const void *)arg, input_size)) {
        result = access_control ? fl_fbex_dispatch_v1(&sim, cmd, &packet, zx_cprng_draw) :
                                  fl_fbex_dispatch(&sim, cmd, req, zx_cprng_draw);
        bool issuing = !result && cmd == FL_FBEX_IO(25);
        if (cmd == FL_FBEX_IO(27)) {
            fbex_ring.release_error = 0;
            fl_fbex_lock_keys(&fbex_ring, req->single_id, sim.closed);
            if (fbex_ring.release_error && !result)
                result = TEEC_ERROR_COMMUNICATION;
#ifdef FL_CORE_IMAGES
            uint32_t id[3] = {0, req->single_id, 0};
            int lock_rc = hub_tee_store(FL_STORE_LOCK, id, NULL);
            if (lock_rc && lock_rc != -ENOSYS && !result)
                result = TEEC_ERROR_COMMUNICATION;
#endif
        }
        if (issuing && fl_fbex_stage(&fbex_ring, &sim, req)) {
            // The gate is held, so this dispatch owns the last reservation.
            sim.issued[--sim.count] = (struct fl_fbex_issue){0};
            result = TEEC_ERROR_OUT_OF_MEMORY;
        }
        // Even an access-controlled command only returns the v0 prefix.
        if (!result && __arch_copy_to_user((void *)arg, req, sizeof *req)) {
            if (issuing)
                fl_fbex_forget(&fbex_ring, &fbex_ring.secrets);
            result = FL_FBEX_COPY;
        }
    }
    fl_fbex_clear(&packet, sizeof packet);
    static unsigned samples;
    if (samples++ < 16) {
        char msg[80];
        int n = snprintf(msg, sizeof msg, "FL_FBEX_SIM cmd=%x rc=%x\n", cmd, result);
        if (n > 0 && (size_t)n < sizeof msg)
            zx_debug_write(msg, n);
    }
    return result;
}

static long fbex_ioctl(unsigned cmd, uintptr_t arg) {
    return fbex_ioctl_layout(cmd, arg, FL_FBEX_ACCESS_CONTROL);
}

// Linux key_serial_t is signed 32-bit even on arm64. Session -3 belongs
// exclusively to this runner. No fallback to a supervisor or host keyring.
static long fbex_key_call(struct fl_fbex_session *s, long nr, const uint64_t *x, bool storage) {
    if (!s->session) {
        uint32_t seed;
        zx_cprng_draw(&seed, sizeof seed);
        s->serial = (int32_t)(seed & 0x3fffffff);
        s->session = fl_fbex_next(s);
    }
    uint32_t op = x[0];
    int32_t ring = (int32_t)x[1];
    if (nr == FL_keyctl) {
        switch (op) {
        case 0: // GET_KEYRING_ID
            if (fl_fbex_root(s, ring))
                return s->session;
            return ring > 0 && s->fscrypt == ring ? ring : -126;
        case 1: { // JOIN_SESSION_KEYRING, anonymous session only
            if (x[1])
                return -EACCES;
            int32_t id = fl_fbex_next(s);
            if (id < 0)
                return id;
            fl_fbex_lock_keys(s, 0, true);
            s->session = id;
            s->fscrypt = 0;
            s->restricted = false;
            return id;
        }
        case 7: // CLEAR
            if (fl_fbex_root(s, ring))
                return s->fscrypt ? fl_fbex_unlink(s, s->fscrypt, ring) : 0;
            if (!s->fscrypt || ring != s->fscrypt)
                return -126;
            fl_fbex_lock_keys(s, 0, true);
            return 0;
        case 9: // UNLINK
            return fl_fbex_unlink(s, ring, (int32_t)x[2]);
        case 10: // SEARCH
            if (x[4])
                return -EACCES; // no cross-ring linking
            break;
        case 11: // READ
            return -EACCES;
        case 29: // RESTRICT_KEYRING, only deny-all on our own test ring
            if (!s->fscrypt || ring != s->fscrypt)
                return -126;
            if (x[2] || x[3])
                return -95;
            if (s->restricted)
                return -17;
            s->restricted = true;
            return 0;
        default:
            return -95;
        }
    }
    if (nr == FL_request_key && (x[2] || x[3]))
        return -EACCES;
    const uint64_t *args = nr == FL_keyctl ? x + 2 : x;
    char type[32], name[256];
    long rc = strncpy_from_user_nofault(type, (const void *)args[0], sizeof type);
    if (!rc)
        rc = strncpy_from_user_nofault(name, (const void *)args[1], sizeof name);
    if (rc)
        return rc;
    if (nr != FL_add_key)
        return fl_fbex_find(s, nr == FL_keyctl ? ring : FL_FBEX_SESSION_ID, type, name);
    ring = (int32_t)x[4];
    if (!storage)
        return -EACCES;
    if (!strcmp(type, "keyring")) {
        if (!fl_fbex_root(s, ring) || strcmp(name, "fscrypt"))
            return -EACCES;
        if (x[3])
            return -EINVAL;
        if (!s->fscrypt) {
            int32_t id = fl_fbex_next(s);
            if (id < 0)
                return id;
            s->fscrypt = id;
        }
        return s->fscrypt;
    }
    if (strcmp(type, "logon") || !s->fscrypt || ring != s->fscrypt)
        return -EACCES;
    struct fl_fbex_payload payload;
    if (x[3] != sizeof payload)
        return -EINVAL;
    if (__arch_copy_from_user(&payload, (const void *)x[2], sizeof payload))
        rc = -EFAULT;
    else
        rc = fl_fbex_link(s, ring, name, &payload);
    volatile uint8_t *bytes = (volatile uint8_t *)&payload;
    for (size_t i = 0; i < sizeof payload; ++i)
        bytes[i] = 0;
    return rc;
}

static long fbex_keys(long nr, const uint64_t *x) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    const char *ctx = guest_domain();
    bool storage = pid && fl_fbex_allowed(uid, ctx, exe_path);
    // Init may request a private session before loading SELinux. No root
    // process is allowed to reference the native .fs-verity keyring here.
    bool init = pid == 1 && !uid && exe_path && ctx && (!*ctx || !strcmp(ctx, "u:r:init:s0")) &&
                (!strcmp(exe_path, "/bin/init") || !strcmp(exe_path, "/system/bin/init"));
    bool enable = pid && !uid && exe_path && !strcmp(exe_path, "/system/bin/key_enable") &&
                  ctx && !strcmp(ctx, "u:r:key_enable:s0");
    if (!storage && !init && !enable)
        return -38;
    static struct fl_fbex_session init_ring, enable_ring;
    fbex_ring.release_error = 0;
    long rc = fbex_key_call(storage ? &fbex_ring : init ? &init_ring : &enable_ring, nr, x, storage);
    static unsigned samples;
    if (storage && !rc && fbex_ring.release_error)
        rc = fbex_ring.release_error;
    if (samples++ < 24) {
        char msg[104];
        int n = snprintf(msg, sizeof msg, "FL_FBEX_KEYS pid=%u nr=%ld op=%u len=%u rc=%ld\n",
                         pid, nr, nr == FL_keyctl ? (unsigned)x[0] : 0,
                         nr == FL_add_key ? (unsigned)x[3] : 0, rc > 0 ? 0 : rc);
        if (n > 0 && (size_t)n < sizeof msg)
            zx_debug_write(msg, n);
    }
    return rc;
}
