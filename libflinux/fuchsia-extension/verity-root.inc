// SPDX-License-Identifier: GPL-2.0-only
#include "../keymgr/local_key.h"
// Separate references for the pinned release root, boot-only development
// root and the locally issued signing leaf for the current user.
static void *local_leaf;
static struct fl_local_key local_state;
static int is_oem_root(const void *der, size_t len) {
    static const unsigned char pin[32] = {
        0xdf,0x21,0xa3,0xc0,0x9f,0x79,0x54,0x57,0x93,0x05,0xf8,0x5c,0x64,0xf8,0x0c,0xad,
        0x86,0xf7,0x98,0x53,0xee,0x3a,0x88,0x7c,0x1d,0xec,0x95,0xd2,0x18,0xdf,0x3a,0x37
    };
    unsigned char digest[32];
    fs.sha256(der, len, digest);
    return len == 542 && !memcmp(digest, pin, sizeof pin);
}

static long root_listing(unsigned *serial) {
    char line[FL_PROC_LINE] = {0};
    long n = verity_listing(line);
    if (n < 0)
        return n;
    const char *counts[] = {".fs-verity: empty\n", ".fs-verity: 1\n", ".fs-verity: 2\n", ".fs-verity: 3\n"};
    if (!n || n >= (long)sizeof line || sscanf(line, "%8x", serial) != 1 || !*serial ||
        !strstr(line, counts[!!oem_key + !!dev_key + !!local_leaf]))
        return -EIO;
    return 0;
}

static long update_root(void **slot, const void *der, size_t len) {
    if (!fs.key_unlink || !fs.key_lookup || !fs.key_create || !fs.key_put || !fs.key_validate)
        return -EOPNOTSUPP;
    if (!der && !*slot)
        return -ENOKEY;
    if (der && *slot)
        return -EEXIST;
    unsigned serial;
    long rc = root_listing(&serial);
    if (rc)
        return rc;
    void *ring = fs.key_lookup((int)serial);
    rc = file_error(ring);
    if (rc)
        return rc;
    rc = fs.key_validate(ring);
    if (!rc && !der) {
        rc = fs.key_unlink(ring, *slot);
        if (!rc) {
            fs.key_put(*slot);
            *slot = NULL;
            rc = root_listing(&serial);
        }
    } else if (!rc) {
        // key_create is exclusive. Use normal permissions and charge quota.
        void *key = fs.key_create(ring, "asymmetric", NULL, der, len, 0x0b0b0000u, 0);
        rc = file_error(key);
        if (!rc) {
            *slot = key;
            rc = fs.key_validate(key);
            if (!rc)
                rc = root_listing(&serial);
            if (rc && !fs.key_unlink(ring, key)) {
                *slot = NULL;
                fs.key_put(key);
            }
        }
    }
    fs.key_put(ring);
    return rc;
}

static long change_verity_root(const void *der, size_t len, int remove) {
    if (!fs.sha256)
        return -EOPNOTSUPP;
    if (!is_oem_root(der, len))
        return -EKEYREJECTED;
    return update_root(&oem_key, remove ? NULL : der, len);
}

#ifdef FL_CORE_LAUNCH
static int load_dev_root(void) {
    extern int fl_boot_dev_ca(unsigned char *, size_t);
    unsigned char der[4096];
    int n = fl_boot_dev_ca(der, sizeof der);
    if (n <= 0)
        return n;
    long rc = !sign_ready || !fs.sha256 ? -EOPNOTSUPP :
              is_oem_root(der, n) ? -EEXIST : update_root(&dev_key, der, n);
    return report("dev-verity-root", rc);
}
#endif

static int change_local_leaf(void *context, uint32_t user, const unsigned char *der,
                             size_t length, int remove) {
    (void)context;
    if (user != local_state.user || !sign_ready)
        return -EACCES;
    return update_root(&local_leaf, remove ? NULL : der, length);
}

int fl_volume_local_prepare(uint32_t user, struct fl_local_signer *provider,
                            int (*unlocked)(void *, uint32_t), void *context,
                            const unsigned char *der, size_t len) {
    if (!mounted || !sign_ready || !fs.sha256 || !unlocked)
        return -EOPNOTSUPP;
    if (!der || !len || len > sizeof local_state.der)
        return -EINVAL;
    if (is_oem_root(der, len))
        return -EKEYREJECTED;
    struct fl_local_authority authority = {context, unlocked, change_local_leaf};
    return fl_local_prepare(&local_state, user, provider, &authority, der, len);
}

static long toggle_local_leaf(const void *der, size_t len, int remove) {
    if (!local_state.length)
        return -ENOKEY;
    // Request flags cannot establish AFU. The trusted event source is
    // consulted by fl_local_toggle before the first activation.
    struct fl_cert_meta meta = {.afu = 1, .local = 1, .length = len};
    memcpy(meta.body.der, der, len);
    return fl_local_toggle(&local_state, local_state.user,
                           remove ? FL_CERT_DEACTIVATE : FL_CERT_ACTIVATE, &meta);
}

int fl_volume_local_reset(void) {
    return fl_local_reset(&local_state);
}

static int release_verity_roots(void) {
    int rc = fl_volume_local_reset();
    if (!rc && oem_key)
        rc = update_root(&oem_key, NULL, 0);
    if (!rc && dev_key)
        rc = update_root(&dev_key, NULL, 0);
    return rc;
}
