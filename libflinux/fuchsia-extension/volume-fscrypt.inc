// SPDX-License-Identifier: GPL-2.0-only
// Native liblinux ioctl handlers on the disposable probe mount only. The
// Exercise the same key operations as storage_daemon with synthetic data.
#if !defined(FL_EXT4_PROBE) || defined(FL_CORE_LAUNCH)
#error "fscrypt probe requires the isolated ext4 test"
#endif

// Huawei Linux 6.6 include/uapi/linux/fscrypt.h, native arm64 layout.
// key_spec.u is a 32-byte union. v2 uses the first 16 bytes.
struct probe_key_spec {
    uint32_t type, reserved;
    unsigned char id[16], tail[16];
};
struct probe_key_add {
    struct probe_key_spec spec;
    uint32_t raw_size, key_id, reserved[8];
    unsigned char raw[64];
};
struct probe_key_remove {
    struct probe_key_spec spec;
    uint32_t flags, reserved[5];
};
struct probe_key_status {
    struct probe_key_spec spec;
    uint32_t reserved[6], status, flags, users, out_reserved[13];
};
struct probe_policy {
    uint8_t version, contents, names, flags, reserved[4], id[16];
};
struct probe_get_policy {
    uint64_t size;
    struct probe_policy policy;
};
_Static_assert(sizeof(struct probe_key_spec) == 40 && offsetof(struct probe_key_add, raw) == 80 &&
               sizeof(struct probe_key_remove) == 64 && sizeof(struct probe_key_status) == 128 &&
               offsetof(struct probe_key_status, status) == 64 && sizeof(struct probe_policy) == 24 &&
               sizeof(struct probe_get_policy) == 32, "fscrypt v2 ABI");

struct probe_crypt {
    int (*fscrypt_ioctl_set_policy)(void *, const void *);
    int (*fscrypt_ioctl_get_policy_ex)(void *, void *);
    struct kernel_path root;
    struct probe_key_spec spec;
    int added;
};

static int probe_command(unsigned cmd, void *arg, size_t n) {
    struct fl_crypt_packet packet = {0};
    if (n > sizeof packet)
        return -EINVAL;
    memcpy(packet.bytes, arg, n);
    int rc = fl_volume_io(FL_VOLUME_CRYPT, cmd, 0, &packet, sizeof packet);
    if (!rc)
        memcpy(arg, packet.bytes, fl_crypt_response_size(cmd));
    fl_crypt_clear(&packet, sizeof packet);
    return rc;
}

static int probe_status(struct probe_crypt *c, int present) {
    struct probe_key_status status = {.spec = c->spec};
    int rc = probe_command(FL_FSCRYPT_STATUS, &status, sizeof status);
    if (rc)
        return rc;
    // Require our claim and no other user on this private test filesystem.
    if (present)
        return status.status == 2 && (status.flags & 1) && status.users == 1 ? 0 : -ENOKEY;
    return status.status == 1 && !status.flags && !status.users ? 0 : -EBUSY;
}

static int probe_remove(struct probe_crypt *c) {
    struct probe_key_remove arg = {.spec = c->spec};
    int rc = probe_command(FL_FSCRYPT_REMOVE, &arg, sizeof arg);
    if (rc)
        return rc;
    c->added = 0;
    // FILES_BUSY and OTHER_USERS both invalidate a lock assertion.
    return arg.flags ? -EBUSY : 0;
}

// Exercise the same native directory and security label path as the hub.
// No test-only pathname or direct mkdir on the policy target.
#ifndef FL_FSCRYPT_RESTART
static int probe_app_claim(unsigned kind) {
    struct fl_app_claim claim = {.publisher = 42, .user = 100, .id = {7}};
    struct fl_app_policy p = {.publisher = 42, .user = 100, .owner = 200, .kind = 1,
        .id = {7}, .label = "u:object_r:data_app_el1_file:s0", .component = "synthetic"};
    const uint64_t object = kind == 3 ? 3 : 2;
    p.kind = kind;
    int rc = fl_volume_io(30, object, 0, p.label, strlen(p.label) + 1);
    if (rc)
        return rc;
#define APPLY_APP() fl_volume_io(FL_VOLUME_APP_POLICY, object, 0, &p, sizeof p)
    if (APPLY_APP() != -ENOKEY)
        return -EIO;
    zx_cprng_draw(claim.raw, sizeof claim.raw);
    rc = probe_command(FL_CRYPT_LINK, &claim, sizeof claim);
    fl_crypt_clear(claim.raw, sizeof claim.raw);
    if (rc)
        return rc;
    ++p.publisher;
    if (APPLY_APP() != -ENOKEY)
        return -EIO;
    --p.publisher;
    ++p.user;
    if (APPLY_APP() != -ENOKEY)
        return -EIO;
    --p.user;
    p.verify_only = 1;
    if (APPLY_APP() != -ESTALE)
        return -EIO;
    p.verify_only = 0;
    rc = APPLY_APP();
    if (!rc)
        rc = APPLY_APP();
    p.verify_only = 1;
    if (!rc)
        rc = APPLY_APP();
    if (rc)
        return rc;
    p.component[0] = 'X';
    if (APPLY_APP() != -EACCES)
        return -EIO;
    p.component[0] = 's';
    if (kind == 3 && fl_volume_io(FL_VOLUME_APP_POLICY, 2, 0, &p, sizeof p) != -ESTALE)
        return -EIO;
    p.label[0] = 'X';
    if (APPLY_APP() != -ESTALE)
        return -EIO;
    p.label[0] = 'u';
    ++p.owner;
    if (APPLY_APP() != -EACCES)
        return -EIO;
    --p.owner;
    p.kind = kind == 3 ? 1 : 3;
    if (APPLY_APP() != -EACCES)
        return -EIO;
    p.kind = kind;
    p.verify_only = 0;
    if (APPLY_APP())
        return -EIO;
    rc = probe_command(FL_CRYPT_UNLINK, &claim, sizeof claim);
    if (rc)
        return rc;
    if (APPLY_APP() != -ENOKEY)
        return -EIO;
    zx_cprng_draw(claim.raw, sizeof claim.raw);
    rc = probe_command(FL_CRYPT_LINK, &claim, sizeof claim);
    fl_crypt_clear(claim.raw, sizeof claim.raw);
    if (rc || APPLY_APP() != -EEXIST)
        return -EIO;
    ++claim.publisher;
    if (probe_command(FL_CRYPT_CLOSE, &claim, sizeof claim) || APPLY_APP() != -EEXIST)
        return -EIO;
    --claim.publisher;
    if (probe_command(FL_CRYPT_CLOSE, &claim, sizeof claim))
        return -EIO;
    return APPLY_APP() == -ENOKEY ? 0 : -EIO;
#undef APPLY_APP
}
#endif
#define PROBE_DIR "d0000000000000001"
static int probe_directory(int create) {
    char label[] = "u:object_r:data_app_el1_file:s0", actual[FL_VOLUME_LABEL_MAX];
    if (create) {
        long rc = fl_volume_io(30, 1, 0, label, sizeof label);
        if (rc)
            return rc;
    }
    long n = fl_volume_io(32, 1, 0, actual, sizeof actual);
    if (n < 0)
        return n;
    if ((size_t)n != sizeof label || memcmp(actual, label, sizeof label))
        return -EIO;
    long rc = fl_volume_io(FL_VOLUME_DIRECTORY_INSPECT, 1, 0, label, sizeof label);
    if (rc != (create ? 0 : -EEXIST))
        return rc ? rc : -EIO;
    label[0] = 'x';
    return fl_volume_io(FL_VOLUME_DIRECTORY_INSPECT, 1, 0, label, sizeof label) == -ESTALE ? 0 : -EIO;
}

static int probe_policy_check(struct probe_crypt *c, int install) {
    // FSCRYPT_POLICY_V2, AES-256-XTS, AES-256-CTS, PAD_32.
    struct probe_policy policy = {.version = 2, .contents = 1, .names = 4, .flags = 3};
    memcpy(policy.id, c->spec.id, sizeof policy.id);
    void *dir = fs.file_open_root(&c->root, PROBE_DIR, 0100000, 0);
    int rc = file_error(dir);
    if (rc)
        return rc;
    if (install) {
        rc = c->fscrypt_ioctl_set_policy(dir, &policy);
        report("fscrypt-set", rc);
    }
    if (!rc) {
        struct probe_get_policy check = {.size = sizeof check.policy};
        rc = c->fscrypt_ioctl_get_policy_ex(dir, &check);
#ifdef FL_FSCRYPT_RESTART
        // On the second boot, obtain the persisted public identifier before
        // adding any key. The later add must independently produce this ID.
        if (!rc && !install && !c->spec.type) {
            c->spec.type = 2;
            memcpy(c->spec.id, check.policy.id, sizeof c->spec.id);
            memcpy(policy.id, check.policy.id, sizeof policy.id);
        }
#endif
        if (!rc && (check.size != sizeof policy || memcmp(&check.policy, &policy, sizeof policy)))
            rc = -EIO;
        report("fscrypt-get", rc);
    }
    fs.__fput_sync(dir);
    return rc;
}

static int probe_crypt_io(struct probe_crypt *c, int create, int locked) {
    static const unsigned char sample[] = "liblinux ext4 disposable fscrypt round trip";
    unsigned char readback[sizeof sample + 1] = {0};
    // ARM64 O_NOFOLLOW, O_CREAT | O_EXCL | O_WRONLY. Use a distinct name
    // for the locked create so EEXIST cannot hide missing key enforcement.
    void *file = fs.file_open_root(&c->root, locked && create ? PROBE_DIR "/new" : PROBE_DIR "/item",
                                  0100000 | (create ? 0xc1 : 0), create ? 0600 : 0);
    int rc = file_error(file);
    if (locked) {
        if (!rc) {
            fs.__fput_sync(file);
            return -EIO;
        }
        // With no key, plaintext names can be invisible during lookup.
        return rc == -ENOKEY || (!create && rc == -ENOENT) ? 0 : rc;
    }
    if (rc)
        return rc;
    int64_t pos = 0;
    long n = create ? fs.kernel_write(file, sample, sizeof sample, &pos) :
                      fs.kernel_read(file, readback, sizeof readback, &pos);
    if (n != sizeof sample)
        rc = n < 0 ? (int)n : -EIO;
    else if (create)
        rc = fs.vfs_fsync(file, 0);
    else if (memcmp(sample, readback, sizeof sample))
        rc = -EIO;
    fs.__fput_sync(file);
    return rc;
}

#ifdef FL_FSCRYPT_RESTART
extern int fl_test_volume_key(uint8_t out[64], int restore, const uint8_t uuid[16]);
extern int fl_test_write_block(uint64_t block, const void *data);
extern int fl_test_sync(void);
static int save_ready;

// A write-only open must be denied even without O_CREAT. Check creation
// separately since no-key plaintext lookup may return ENOENT.
static int probe_deny_write(struct probe_crypt *c) {
    void *file = fs.file_open_root(&c->root, PROBE_DIR "/item", 0100000 | 1, 0);
    int rc = file_error(file);
    if (!rc) {
        fs.__fput_sync(file);
        return -EIO;
    }
    return rc == -ENOKEY || rc == -ENOENT ? 0 : rc;
}

// Only after a successful lock and clean unmount. Use the same native
// block-buffer interface as prepare(), retaining the reference across each
// synchronous write. Include zero blocks so no previous bytes survive.
int fl_volume_fscrypt_save(void) {
    if (mounted || !save_ready)
        return -EBUSY;
    save_ready = 0;
    struct handle *disk = fs.bdev_open_by_dev((1U << 20) | 1, 1, NULL, NULL);
    int rc = file_error(disk);
    if (report("fscrypt-export-open", rc))
        return rc;
    rc = fs.set_blocksize(disk->bdev, 4096);
    for (uint64_t i = 0; !rc && i < FL_FSCRYPT_TEST_BLOCKS; ++i) {
        struct buffer *bh = fs.__bread_gfp(disk->bdev, i, 4096, 0);
        if (!bh) {
            rc = -EIO;
            break;
        }
        if (bh->block != i || bh->size != 4096 || !bh->data || bh->bdev != disk->bdev)
            rc = -EIO;
        else
            rc = fl_test_write_block(i, bh->data);
        fs.__brelse(bh);
    }
    fs.bdev_release(disk);
    if (report("fscrypt-export", rc))
        return rc;
    rc = fl_test_sync();
    report("fscrypt-export-sync", rc);
    return rc;
}

int fl_volume_fscrypt_restart(void *kernel, int *restore, const uint8_t uuid[16]) {
    save_ready = 0;
    if (!restore)
        return -EINVAL;
#else
int fl_volume_fscrypt_probe(void *kernel) {
#endif
    if (!mounted || !private_mounted || !kernel)
        return -ENODEV;
    struct probe_crypt c = {0};
#define CRYPT_API(name) do { \
    c.name = dlsym(kernel, #name); \
    if (!c.name) { report(#name, -ENOSYS); return -ENOSYS; } \
} while (0)
    CRYPT_API(fscrypt_ioctl_set_policy);
    CRYPT_API(fscrypt_ioctl_get_policy_ex);
#undef CRYPT_API
    int rc = fs.kern_path("/fl-private", 1, &c.root);
    if (report("fscrypt-root", rc))
        return rc;
    // Keep only an unencrypted root reference during removal. A reference
    // to the policy directory or file would pin the inode's encryption key.
    struct probe_key_add add = {.spec.type = 2, .raw_size = 64};
    struct probe_key_spec original = {0};
#define STEP(label, expr) do { rc = (expr); if (report("fscrypt-" label, rc)) goto out; } while (0)
#ifdef FL_FSCRYPT_RESTART
    // Only a missing directory permits enrollment. An unreadable or
    // inconsistent existing policy must never trigger generation.
    void *target = fs.file_open_root(&c.root, PROBE_DIR, 0100000, 0);
    rc = file_error(target);
    if (!rc)
        fs.__fput_sync(target);
    *restore = !rc;
    STEP("guest-phase", rc == -ENOENT ? 0 : rc);
    int first = *restore, end = first + 1;
    if (*restore) {
        STEP("initial-label", probe_directory(0));
        STEP("initial-policy", probe_policy_check(&c, 0));
        original = c.spec;
        STEP("initial-absent", probe_status(&c, 0));
        STEP("initial-deny-read", probe_crypt_io(&c, 0, 1));
        STEP("initial-deny-write", probe_deny_write(&c));
        STEP("initial-deny-create", probe_crypt_io(&c, 1, 1));

        // A populated keyring alone must not unlock the persisted policy.
        // Keep the original identifier separate. Track the temporary claim
        // in c so the common failure path also removes it on any failed step.
        struct probe_crypt persisted = c;
        struct probe_key_add other = {.spec.type = 2, .raw_size = 64};
        zx_cprng_draw(other.raw, sizeof other.raw);
        rc = probe_command(FL_FSCRYPT_ADD, &other, sizeof other);
        if (!rc) {
            c.spec = other.spec;
            c.added = 1;
        }
        for (size_t i = 0; i < sizeof other; ++i)
            ((volatile unsigned char *)&other)[i] = 0;
        if (report("fscrypt-wrong-add", rc))
            goto out;
        STEP("wrong-distinct-id", memcmp(original.id, c.spec.id, sizeof original.id) ? 0 : -EIO);
        STEP("wrong-present", probe_status(&c, 1));
        STEP("wrong-policy", probe_policy_check(&persisted, 0));
        STEP("wrong-original-absent", probe_status(&persisted, 0));
        STEP("wrong-deny-read", probe_crypt_io(&persisted, 0, 1));
        STEP("wrong-deny-write", probe_deny_write(&persisted));
        STEP("wrong-deny-create", probe_crypt_io(&persisted, 1, 1));
        STEP("wrong-remove", probe_remove(&c));
        STEP("wrong-absent", probe_status(&c, 0));
        c = persisted;
    }
    STEP("test-key", fl_test_volume_key(add.raw, *restore, uuid));
    if (!*restore) {
        STEP("mkdir", probe_directory(1));
    }
#else
    int first = 0, end = 2;
    STEP("app-claim", probe_app_claim(1));
    STEP("group-claim", probe_app_claim(3));
    STEP("mkdir", probe_directory(1));
    zx_cprng_draw(add.raw, sizeof add.raw);
#endif
    for (int reload = first; reload < end; ++reload) {
        // The identifier is an ioctl output. Never supply the former id as
        // input when verifying a fresh add of the same synthetic material.
        add.spec = (struct probe_key_spec){.type = 2};
        STEP("add", probe_command(FL_FSCRYPT_ADD, &add, sizeof add));
        c.spec = add.spec;
        c.added = 1;
        if (reload)
            STEP("same-id", memcmp(original.id, c.spec.id, sizeof original.id) ? -EIO : 0);
        else
            original = c.spec;
        STEP("present", probe_status(&c, 1));
        STEP("policy", probe_policy_check(&c, !reload));
        if (!reload)
            STEP("write-sync", probe_crypt_io(&c, 1, 0));
        STEP("read-reopen", probe_crypt_io(&c, 0, 0));
        STEP("remove", probe_remove(&c));
        STEP("absent", probe_status(&c, 0));
        STEP("locked-directory", probe_directory(0));
        STEP("deny-read", probe_crypt_io(&c, 0, 1));
#ifdef FL_FSCRYPT_RESTART
        STEP("deny-write", probe_deny_write(&c));
#endif
        STEP("deny-create", probe_crypt_io(&c, 1, 1));
    }
out:
#undef STEP
    for (size_t i = 0; i < sizeof add; ++i)
        ((volatile unsigned char *)&add)[i] = 0;
    if (c.added)
        report("fscrypt-cleanup", probe_remove(&c));
    fs.path_put(&c.root);
#ifdef FL_FSCRYPT_RESTART
    save_ready = !rc && !*restore;
#endif
    return rc;
}
