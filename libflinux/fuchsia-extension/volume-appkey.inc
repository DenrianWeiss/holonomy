// SPDX-License-Identifier: GPL-2.0-only
// Serialized by appkey_mu across the volume worker and control thread.
// Keep only the kernel identifier after ADD. No request can select a raw
// Linux key by serial number.
struct volume_appkey {
    uint64_t publisher;
    uint32_t user, owner;
    uint8_t id[8], identifier[16];
    char component[256];
    uint64_t objects[3];
};
static struct volume_appkey volume_keys[4096];
static pthread_mutex_t appkey_mu = PTHREAD_MUTEX_INITIALIZER;

static struct volume_appkey *app_lookup(uint64_t publisher, uint32_t user, const uint8_t id[8]) {
    for (size_t i = 0; i < 4096; ++i)
        if (volume_keys[i].publisher == publisher && volume_keys[i].user == user &&
            !memcmp(volume_keys[i].id, id, 8))
            return &volume_keys[i];
    return NULL;
}

static int app_release(struct volume_appkey *key) {
    struct fl_crypt_remove rm = {.spec.type = 2};
    memcpy(rm.spec.selector, key->identifier, 16);
    fl_crypt_clear(key, sizeof *key);
    struct fl_crypt_packet packet = {0};
    memcpy(packet.bytes, &rm, sizeof rm);
    int rc = volume_crypt(FL_FSCRYPT_REMOVE, 0, &packet, sizeof packet);
    memcpy(&rm, packet.bytes, sizeof rm);
    return !rc && rm.flags ? -EBUSY : rc;
}

static int app_register_locked(unsigned cmd, struct fl_crypt_packet *packet) {
    struct fl_app_claim claim;
    memcpy(&claim, packet->bytes, sizeof claim);
    fl_crypt_clear(packet, sizeof *packet);
    static const uint8_t empty[8];
    int rc = -EINVAL;
    if (claim.publisher <= 1 || claim.reserved)
        goto done;
    if (cmd == FL_CRYPT_CLOSE) {
        rc = 0;
        for (size_t i = 0; i < 4096; ++i) {
            if (volume_keys[i].publisher != claim.publisher)
                continue;
            int result = app_release(&volume_keys[i]);
            if (result && !rc)
                rc = result;
        }
        goto done;
    }
    if (claim.user > INT32_MAX || !memcmp(claim.id, empty, 8))
        goto done;
    struct volume_appkey *key = app_lookup(claim.publisher, claim.user, claim.id);
    if (cmd == FL_CRYPT_UNLINK) {
        rc = -ENOKEY;
        if (!key)
            goto done;
        rc = app_release(key);
        goto done;
    }
    if (key) {
        rc = -EEXIST;
        goto done;
    }
    key = app_lookup(0, 0, empty);
    if (!key) {
        rc = -ENOSPC;
        goto done;
    }
    struct fl_crypt_add add = {.spec.type = 2, .raw_size = 64};
    memcpy(packet->bytes, &add, sizeof add);
    memcpy(packet->bytes + sizeof add, claim.raw, sizeof claim.raw);
    rc = volume_crypt(FL_FSCRYPT_ADD, 0, packet, sizeof *packet);
    if (!rc) {
        memcpy(&add, packet->bytes, sizeof add);
        key->publisher = claim.publisher;
        key->user = claim.user;
        memcpy(key->id, claim.id, 8);
        memcpy(key->identifier, add.spec.selector, 16);
    }
done:
    fl_crypt_clear(&claim, sizeof claim);
    fl_crypt_clear(packet, sizeof *packet);
    return rc;
}

static int app_register(unsigned cmd, struct fl_crypt_packet *packet) {
    pthread_mutex_lock(&appkey_mu);
    int rc = app_register_locked(cmd, packet);
    pthread_mutex_unlock(&appkey_mu);
    return rc;
}

// Verify an active native claim before assigning an empty, labeled inode.
// The first authorized installer binds one component and owner. A group
// cannot reuse a base/database claim, nor can another inode replace it.
static int app_policy_locked(struct kernel_path *object, uint64_t inode, const struct fl_app_policy *p) {
    if (p->publisher <= 1 || !p->kind || p->kind > 3 || !p->component[0] ||
        p->component[255] || strchr(p->component, '/') || !p->label[0] || p->label[255])
        return -EINVAL;
    struct volume_appkey *key = app_lookup(p->publisher, p->user, p->id);
    if (!key)
        return -ENOKEY;
    if (key->component[0] && (key->owner != p->owner || strcmp(key->component, p->component) ||
        !!key->objects[2] != (p->kind == 3)))
        return -EACCES;
    uint64_t *bound = &key->objects[p->kind - 1];
    if (p->verify_only && (!*bound || p->verify_only != 1))
        return -ESTALE;
    if (*bound && *bound != inode)
        return -ESTALE;
    long rc = inspect_directory(object, p->label, strlen(p->label) + 1);
    if (rc && rc != -EEXIST)
        return rc;
    if (rc == -EEXIST && !*bound)
        return -EEXIST;
    if (!rc && *bound)
        return -ESTALE;
    struct fl_crypt_status status = {.spec.type = 2};
    memcpy(status.spec.selector, key->identifier, 16);
    struct fl_crypt_packet packet = {0};
    memcpy(packet.bytes, &status, sizeof status);
    rc = volume_crypt(FL_FSCRYPT_STATUS, 0, &packet, sizeof packet);
    if (rc)
        return rc;
    memcpy(&status, packet.bytes, sizeof status);
    if (status.status != 2 || !(status.flags & 1) || status.users != 1)
        return -ENOKEY;
    void *dir = fs.file_open_root(object, ".", 0100000, 0);
    rc = file_error(dir);
    if (rc)
        return rc;
    uint8_t policy[24] = {2, 1, 4, 3}; // v2, AES-256-XTS, AES-256-CTS, PAD_32
    memcpy(policy + 8, key->identifier, 16);
    struct { uint64_t size; uint8_t bytes[24]; } actual = {.size = 24};
    if (!*bound)
        rc = crypt_ops.set_policy(dir, policy);
    if (!rc)
        rc = fscrypt_read_policy(dir, &actual);
    fs.__fput_sync(dir);
    if (rc)
        return rc;
    if (actual.size != sizeof policy || memcmp(policy, actual.bytes, sizeof policy))
        return -EIO;
    if (p->verify_only)
        return 0;
    *bound = inode;
    key->owner = p->owner;
    strcpy(key->component, p->component);
    return 0;
}

static int app_policy(struct kernel_path *object, uint64_t inode, const struct fl_app_policy *p) {
    pthread_mutex_lock(&appkey_mu);
    int rc = app_policy_locked(object, inode, p);
    pthread_mutex_unlock(&appkey_mu);
    return rc;
}
