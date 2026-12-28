// SPDX-License-Identifier: GPL-2.0-only
// Only a staged, locally issued FBEX key may acquire a native fscrypt claim.
// ext4, f2fs and fscrypt names share that claim until the last unlink.
static int fbex_descriptor(const char *name, uint8_t id[8]) {
    const char *sep = strchr(name, ':');
    if (!sep || (strncmp(name, "ext4:", 5) && strncmp(name, "f2fs:", 5) &&
                 strncmp(name, "fscrypt:", 8)) || strlen(++sep) != 16)
        return -EINVAL;
    unsigned any = 0;
    for (unsigned i = 0; i < 16; ++i) {
        unsigned c = sep[i];
        if (c >= '0' && c <= '9')
            c -= '0';
        else if ((c | 32) >= 'a' && (c | 32) <= 'f')
            c = (c | 32) - 'a' + 10;
        else
            return -EINVAL;
        any |= c;
        if (i & 1)
            id[i / 2] |= c;
        else
            id[i / 2] = c << 4;
    }
    return any ? 0 : -EINVAL;
}

static int fbex_claim(struct fl_fbex_secret *key, const char *name) {
    struct fl_app_claim claim = {.user = key->issue.single_id};
    int rc = fbex_descriptor(name, claim.id);
    if (rc)
        return rc;
    if (key->bound)
        return memcmp(key->descriptor, claim.id, 8) ? -EINVAL : 0;
    struct fl_crypt_packet packet = {0};
    memcpy(claim.raw, key->raw, sizeof claim.raw);
    memcpy(packet.bytes, &claim, sizeof claim);
    fl_crypt_clear(claim.raw, sizeof claim.raw);
    rc = hub_fscrypt(FL_CRYPT_LINK, &packet);
    fl_crypt_clear(&packet, sizeof packet);
    if (!rc) {
        memcpy(key->descriptor, claim.id, 8);
        key->bound = true;
    }
    return rc;
}

static int fbex_release(struct fl_fbex_secret *key) {
    struct fl_app_claim claim = {.user = key->issue.single_id};
    memcpy(claim.id, key->descriptor, 8);
    struct fl_crypt_packet packet = {0};
    memcpy(packet.bytes, &claim, sizeof claim);
    int rc = hub_fscrypt(FL_CRYPT_UNLINK, &packet);
    fl_crypt_clear(&packet, sizeof packet);
    return rc;
}
