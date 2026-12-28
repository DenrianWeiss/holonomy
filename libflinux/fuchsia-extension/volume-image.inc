// SPDX-License-Identifier: GPL-2.0-only
// Check both generated images before modifying either block device.
struct volume_image {
    const unsigned char *data;
    size_t bytes;
    int packed;
};
static int volume_image_check(struct volume_image *v, unsigned blocks, int encrypted) {
    if (!v->data || v->bytes < 4096 || !blocks || blocks > FL_VOLUME_BLOCKS)
        return -EINVAL;
    v->packed = !memcmp(v->data, "FLRAM001", 8);
    if (v->packed) {
        v->bytes -= 8;
        v->data += 8;
        if (!v->bytes || v->bytes % 4104)
            return -EINVAL;
        uint64_t previous = 0;
        for (size_t i = 0; i < v->bytes; i += 4104) {
            uint64_t block;
            memcpy(&block, v->data + i, sizeof block);
            if (block >= blocks || (!i && block) || (i && block <= previous))
                return -EINVAL;
            previous = block;
        }
    } else if (v->bytes != (uint64_t)blocks * 4096) {
        return -EINVAL;
    }
    const unsigned char *sb = v->data + (v->packed ? 8 : 0) + 1024;
    uint32_t low, high, log_block, incompat;
    memcpy(&low, sb + 4, sizeof low);
    memcpy(&high, sb + 0x150, sizeof high);
    memcpy(&log_block, sb + 24, sizeof log_block);
    memcpy(&incompat, sb + 0x60, sizeof incompat);
    if (sb[56] != 0x53 || sb[57] != 0xef || low != blocks || high || log_block != 2)
        return -EINVAL;
    if (encrypted && !(incompat & 0x10000))
        return -EOPNOTSUPP;
    return 0;
}
