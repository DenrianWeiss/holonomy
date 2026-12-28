// SPDX-License-Identifier: GPL-2.0-only
// Only the private PID 1 channel reaches these operations. Keep all Linux
// filesystem calls on the same volume worker, including fsync and readback.
// The hub still checks the readback against its live source VMO before publish.
#ifndef FL_BATCH_IO
#define FL_BATCH_IO fl_volume_io
#endif
static long fl_store_small(uint64_t id, unsigned char *input, unsigned char *output, size_t len) {
    uint64_t available, stat[20];
    long rc = FL_BATCH_IO(27, 1, 0, &available, sizeof available);
    if (rc)
        return rc < 0 ? rc : -EIO;
    if (len > available)
        return -ENOSPC;
    rc = FL_BATCH_IO(1, id, 0, NULL, 0);
    if (rc)
        return rc < 0 ? rc : -EIO; // Never drop an object we didn't create.
    for (size_t pos = 0; pos < len;) {
        rc = FL_BATCH_IO(2, id, pos, input + pos, len - pos);
        if (rc <= 0 || (size_t)rc > len - pos) {
            if (!rc)
                rc = -EIO;
            goto fail;
        }
        pos += (size_t)rc;
    }
    rc = timed_store_sync(id, len, 1);
    if (!rc)
        rc = FL_BATCH_IO(5, id, 0, stat, sizeof stat);
    if (rc || stat[7] != len)
        goto fail;
    if (len) {
        rc = FL_BATCH_IO(3, id, 0, output, len);
        if (rc != (long)len)
            goto fail;
    }
    return (long)len;
fail:
    FL_BATCH_IO(6, id, 0, NULL, 0);
    return rc < 0 ? rc : -EIO;
}

// Both fields are freshly sampled. Do not cache them across verity operations.
static long fl_pin_metadata(uint64_t id, unsigned char *output) {
    struct fl_volume_pin_info info = {0};
    long rc = FL_BATCH_IO(FL_VOLUME_PIN_INFO, id, 0, &info, sizeof info);
    if (!rc)
        memcpy(output, &info, sizeof info);
    return rc;
}

// The signature/verity operation is never repeated. A metadata failure
// after a successful mutation asks the hub to refresh only the metadata.
static long fl_seal_and_sample(unsigned op, uint64_t id, void *data, size_t len,
                               unsigned char *output) {
    if (op != FL_VOLUME_ENABLE_PIN && op != FL_VOLUME_SIGN_PIN)
        return -EINVAL;
    long rc = FL_BATCH_IO(op == FL_VOLUME_SIGN_PIN ? 10 : 8, id, 0, data, len);
    if (rc)
        return rc;
    struct fl_volume_seal_result result = {0};
    rc = fl_pin_metadata(id, (unsigned char *)&result.info);
    result.metadata_status = (rc <= 0 && rc >= -4095) ? (int32_t)rc : -EIO;
    memcpy(output, &result, sizeof result);
    return 0;
}

typedef long (*fl_batch_src_read)(void *ctx, uint64_t off, void *dst, size_t len);
typedef long (*fl_batch_dst_write)(void *ctx, uint64_t off, const void *src, size_t len);

static long fl_batch_full_write(uint64_t id, uint64_t pos, const unsigned char *buf, size_t len) {
    for (size_t off = 0; off < len;) {
        long n = FL_BATCH_IO(2, id, pos + off, (void *)(buf + off), len - off);
        if (n <= 0 || (uint64_t)n > len - off)
            return n < 0 ? n : -EIO;
        off += (size_t)n;
    }
    return 0;
}

static long fl_batch_full_read(uint64_t id, uint64_t pos, unsigned char *buf, size_t len) {
    for (size_t off = 0; off < len;) {
        long n = FL_BATCH_IO(3, id, pos + off, buf + off, len - off);
        if (n <= 0 || (uint64_t)n > len - off)
            return n < 0 ? n : -EIO;
        off += (size_t)n;
    }
    return 0;
}

// A store stays on its worker through final fsync and full readback.
// A NULL callback selects a contiguous view of at least size bytes. Source
// views are read-only and cannot shrink. Destination views belong to a fresh,
// private VMO that is never returned on error. A NULL destination callback
// and context omit the cache, but still perform the complete comparison.
// Any failure after create succeeded unlinks `id` before returning. Never unlinks
// on create failure because that object was not created by this transaction.
static long fl_store_verified(uint64_t id, uint64_t size, char *label, size_t label_len,
                              unsigned char *scratch, unsigned char *check, size_t chunk,
                              fl_batch_src_read src_read, void *src_ctx,
                              fl_batch_dst_write dst_write, void *dst_ctx,
                              struct fl_volume_pin_info *info) {
    if (!id || size > INT64_MAX || !chunk || chunk > 1048576u || (!src_read && !src_ctx) ||
        !info || !scratch || !check ||
        (label_len && (!label || label_len < 2 || label_len > 256)))
        return -EINVAL;
    uint64_t available = 0, stat[20] = {0};
    long rc = FL_BATCH_IO(27, 1, 0, &available, sizeof available);
    if (rc)
        return rc < 0 ? rc : -EIO;
    if (size > available)
        return -ENOSPC;
    rc = FL_BATCH_IO(1, id, 0, NULL, 0);
    if (rc)
        return rc < 0 ? rc : -EIO; // Never drop an object we didn't create.
    for (uint64_t pos = 0; pos < size;) {
        size_t want = fl_volume_write_len(pos, size - pos, chunk);
        const unsigned char *input = scratch;
        if (src_read) {
            rc = src_read(src_ctx, pos, scratch, want);
            if (rc)
                goto fail;
        } else {
            input = (const unsigned char *)src_ctx + pos;
        }
        rc = fl_batch_full_write(id, pos, input, want);
        if (rc)
            goto fail;
        uint64_t next = pos + want;
        if (next < size && next % FL_VOLUME_DIRTY_WINDOW == 0) {
            rc = timed_store_sync(id, next, 0);
            if (rc)
                goto fail;
        }
        pos = next;
    }
    if (label_len) {
        // Op 33 (FL_VOLUME_FILE_SETLABEL), offset 1 = XATTR_CREATE.
        rc = FL_BATCH_IO(33, id, 1, label, label_len);
        if (rc)
            goto fail;
    }
    rc = timed_store_sync(id, size, 1);
    if (!rc)
        rc = FL_BATCH_IO(5, id, 0, stat, sizeof stat);
    if (!rc && stat[7] != size)
        rc = -EIO;
    if (rc)
        goto fail;
    for (uint64_t pos = 0; pos < size;) {
        uint64_t left = size - pos;
        size_t want = left < chunk ? (size_t)left : chunk;
        unsigned char *readback = !dst_write && dst_ctx ? (unsigned char *)dst_ctx + pos : scratch;
        rc = fl_batch_full_read(id, pos, readback, want);
        if (rc)
            goto fail;
        const unsigned char *input = check;
        if (src_read) {
            rc = src_read(src_ctx, pos, check, want);
            if (rc)
                goto fail;
        } else {
            input = (const unsigned char *)src_ctx + pos;
        }
        if (memcmp(readback, input, want)) {
            rc = -EIO;
            goto fail;
        }
        if (dst_write) {
            long wrc = dst_write(dst_ctx, pos, readback, want);
            if (wrc) {
                rc = wrc < 0 ? wrc : -EIO;
                goto fail;
            }
        }
        pos += want;
    }
    info->flags = 0;
    info->reserved = 0;
    memcpy(info->stat, stat, sizeof stat);
    rc = FL_BATCH_IO(9, id, 0, &info->flags, sizeof info->flags);
    if (rc)
        goto fail;
    return 0;
fail:
    FL_BATCH_IO(6, id, 0, NULL, 0);
    return rc < 0 ? rc : -EIO;
}

// Fills a caller-owned VMO (through dst_write) with `size` bytes from an
// immutable published object and returns freshly sampled pin metadata.
// Pure read of an existing object: failures never unlink `id`.
static long fl_read_pin_verified(uint64_t id, uint64_t size, unsigned char *scratch, size_t chunk,
                                 fl_batch_dst_write dst_write, void *dst_ctx,
                                 struct fl_volume_pin_info *info) {
    if (!id || size > INT64_MAX || !chunk || chunk > 1048576u || !dst_write || !info)
        return -EINVAL;
    for (uint64_t pos = 0; pos < size;) {
        uint64_t left = size - pos;
        size_t want = left < chunk ? (size_t)left : chunk;
        long rc = fl_batch_full_read(id, pos, scratch, want);
        if (rc)
            return rc;
        long wrc = dst_write(dst_ctx, pos, scratch, want);
        if (wrc)
            return wrc < 0 ? wrc : -EIO;
        pos += want;
    }
    long rc = fl_pin_metadata(id, (unsigned char *)info);
    if (rc)
        return rc < 0 ? rc : -EIO;
    return info->stat[7] == size ? 0 : -EIO;
}
