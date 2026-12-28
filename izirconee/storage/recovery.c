// SPDX-License-Identifier: GPL-2.0-only
#include "tee_store.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

enum { SIZE = 65536, PAYLOAD = 8193 };
static size_t limit = 4096;
static struct {
    uint8_t visible[SIZE], durable[SIZE];
    int step, before, after, read_error;
} disk;
static int read_block(void *ctx, uint64_t off, void *buf, size_t n) {
    assert(ctx == &disk && n && n <= limit && !(n % 512) && !(off % 512) && off <= SIZE - n);
    if (disk.read_error)
        return disk.read_error;
    memcpy(buf, disk.visible + off, n);
    return 0;
}
static int write_block(void *ctx, uint64_t off, const void *buf, size_t n) {
    assert(ctx == &disk && n && n <= limit && !(n % 512) && !(off % 512) && off <= SIZE - n);
    if (++disk.step == disk.before)
        return -EIO;
    memcpy(disk.visible + off, buf, n);
    return disk.step == disk.after ? -EIO : 0;
}
static int flush(void *ctx) {
    assert(ctx == &disk);
    if (++disk.step == disk.before)
        return -EIO;
    memcpy(disk.durable, disk.visible, SIZE);
    return disk.step == disk.after ? -EIO : 0;
}
static struct tee_block block = {&disk, SIZE, read_block, write_block, flush};
static const uint8_t master[32] = {23};
static uint8_t past[PAYLOAD], future[PAYLOAD], backup[SIZE];
static int put(struct tee_store *s, const uint8_t *value) {
    return tee_store_object_create(s, 2, "x", 1, value, PAYLOAD, 1);
}
static void verify(struct tee_store *s, const uint8_t *expect) {
    uint8_t out[PAYLOAD];
    size_t n = sizeof out;
    assert(!tee_store_object_load(s, 2, "x", 1, out, &n));
    assert(n == PAYLOAD && !memcmp(out, expect, n));
}
static void interrupt_commit(int before, int after, size_t chunk, int steps) {
    struct tee_store *s;
    memcpy(disk.visible, backup, SIZE);
    memcpy(disk.durable, backup, SIZE);
    limit = chunk;
    assert(!tee_store_open_with_limit(&block, master, &s, 0, limit));
    disk.step = 0;
    disk.before = before;
    disk.after = after;
    assert(put(s, future) == -EIO);
    assert(disk.step == before + after);
    if (disk.step >= steps - 1)
        assert(put(s, future) == -EACCES);
    else
        verify(s, past);
    tee_store_close(s);
    disk.before = disk.after = 0;
    limit = 4096;
    memcpy(disk.visible, disk.durable, SIZE);
    assert(!tee_store_reopen(&block, master, &s));
    verify(s, after == steps ? future : past);
    tee_store_close(s);
}
int main(void) {
    struct tee_store *s;
    assert(tee_store_reopen(&block, master, &s) == -ENOENT && !s);
    assert(tee_store_open_with_limit(&block, master, &s, 2, 512) == -EINVAL && !s);
    size_t invalid[] = {0, 1, 513, 4097, (1u << 20) + 512, SIZE_MAX};
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++)
        assert(tee_store_open_with_limit(&block, master, &s, 1, invalid[i]) == -EINVAL && !s);
    assert(!disk.step);
    disk.read_error = -ENOENT;
    assert(tee_store_open(&block, master, &s) == -ENOENT && !s && !disk.step);
    disk.read_error = 0;
    disk.visible[SIZE - 1] = 1;
    assert(tee_store_open(&block, master, &s) == -EBADMSG && !s && !disk.step);
    disk.visible[SIZE - 1] = 0;
    assert(!tee_store_open(&block, master, &s));
    memset(past, 'a', PAYLOAD);
    memset(future, 'b', PAYLOAD);
    assert(!put(s, past));
    memcpy(backup, disk.durable, SIZE);
    assert(!put(s, past) && !put(s, past));
    assert(memcmp(backup + 20, disk.visible + 20, 12));
    assert(memcmp(backup + 32768, disk.visible + 32768, PAYLOAD));
    tee_store_close(s);
    for (int i = 1; i <= 6; ++i) {
        interrupt_commit(i, 0, 4096, 6);
        interrupt_commit(0, i, 4096, 6);
    }
    for (int i = 1; i <= 4; ++i) {
        interrupt_commit(i, 0, 262144, 4);
        interrupt_commit(0, i, 262144, 4);
    }
    // Last successful flush committed the new value to bank zero.
    size_t positions[] = {0, 8, 12, 16, 20, 42, 511, 512, 512 + PAYLOAD, 512 + 8703};
    disk.step = 0;
    for (size_t i = 0; i < sizeof positions / sizeof positions[0]; i++) {
        disk.visible[positions[i]] ^= 1;
        assert(tee_store_open(&block, master, &s) == -EBADMSG && !s && !disk.step);
        disk.visible[positions[i]] ^= 1;
    }
    assert(!tee_store_reopen(&block, master, &s));
    static const uint8_t huge[SIZE];
    assert(tee_store_object_create(s, 2, "x", 1, huge, SIZE, 1) == -ENOSPC);
    verify(s, future);
    struct tee_store_id id = {1, 0, 1};
    uint8_t out[64], first[64];
    assert(!tee_store_fbex_create(s, &id, first));
    assert(!tee_store_fbex_create(s, &id, out) && !memcmp(out, first, 64));
    assert(!tee_store_fbex_lock(s, 0) && !tee_store_fbex_lock(s, 0));
    assert(tee_store_fbex_create(s, &id, out) == -EACCES && !memcmp(out, huge, 64));
    assert(tee_store_destroy(s, &id) == -EACCES);
    id.single_id = UINT32_MAX;
    assert(tee_store_fbex_create(s, &id, out) == -EACCES);
    id.single_id = 1;
    assert(!tee_store_fbex_create(s, &id, out));
    for (unsigned i = 1; i < 128; i++)
        assert(!tee_store_fbex_lock(s, i));
    assert(tee_store_fbex_lock(s, 128) == -ENOSPC && put(s, past) == -EACCES);
    tee_store_close(s);
    assert(!tee_store_reopen(&block, master, &s));
    id.single_id = 0;
    assert(!tee_store_fbex_create(s, &id, out) && !memcmp(first, out, 64));
    verify(s, future);
    tee_store_close(s);
    // Keep data on both sides of the changing record, including FBEX.
    limit = 16384;
    assert(!tee_store_open_with_limit(&block, master, &s, 0, limit));
    assert(!tee_store_object_create(s, 3, "mid", 3, NULL, 0, 0));
    assert(!tee_store_object_create(s, 4, "end", 3, past, 73, 0));
    size_t lengths[] = {3, PAYLOAD, 4096, 4095, 0, PAYLOAD, 11};
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; ++i) {
        size_t n = lengths[i];
        assert(!tee_store_object_create(s, 3, "mid", 3, future, n, 1));
        uint8_t data[PAYLOAD];
        size_t got = sizeof data;
        assert(!tee_store_object_load(s, 3, "mid", 3, data, &got));
        assert(got == n && !memcmp(data, future, n));
        verify(s, future);
        got = sizeof data;
        assert(!tee_store_object_load(s, 4, "end", 3, data, &got));
        assert(got == 73 && !memcmp(data, past, got));
        assert(!tee_store_load(s, &id, out) && !memcmp(out, first, 64));
    }
    assert(!tee_store_object_destroy(s, 3, "mid", 3));
    tee_store_close(s);
    limit = 512;
    assert(!tee_store_open_with_limit(&block, master, &s, 0, limit));
    verify(s, future);
    size_t got = 0;
    assert(tee_store_object_load(s, 4, "end", 3, NULL, &got) == -ENOSPC && got == 73);
    assert(tee_store_object_load(s, 3, "mid", 3, NULL, &got) == -EINVAL);
    got = 0;
    assert(tee_store_object_load(s, 3, "mid", 3, NULL, &got) == -ENOENT);
    tee_store_close(s);
    puts("PASS 20 interruption points, 10 corruption checks, blank media, capacity and FBEX locks");
    puts("PASS mixed 512/4096/16384/262144 limits, middle record growth, shrink and deletion");
}
