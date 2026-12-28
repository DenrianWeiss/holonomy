// SPDX-License-Identifier: GPL-2.0-only
// Both programs only operate inside a new, private scratch directory.
#define _POSIX_C_SOURCE 200809L
#include <tee_store.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef BASELINE
static void save(const char *name, const uint8_t *data) {
    int fd = open(name, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0 && write(fd, data, 32) == 32 && !close(fd));
}
#else
static void load(const char *name, uint8_t *data) {
    int fd = open(name, O_RDONLY);
    assert(fd >= 0 && read(fd, data, 32) == 32 && !close(fd));
}
static int rd(void *ctx, uint64_t off, void *buf, size_t n) {
    return pread(*(int *)ctx, buf, n, off) == (ssize_t)n ? 0 : -EIO;
}
static int wr(void *ctx, uint64_t off, const void *data, size_t n) {
    (void)ctx; (void)off; (void)data; (void)n;
    return -EROFS;
}
static int flush(void *ctx) { (void)ctx; return -EROFS; }
#endif
int main(void) {
    struct tee_store *s;
    uint8_t key[32], next[32], fbex[64], digest[32];
    struct tee_store_id id = {321, 42, 1};
    const uint8_t oid[] = {1, 0, 255}, contents[] = "synthetic test";
#ifdef BASELINE
    assert(!mkdir("legacy", 0700));
    assert(RAND_bytes(key, 32) == 1 && RAND_bytes(next, 32) == 1);
    save("key", key);
    save("next", next);
    assert(!tee_store_open("legacy", key, &s));
    assert(!tee_store_generate_load(s, &id, fbex));
    assert(SHA256(fbex, sizeof fbex, digest));
    save("expected", digest);
    assert(!tee_store_object_create(s, 7, oid, sizeof oid, contents, sizeof contents, 0));
#else
    load("key", key);
    load("next", next);
    int fd = open("volume", O_RDONLY);
    assert(fd >= 0);
    struct tee_block b = {&fd, 65536, rd, wr, flush};
    assert(tee_store_reopen(&b, key, &s) == -EBADMSG);
    assert(!tee_store_reopen(&b, next, &s));
    assert(!tee_store_load(s, &id, fbex));
    assert(SHA256(fbex, sizeof fbex, digest));
    uint8_t expected[32], out[sizeof contents];
    load("expected", expected);
    assert(!memcmp(expected, digest, 32));
    size_t n = sizeof out;
    assert(!tee_store_object_load(s, 7, oid, sizeof oid, out, &n));
    assert(n == sizeof out && !memcmp(out, contents, n));
    assert(!close(fd));
#endif
    tee_store_close(s);
}
