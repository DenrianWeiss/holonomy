// SPDX-License-Identifier: GPL-2.0-only
// Compile the same workload against libflinux's host tee-store and the
// izirconee backend. Keep logs free of master keys, IDs and object contents.
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <tee_store.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef BASELINE
static char medium[] = "/tmp/iz-legacy.XXXXXX";
static void setup(void) {
    assert(mkdtemp(medium));
}
static void teardown(void) {
    int d = open(medium, O_RDONLY | O_DIRECTORY);
    assert(d >= 0 && !unlinkat(d, "store.bin", 0) && !unlinkat(d, "objects.bin", 0));
    assert(!close(d) && !rmdir(medium));
}
#else
#ifdef BULK_IO
#define tee_store_open(b, k, out) tee_store_open_with_limit(b, k, out, 1, BULK_IO)
#define tee_store_reopen(b, k, out) tee_store_open_with_limit(b, k, out, 0, BULK_IO)
#else
#define BULK_IO 4096
#endif
static int fd;
static uint64_t reads, writes, flushes;
static int disk_read(void *ctx, uint64_t off, void *buf, size_t n) {
    assert(!(off % 512) && !(n % 512) && n && n <= BULK_IO);
    reads++;
    return pread(*(int *)ctx, buf, n, off) == (ssize_t)n ? 0 : -EIO;
}
static int disk_write(void *ctx, uint64_t off, const void *buf, size_t n) {
    assert(!(off % 512) && !(n % 512) && n && n <= BULK_IO);
    writes++;
    return pwrite(*(int *)ctx, buf, n, off) == (ssize_t)n ? 0 : -EIO;
}
static int disk_flush(void *ctx) {
    flushes++;
    return fsync(*(int *)ctx) ? -errno : 0;
}
static struct tee_block block = {&fd, 8u << 20, disk_read, disk_write, disk_flush};
static struct tee_block *medium = &block;
static void setup(void) {
    char template[] = "/tmp/iz-block.XXXXXX";
    fd = mkstemp(template);
    assert(fd >= 0 && !unlink(template) && !ftruncate(fd, block.bytes));
}
static void teardown(void) { assert(!close(fd)); }
#endif

static int zero(const uint8_t *buf, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++)
        acc |= buf[i];
    return !acc;
}
struct worker {
    struct tee_store *s;
    struct tee_store_id id;
    uint8_t key[64];
    int status;
};
static void *contend(void *arg) {
    struct worker *w = arg;
    w->status = tee_store_generate_load(w->s, &w->id, w->key);
    return NULL;
}

static uint64_t now(void) {
    struct timespec t;
    assert(!clock_gettime(CLOCK_MONOTONIC, &t));
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}
static int compare(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}
static void bench(struct tee_store *s, size_t n) {
    enum { COUNT = 101 };
    uint64_t write_ns[COUNT], read_ns[COUNT];
    uint8_t *data = malloc(n), *out = malloc(n);
    assert(data && out && RAND_bytes(data, n) == 1);
    for (int i = -2; i < COUNT; i++) {
        data[0]++;
#ifndef BASELINE
        reads = writes = flushes = 0;
#endif
        uint64_t start = now();
        assert(!tee_store_object_create(s, 1, "test", 4, data, n, 1));
        uint64_t committed = now();
        size_t got = n;
        assert(!tee_store_object_load(s, 1, "test", 4, out, &got));
        uint64_t done = now();
#ifndef BASELINE
        // Each full replacement and load read the same header and bank.
        // Only the replacement writes and issues two barriers.
        if (i == 0)
            printf("transfer_limit=%d replacement_read=%llu write=%llu flush=%llu\n",
                   BULK_IO, (unsigned long long)(reads / 2),
                   (unsigned long long)writes, (unsigned long long)flushes);
        if (i >= 0)
            assert(reads == 2 * writes && writes > 1 && flushes == 2);
#endif
        assert(got == n && !memcmp(data, out, n));
        if (i >= 0) {
            write_ns[i] = committed - start;
            read_ns[i] = done - committed;
        }
    }
    qsort(write_ns, COUNT, sizeof *write_ns, compare);
    qsort(read_ns, COUNT, sizeof *read_ns, compare);
    printf("bytes=%zu samples=%d write_us_p50/p95/p99=%.1f/%.1f/%.1f read_us_p50/p95/p99=%.1f/%.1f/%.1f\n",
           n, COUNT, write_ns[50]/1e3, write_ns[95]/1e3, write_ns[99]/1e3,
           read_ns[50]/1e3, read_ns[95]/1e3, read_ns[99]/1e3);
    assert(!tee_store_object_destroy(s, 1, "test", 4));
    free(data);
    free(out);
}
int main(void) {
    setup();
    uint8_t key[32], wrong[32], first[64], out[8193];
    assert(RAND_bytes(key, sizeof key) == 1 && RAND_bytes(wrong, sizeof wrong) == 1);
    struct tee_store *s, *other;
    struct tee_store_id a = {1, 2, 3}, b = {1, 2, 4};
    assert(tee_store_open(medium, NULL, &s) == -EINVAL && !s);
    assert(tee_store_open(medium, (uint8_t[32]){0}, &s) == -EINVAL && !s);
    assert(tee_store_reopen(medium, key, &s) == -ENOENT && !s);
    assert(!tee_store_open(medium, key, &s));
    assert(tee_store_load(s, &a, out) == -ENOENT && zero(out, 64));
    assert(!tee_store_generate_load(s, &a, first) && !zero(first, 64));
    assert(tee_store_generate_load(s, &a, out) == -EEXIST && zero(out, 64));
    assert(!tee_store_generate(s, &b));
    assert(!tee_store_load(s, &b, out) && memcmp(first, out, 64));
    assert(!tee_store_lock(s) && !tee_store_lock(s));
    assert(tee_store_load(s, &a, out) == -EACCES && zero(out, 64));
    assert(tee_store_destroy(s, &a) == -EACCES && tee_store_generate(s, &b) == -EACCES);
    tee_store_close(s);
    assert(tee_store_open(medium, wrong, &s) == -EBADMSG && !s);
    assert(!tee_store_reopen(medium, key, &s));
    uint8_t id[] = {'a', 0, 'b'}, secret[8193];
    assert(RAND_bytes(secret, sizeof secret) == 1);
    assert(tee_store_object_create(s, 2, NULL, 0, secret, 1, 0) == -EINVAL);
    assert(tee_store_object_create(s, 2, id, sizeof id, NULL, 1, 0) == -EINVAL);
    assert(tee_store_object_create(s, 2, id, TEE_STORE_MAX_OBJECT_ID + 1, secret, 1, 0) == -EINVAL);
    assert(tee_store_object_create(s, 2, id, sizeof id, secret, TEE_STORE_MAX_OBJECT_DATA + 1, 0) == -EINVAL);
    assert(!tee_store_object_create(s, 2, id, sizeof id, secret, sizeof secret, 0));
    assert(tee_store_object_create(s, 2, id, sizeof id, secret, 1, 0) == -EEXIST);
    size_t size = 0;
    assert(tee_store_object_load(s, 2, id, sizeof id, NULL, &size) == -ENOSPC && size == sizeof secret);
    size = 16;
    memset(out, 0xaa, size);
    assert(tee_store_object_load(s, 2, id, sizeof id, out, &size) == -ENOSPC);
    assert(size == sizeof secret && zero(out, 16));
    assert(tee_store_object_load(s, 3, id, sizeof id, out, &size) == -ENOENT && !size);
    assert(!tee_store_object_create(s, 3, id, sizeof id, NULL, 0, 0));
    assert(!tee_store_object_load(s, 3, id, sizeof id, NULL, &size) && !size);
    assert(!tee_store_object_create(s, 2, id, sizeof id, secret, 4097, 1));
    assert(!tee_store_destroy(s, &b) && tee_store_destroy(s, &b) == -ENOENT);
    tee_store_close(s);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        assert(!tee_store_reopen(medium, key, &s));
        assert(!tee_store_load(s, &a, out) && !memcmp(first, out, 64));
        assert(tee_store_load(s, &b, out) == -ENOENT);
        size = sizeof out;
        assert(!tee_store_object_load(s, 2, id, sizeof id, out, &size));
        assert(size == 4097 && !memcmp(out, secret, size));
        tee_store_close(s);
        _exit(0);
    }
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!tee_store_reopen(medium, key, &s));
    assert(!tee_store_open(medium, key, &other));
    assert(!tee_store_object_destroy(s, 2, id, sizeof id));
    assert(tee_store_object_destroy(s, 2, id, sizeof id) == -ENOENT);
    assert(!tee_store_lock(other));
    size = sizeof out;
    assert(tee_store_object_load(other, 3, id, sizeof id, out, &size) == -EACCES && !size);
    assert(tee_store_object_destroy(other, 3, id, sizeof id) == -EACCES);
    assert(!tee_store_object_destroy(s, 3, id, sizeof id));
    tee_store_close(other);
    assert(!tee_store_reopen(medium, key, &other));
    pthread_t threads[12];
    struct worker workers[12];
    for (unsigned i = 0; i < 12; i++) {
        workers[i] = (struct worker){.s = i % 2 ? s : other, .id = {12, i < 6 ? 0 : i, 1}};
        assert(!pthread_create(&threads[i], NULL, contend, &workers[i]));
    }
    unsigned wins = 0;
    for (unsigned i = 0; i < 12; i++) {
        assert(!pthread_join(threads[i], NULL));
        struct worker *w = &workers[i];
        if (!w->status) {
            wins++;
            assert(!tee_store_load(s, &w->id, out) && !memcmp(w->key, out, 64));
        } else {
            assert(i < 6 && w->status == -EEXIST && zero(w->key, 64));
        }
    }
    assert(wins == 7);
    tee_store_close(other);
    OPENSSL_cleanse(workers, sizeof workers);
    puts("PASS FBEX+object operations, authenticated reopen in child, 12 concurrent requests/2 handles");
    bench(s, 4096);
    bench(s, 65536);
    bench(s, 1048576);
    tee_store_close(s);
    OPENSSL_cleanse(key, sizeof key);
    OPENSSL_cleanse(wrong, sizeof wrong);
    OPENSSL_cleanse(first, sizeof first);
    OPENSSL_cleanse(out, sizeof out);
    OPENSSL_cleanse(secret, sizeof secret);
    teardown();
}
