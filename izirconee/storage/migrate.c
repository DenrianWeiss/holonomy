// SPDX-License-Identifier: GPL-2.0-only
// Offline helper for user-owned test fixtures. Legacy format adapted from
// libflinux/tee-store/tee_store.c. Never linked into the guest.
#define _DARWIN_C_SOURCE
#define _GNU_SOURCE
#include "tee_store.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

int iz_import_verified(struct tee_store *, const uint8_t *, size_t, const uint8_t *, size_t);
enum { HEADER = 20, TAG = 16, EXTRA = HEADER + TAG };
struct secret {
    uint8_t *bytes;
    size_t size;
};
static void erase(struct secret *p) {
    if (p->bytes) {
        OPENSSL_cleanse(p->bytes, p->size);
        free(p->bytes);
    }
}
static int read_file(int dir, const char *path, size_t min, size_t max, struct secret *file) {
    int fd = openat(dir, path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return -errno;
    struct stat st;
    int rc = 0;
    if (fstat(fd, &st))
        rc = -errno;
    else if (st.st_uid != geteuid() || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
             (st.st_mode & 07777) != 0600)
        rc = -EACCES;
    else if (st.st_size < 0 || (uint64_t)st.st_size < min || (uint64_t)st.st_size > max)
        rc = -EBADMSG;
    else {
        file->size = st.st_size;
        file->bytes = malloc(file->size);
        if (!file->bytes)
            rc = -ENOMEM;
        for (size_t at = 0; !rc && at < file->size;) {
            ssize_t got = read(fd, file->bytes + at, file->size - at);
            if (got < 0 && errno == EINTR)
                continue;
            if (got <= 0)
                rc = -EIO;
            else
                at += got;
        }
    }
    close(fd);
    return rc;
}
static int key_file(const char *path, struct secret *key) {
    int rc = read_file(AT_FDCWD, path, 32, 32, key);
    if (!rc && !CRYPTO_memcmp(key->bytes, (uint8_t[32]){0}, 32))
        rc = -EINVAL;
    return rc;
}
static int authenticate(struct secret *file, const uint8_t *key, const char *magic) {
    uint8_t *header = file->bytes, *body = header + HEADER;
    int len = (int)(file->size - EXTRA);
    if (memcmp(header, magic, 8))
        return -EBADMSG;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return -ENOMEM;
    int n;
    uint8_t final[EVP_MAX_BLOCK_LENGTH];
    int ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, header + 8) == 1 &&
        EVP_DecryptUpdate(ctx, NULL, &n, header, HEADER) == 1 &&
        (!len || (EVP_DecryptUpdate(ctx, body, &n, body, len) == 1 && n == len)) &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG, body + len) == 1 &&
        EVP_DecryptFinal_ex(ctx, final, &n) == 1 && n == 0;
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(final, sizeof final);
    return ok ? 0 : -EBADMSG;
}
static int rd(void *ctx, uint64_t off, void *data, size_t n) {
    return pread(*(int *)ctx, data, n, off) == (ssize_t)n ? 0 : -EIO;
}
static int wr(void *ctx, uint64_t off, const void *data, size_t n) {
    return pwrite(*(int *)ctx, data, n, off) == (ssize_t)n ? 0 : -EIO;
}
static int sync_disk(void *ctx) {
    return fsync(*(int *)ctx) ? -errno : 0;
}
static int convert(const char *path, uint64_t bytes, const uint8_t *key,
                   const struct secret *rows, const struct secret *objects) {
    char *tmp = NULL;
    if (asprintf(&tmp, "%s.XXXXXX", path) < 0)
        return -ENOMEM;
    int fd = mkstemp(tmp);
    int rc = fd < 0 ? -errno : 0;
    if (fd >= 0) {
        struct tee_block b = {&fd, bytes, rd, wr, sync_disk};
        struct tee_store *s = NULL;
        if (fchmod(fd, 0600) || ftruncate(fd, bytes))
            rc = -errno;
        if (!rc)
            rc = tee_store_open(&b, key, &s);
        if (!rc)
            rc = iz_import_verified(s, rows->bytes + HEADER, rows->size - EXTRA,
                                    objects->bytes ? objects->bytes + HEADER : NULL,
                                    objects->bytes ? objects->size - EXTRA : 0);
        tee_store_close(s);
        if (close(fd) && !rc)
            rc = -errno;
        // Publish by hard link only after validating the encrypted image.
        if (!rc && link(tmp, path))
            rc = -errno;
        if (unlink(tmp) && !rc)
            rc = -errno;
    }
    free(tmp);
    return rc;
}
int main(int argc, char **argv) {
    if ((argc != 6 && argc != 7) || strcmp(argv[1], "--test-volume")) {
        fprintf(stderr, "usage: migrate --test-volume LEGACY_DIR KEY_FILE NEW_IMAGE BYTES [NEW_KEY_FILE]\n");
        return 2;
    }
    char *end;
    errno = 0;
    unsigned long long bytes = strtoull(argv[5], &end, 10);
    if (errno || *end || bytes > INT64_MAX || bytes < 1536 || bytes % 512)
        return 2;
    struct secret key = {0}, next = {0}, rows = {0}, objects = {0};
    int dir = open(argv[2], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    int rc = 0;
    if (dir < 0 || fstat(dir, &st))
        rc = -errno;
    else if (st.st_uid != geteuid() || (st.st_mode & 07777) != 0700)
        rc = -EACCES;
    else if (flock(dir, LOCK_EX | LOCK_NB))
        rc = -errno;
    if (!rc)
        rc = key_file(argv[3], &key);
    if (!rc && argc == 7)
        rc = key_file(argv[6], &next);
    if (!rc)
        rc = read_file(dir, "store.bin", EXTRA, INT_MAX, &rows);
    if (!rc)
        rc = authenticate(&rows, key.bytes, "FLFBEX\0\1");
    if (!rc) {
        rc = read_file(dir, "objects.bin", EXTRA, (64u << 20) + EXTRA, &objects);
        if (rc == -ENOENT)
            rc = 0; // Legacy store creates objects.bin lazily.
        else if (!rc)
            rc = authenticate(&objects, key.bytes, "FLTOBJ\0\1");
    }
    if (!rc)
        rc = convert(argv[4], bytes, next.bytes ? next.bytes : key.bytes, &rows, &objects);
    if (dir >= 0)
        close(dir);
    erase(&objects);
    erase(&rows);
    erase(&next);
    erase(&key);
    if (rc)
        fprintf(stderr, "migration failed (%s)\n", strerror(-rc));
    else
        puts("PASS authenticated test volume migration and readback");
    return rc != 0;
}
