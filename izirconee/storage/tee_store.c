// SPDX-License-Identifier: GPL-2.0-only
// Adapted from libflinux/tee-store/tee_store.c and tee-sim/store-server.c.
// The launcher assigns the service an exclusive block range. All local
// handles take the same lock during read, authenticate, update and commit.
#include "tee_store.h"
#include <errno.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

enum {
    SECTOR = 512, TRANSFER = 4096, TAG = 16, AAD = SECTOR - TAG,
    SLOT = 8, ROW_SIZE = 12, OBJECT_SIZE = 16, NONCE = 20, IV = 12,
    ID = 12, KEY = 64, ROW = ID + KEY,
    OBJECT_HEADER = 12, OBJECT_SNAPSHOT_LIMIT = 64u << 20
};
static const uint8_t magic[8] = {'I', 'Z', 'T', 'E', 'E', 'B', 0, 1};
static pthread_mutex_t transaction = PTHREAD_MUTEX_INITIALIZER;
struct tee_store {
    struct tee_block block;
    size_t max_transfer;
    uint8_t master[32];
    unsigned locked, count;
    uint32_t blocked[128];
};
struct snapshot {
    uint8_t *data;
    size_t rows, objects, allocated;
    unsigned slot;
};

static uint32_t object_u32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void object_put_u32(uint8_t *p, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i)
        p[i] = value >> (8 * i);
}

static void clear_snapshot(struct snapshot *v) {
    if (v->data) {
        OPENSSL_cleanse(v->data, v->allocated);
        free(v->data);
    }
    *v = (struct snapshot){0};
}

static size_t rounded(size_t n) {
    return (n + SECTOR - 1) / SECTOR * SECTOR;
}

static uint64_t bank_size(const struct tee_store *s) {
    return ((s->block.bytes - SECTOR) / (2 * SECTOR)) * SECTOR;
}

static int transfer(const struct tee_store *s, uint64_t off, uint8_t *buf, size_t len, int write) {
    const struct tee_block *b = &s->block;
    if (off > b->bytes || len > b->bytes - off)
        return -ERANGE;
    while (len) {
        size_t chunk = len > s->max_transfer ? s->max_transfer : len;
        int rc = write ? b->write(b->ctx, off, buf, chunk) : b->read(b->ctx, off, buf, chunk);
        if (rc)
            return rc < 0 ? rc : -EIO;
        off += chunk;
        buf += chunk;
        len -= chunk;
    }
    return 0;
}

// Authenticate the entire sector (except tag) and padded ciphertext.
// In-place decryption remains private until EVP_CipherFinal_ex succeeds.
static int cipher(const uint8_t master[32], uint8_t h[SECTOR], struct snapshot *v, int seal) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return -ENOMEM;
    int n = 0, rc = -EIO;
    int size = (int)v->allocated;
    uint8_t tail[EVP_MAX_BLOCK_LENGTH];
    if (EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, master, h + NONCE, seal) != 1 ||
        EVP_CipherUpdate(ctx, NULL, &n, h, AAD) != 1 ||
        (size && (EVP_CipherUpdate(ctx, v->data, &n, v->data, size) != 1 || n != size)) ||
        (!seal && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG, h + AAD) != 1))
        goto done;
    if (EVP_CipherFinal_ex(ctx, tail, &n) != 1) {
        rc = seal ? -EIO : -EBADMSG;
        goto done;
    }
    if (!n && (!seal || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG, h + AAD) == 1))
        rc = 0;
done:
    OPENSSL_cleanse(tail, sizeof tail);
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

// Sector zero selects the committed bank. Never guess a fallback bank
// after an authentication failure, even if a previous version exists.
static int read_snapshot(struct tee_store *s, struct snapshot *v, int *blank) {
    uint8_t h[SECTOR];
    int rc = transfer(s, 0, h, sizeof h, 0);
    if (rc)
        return rc;
    if (!memcmp(h, (uint8_t[SECTOR]){0}, SECTOR)) {
        if (blank)
            *blank = 1;
        return -ENOENT;
    }
    if (memcmp(h, magic, sizeof magic))
        return -EBADMSG;
    v->slot = object_u32(h + SLOT);
    v->rows = object_u32(h + ROW_SIZE);
    v->objects = object_u32(h + OBJECT_SIZE);
    if (v->slot > 1 || v->rows % ROW || v->objects > OBJECT_SNAPSHOT_LIMIT ||
        v->rows > INT_MAX - SECTOR - v->objects)
        return -EBADMSG;
    v->allocated = rounded(v->rows + v->objects);
    if (v->allocated > bank_size(s))
        return -EBADMSG;
    v->data = malloc(v->allocated ? v->allocated : 1);
    if (!v->data)
        return -ENOMEM;
    rc = transfer(s, SECTOR + bank_size(s) * v->slot, v->data, v->allocated, 0);
    if (!rc)
        rc = cipher(s->master, h, v, 0);
    if (rc)
        clear_snapshot(v);
    return rc;
}

// Copy-on-write: publish only after all data is durable. A lost final
// flush acknowledgement leaves an ambiguous commit. Lock that handle.
static int publish(struct tee_store *s, struct snapshot *v) {
    const size_t rowlen = v->rows, objlen = v->objects;

    uint8_t h[SECTOR] = {0};
    memcpy(h, magic, sizeof magic);
    object_put_u32(h + SLOT, v->slot);
    object_put_u32(h + ROW_SIZE, (uint32_t)rowlen);
    object_put_u32(h + OBJECT_SIZE, (uint32_t)objlen);
    if (RAND_bytes(h + NONCE, IV) != 1)
        return -EIO;
    int rc = cipher(s->master, h, v, 1);
    if (!rc && v->allocated) {
        rc = transfer(s, SECTOR + bank_size(s) * v->slot, v->data, v->allocated, 1);
        if (!rc)
            rc = s->block.flush(s->block.ctx);
    }
    if (!rc) {
        rc = transfer(s, 0, h, sizeof h, 1);
        if (!rc)
            rc = s->block.flush(s->block.ctx);
        if (rc) {
            s->locked = 1;
            OPENSSL_cleanse(s->master, sizeof s->master);
        }
    }
    return rc;
}

static int commit(struct tee_store *s, unsigned old_slot, const void *rows, size_t rowlen,
                  const void *objects, size_t objlen) {
    if (objlen > OBJECT_SNAPSHOT_LIMIT || rowlen > INT_MAX - SECTOR - objlen)
        return -ENOSPC;
    struct snapshot v = {.allocated = rounded(rowlen + objlen), .slot = 1 - old_slot};
    if (v.allocated > bank_size(s))
        return -ENOSPC;
    if (v.allocated) {
        v.data = calloc(1, v.allocated);
        if (!v.data)
            return -ENOMEM;
        if (rowlen)
            memcpy(v.data, rows, rowlen);
        if (objlen)
            memcpy(v.data + rowlen, objects, objlen);
    }
    v.rows = rowlen;
    v.objects = objlen;
    int rc = publish(s, &v);
    clear_snapshot(&v);
    return rc;
}

// Even an explicit provision must not take over an existing partition
// whose first sector was lost. Only scan on the first provisioning.
static int provision(struct tee_store *s) {
    // Scan even the final partial transfer. Ignore no data when the
    // header is zero; it may indicate a damaged rather than a new disk.
    size_t cap = s->max_transfer;
    if (cap > s->block.bytes - SECTOR)
        cap = s->block.bytes - SECTOR;
    uint8_t *buf = malloc(cap);
    if (!buf)
        return -ENOMEM;
    static const uint8_t zero[TRANSFER];
    int rc = 0;
    for (uint64_t off = SECTOR; !rc && off < s->block.bytes;) {
        uint64_t left = s->block.bytes - off;
        size_t n = left < cap ? (size_t)left : cap;
        rc = transfer(s, off, buf, n, 0);
        for (size_t i = 0; !rc && i < n; i += TRANSFER)
            if (memcmp(buf + i, zero, n - i < TRANSFER ? n - i : TRANSFER))
                rc = -EBADMSG;
        off += n;
    }
    OPENSSL_cleanse(buf, cap);
    free(buf);
    return rc ? rc : commit(s, 1, NULL, 0, NULL, 0);
}

int tee_store_open_with_limit(const struct tee_block *b, const uint8_t master[32],
                              struct tee_store **out, int init, size_t max_transfer) {
    if (!out)
        return -EINVAL;
    *out = NULL;
    if ((init != 0 && init != 1) || !max_transfer || max_transfer > (1u << 20) ||
        max_transfer % SECTOR || !b || !b->read || !b->write || !b->flush || b->bytes < 3 * SECTOR ||
        b->bytes % SECTOR || !master || !CRYPTO_memcmp(master, (uint8_t[32]){0}, 32))
        return -EINVAL;
    struct tee_store *s = calloc(1, sizeof *s);
    if (!s)
        return -ENOMEM;
    s->block = *b;
    s->max_transfer = max_transfer;
    memcpy(s->master, master, 32);
    struct snapshot v = {0};
    pthread_mutex_lock(&transaction);
    int blank = 0;
    int rc = read_snapshot(s, &v, &blank);
    if (blank && init)
        rc = provision(s);
    pthread_mutex_unlock(&transaction);
    clear_snapshot(&v);
    if (rc)
        tee_store_close(s);
    else
        *out = s;
    return rc;
}

int tee_store_open(const struct tee_block *b, const uint8_t master[32], struct tee_store **out) {
    return tee_store_open_with_limit(b, master, out, 1, TRANSFER);
}
int tee_store_reopen(const struct tee_block *b, const uint8_t master[32], struct tee_store **out) {
    return tee_store_open_with_limit(b, master, out, 0, TRANSFER);
}

static int blocked(const struct tee_store *s, uint32_t id) {
    for (unsigned i = 0; i < s->count; ++i)
        if (s->blocked[i] == id)
            return 1;
    return 0;
}

int tee_store_fbex_lock(struct tee_store *s, uint32_t single_id) {
    if (!s)
        return -EINVAL;
    pthread_mutex_lock(&transaction);
    int rc = s->locked ? -EACCES : 0;
    if (!rc && !blocked(s, single_id)) {
        if (s->count == sizeof s->blocked / sizeof s->blocked[0]) {
            s->locked = 1;
            OPENSSL_cleanse(s->master, sizeof s->master);
            rc = -ENOSPC;
        } else {
            s->blocked[s->count++] = single_id;
        }
    }
    pthread_mutex_unlock(&transaction);
    return rc;
}

enum action { GENERATE, LOAD, DESTROY, ENSURE };
static int transact(struct tee_store *s, const struct tee_store_id *id, uint8_t *out, enum action op) {
    if (out)
        OPENSSL_cleanse(out, KEY);
    if (!s || !id)
        return -EINVAL;
    pthread_mutex_lock(&transaction);
    struct snapshot v = {0};
    int rc = s->locked || blocked(s, id->single_id) ? -EACCES : read_snapshot(s, &v, NULL);
    if (!rc) {
        uint8_t encoded[ID];
        object_put_u32(encoded, id->double_id);
        object_put_u32(encoded + 4, id->single_id);
        object_put_u32(encoded + 8, id->status);
        size_t off = 0;
        while (off < v.rows && memcmp(v.data + off, encoded, ID))
            off += ROW;
        if (off == v.rows && (op == GENERATE || op == ENSURE)) {
            uint8_t *rows = malloc(v.rows + ROW);
            rc = -ENOMEM;
            if (rows) {
                memcpy(rows, v.data, v.rows);
                memcpy(rows + off, encoded, ID);
                rc = RAND_bytes(rows + off + ID, KEY) == 1 ?
                    commit(s, v.slot, rows, v.rows + ROW, v.data + v.rows, v.objects) : -EIO;
                if (!rc && out)
                    memcpy(out, rows + off + ID, KEY);
                OPENSSL_cleanse(rows, v.rows + ROW);
                free(rows);
            }
        } else if (off == v.rows) {
            rc = -ENOENT;
        } else if (op == GENERATE) {
            rc = -EEXIST;
        } else if (op == DESTROY) {
            memmove(v.data + off, v.data + off + ROW, v.rows - off - ROW);
            rc = commit(s, v.slot, v.data, v.rows - ROW, v.data + v.rows, v.objects);
        } else if (out) {
            memcpy(out, v.data + off + ID, KEY);
        }
    }
    clear_snapshot(&v);
    pthread_mutex_unlock(&transaction);
    return rc;
}

int tee_store_fbex_create(struct tee_store *s, const struct tee_store_id *id, uint8_t out[64]) {
    if (!out)
        return -EINVAL;
    if (id && id->single_id == UINT32_MAX) {
        OPENSSL_cleanse(out, KEY);
        return -EACCES;
    }
    return transact(s, id, out, ENSURE);
}
int tee_store_generate(struct tee_store *s, const struct tee_store_id *id) {
    return transact(s, id, NULL, GENERATE);
}
int tee_store_generate_load(struct tee_store *s, const struct tee_store_id *id, uint8_t out[64]) {
    return out ? transact(s, id, out, GENERATE) : -EINVAL;
}
int tee_store_load(struct tee_store *s, const struct tee_store_id *id, uint8_t out[64]) {
    return out ? transact(s, id, out, LOAD) : -EINVAL;
}
int tee_store_destroy(struct tee_store *s, const struct tee_store_id *id) {
    return transact(s, id, NULL, DESTROY);
}

struct object_cursor {
    size_t offset, next, id_offset, data_offset;
    uint32_t domain, id_size, data_size;
};
static int object_next(const uint8_t *buf, size_t len, struct object_cursor *cur) {
    size_t off = cur->next;
    if (off == len)
        return 1;
    if (off > len || len - off < OBJECT_HEADER)
        return -EBADMSG;
    uint32_t id_size = object_u32(buf + off + 4), data_size = object_u32(buf + off + 8);
    if (!id_size || id_size > TEE_STORE_MAX_OBJECT_ID || data_size > TEE_STORE_MAX_OBJECT_DATA)
        return -EBADMSG;
    size_t record = OBJECT_HEADER + (size_t)id_size + data_size;
    if (record < id_size || record > len - off)
        return -EBADMSG;
    cur->offset = off;
    cur->next = off + record;
    cur->domain = object_u32(buf + off);
    cur->id_size = id_size;
    cur->data_size = data_size;
    cur->id_offset = off + OBJECT_HEADER;
    cur->data_offset = cur->id_offset + id_size;
    return 0;
}
// Replace a single record in the authenticated private snapshot. Never
// realloc plaintext: a moving realloc would leave the old bytes unwiped.
// For growth copy the two surviving spans straight into the final buffer.
// For shrinkage discard both the removed bytes and any stale sector pad.
static int change_object(struct tee_store *s, struct snapshot *v, size_t offset,
                         size_t removed, uint32_t domain, const void *id, size_t id_size,
                         const void *data, size_t size) {
    size_t added = id ? OBJECT_HEADER + id_size + size : 0;
    size_t kept = v->objects - removed;
    if (added > OBJECT_SNAPSHOT_LIMIT - kept ||
        v->rows > INT_MAX - SECTOR - (kept + added))
        return -ENOSPC;
    size_t used = v->rows + kept + added;
    size_t padded = rounded(used);
    if (padded > bank_size(s))
        return -ENOSPC;
    size_t prefix = v->rows + offset, suffix = kept - offset;
    if (padded > v->allocated) {
        uint8_t *next = malloc(padded);
        if (!next)
            return -ENOMEM;
        if (prefix)
            memcpy(next, v->data, prefix);
        if (suffix)
            memcpy(next + prefix + added, v->data + prefix + removed, suffix);
        OPENSSL_cleanse(v->data, v->allocated);
        free(v->data);
        v->data = next;
    } else {
        if (suffix && removed != added)
            memmove(v->data + prefix + added, v->data + prefix + removed, suffix);
        if (v->allocated > padded)
            OPENSSL_cleanse(v->data + padded, v->allocated - padded);
    }
    if (id) {
        uint8_t *record = v->data + prefix;
        object_put_u32(record, domain);
        object_put_u32(record + 4, id_size);
        object_put_u32(record + 8, size);
        memcpy(record + OBJECT_HEADER, id, id_size);
        if (size)
            memcpy(record + OBJECT_HEADER + id_size, data, size);
    }
    if (padded > used)
        memset(v->data + used, 0, padded - used);
    v->allocated = padded;
    v->objects = kept + added;
    v->slot = 1 - v->slot;
    return publish(s, v);
}

enum object_action { OBJECT_CREATE, OBJECT_LOAD, OBJECT_DESTROY };
static int object_transact(struct tee_store *s, uint32_t domain,
                           const void *id, size_t id_size, void *data, size_t *data_size,
                           int may_replace, enum object_action action) {
    if (!s || !id || !id_size || id_size > TEE_STORE_MAX_OBJECT_ID ||
        (action == OBJECT_CREATE && (!data_size || *data_size > TEE_STORE_MAX_OBJECT_DATA ||
                                    (*data_size && !data))) ||
        (action == OBJECT_LOAD && !data_size))
        return -EINVAL;
    size_t capacity = data_size ? *data_size : 0;
    if (action == OBJECT_LOAD) {
        *data_size = 0;
        if (capacity && data)
            memset(data, 0, capacity);
        if (capacity && !data)
            return -EINVAL;
    }
    pthread_mutex_lock(&transaction);
    struct snapshot v = {0};
    int rc = s->locked ? -EACCES : read_snapshot(s, &v, NULL);
    uint8_t *buf = v.data ? v.data + v.rows : NULL;
    size_t len = v.objects;
    struct object_cursor cur = {0}, found = {0};
    size_t count = 0;
    int have = 0;
    while (!rc) {
        int next = object_next(buf, len, &cur);
        if (next < 0) {
            rc = next;
            break;
        }
        if (next > 0)
            break;
        if (++count > TEE_STORE_MAX_OBJECTS) {
            rc = -EBADMSG;
            break;
        }
        if (cur.domain == domain && cur.id_size == id_size && !memcmp(buf + cur.id_offset, id, id_size)) {
            found = cur;
            have = 1;
        }
    }
    if (!rc && action == OBJECT_LOAD) {
        if (!have) {
            rc = -ENOENT;
        } else {
            *data_size = found.data_size;
            if (capacity < found.data_size) {
                rc = -ENOSPC;
            } else if (found.data_size) {
                memcpy(data, buf + found.data_offset, found.data_size);
            }
        }
    } else if (!rc && action == OBJECT_DESTROY) {
        rc = have ? change_object(s, &v, found.offset, found.next - found.offset,
                                  0, NULL, 0, NULL, 0) : -ENOENT;
    } else if (!rc) {
        if (have && !may_replace)
            rc = -EEXIST;
        else if (!have && count == TEE_STORE_MAX_OBJECTS)
            rc = -ENOSPC;
        else
            rc = change_object(s, &v, have ? found.offset : len, found.next - found.offset,
                               domain, id, id_size, data, *data_size);
    }
    clear_snapshot(&v);
    if (action == OBJECT_LOAD && rc && rc != -ENOSPC)
        *data_size = 0;
    if (action == OBJECT_LOAD && rc && capacity && data)
        memset(data, 0, capacity);
    pthread_mutex_unlock(&transaction);
    return rc;
}
int tee_store_object_create(struct tee_store *s, uint32_t domain,
                            const void *id, size_t id_size,
                            const void *data, size_t data_size, int may_replace) {
    return object_transact(s, domain, id, id_size, (void *)data, &data_size, may_replace, OBJECT_CREATE);
}
int tee_store_object_load(struct tee_store *s, uint32_t domain,
                          const void *id, size_t id_size, void *data, size_t *data_size) {
    return object_transact(s, domain, id, id_size, data, data_size, 0, OBJECT_LOAD);
}
int tee_store_object_destroy(struct tee_store *s, uint32_t domain,
                             const void *id, size_t id_size) {
    return object_transact(s, domain, id, id_size, NULL, NULL, 0, OBJECT_DESTROY);
}

int tee_store_lock(struct tee_store *s) {
    if (!s)
        return -EINVAL;
    int rc = pthread_mutex_lock(&transaction);
    if (rc)
        return -rc;
    s->locked = 1;
    OPENSSL_cleanse(s->master, sizeof s->master);
    pthread_mutex_unlock(&transaction);
    return 0;
}
void tee_store_close(struct tee_store *s) {
    if (s) {
        tee_store_lock(s);
        OPENSSL_cleanse(s, sizeof *s);
        free(s);
    }
}

#ifdef IZIRCONEE_OFFLINE_IMPORT
// Host migration only. This entry point is absent from the guest service.
int iz_import_verified(struct tee_store *s, const uint8_t *rows, size_t rowlen,
                       const uint8_t *objects, size_t objlen) {
    if (rowlen % ROW || objlen > OBJECT_SNAPSHOT_LIMIT)
        return -EBADMSG;
    struct object_cursor cursor = {0};
    size_t count = 0;
    int rc;
    while (!(rc = object_next(objects, objlen, &cursor)))
        if (++count > TEE_STORE_MAX_OBJECTS)
            return -EBADMSG;
    if (rc < 0)
        return rc;
    struct snapshot v = {0};
    rc = read_snapshot(s, &v, NULL);
    if (!rc && (v.rows || v.objects))
        rc = -EEXIST;
    if (!rc)
        rc = commit(s, v.slot, rows, rowlen, objects, objlen);
    clear_snapshot(&v);
    if (!rc)
        rc = read_snapshot(s, &v, NULL);
    if (!rc && (v.rows != rowlen || v.objects != objlen ||
                (rowlen && CRYPTO_memcmp(v.data, rows, rowlen)) ||
                (objlen && CRYPTO_memcmp(v.data + rowlen, objects, objlen))))
        rc = -EIO;
    clear_snapshot(&v);
    return rc;
}
#endif
