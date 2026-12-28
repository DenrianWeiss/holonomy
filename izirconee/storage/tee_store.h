// SPDX-License-Identifier: GPL-2.0-only
#ifndef FL_TEE_STORE_H
#define FL_TEE_STORE_H

#include <stddef.h>
#include <stdint.h>

struct tee_store;
struct tee_store_id {
    uint32_t double_id, single_id, status;
};

// Trusted block capability, held exclusively by one izirconee process.
// Offsets and sizes are in bytes. Each transfer is 512-byte aligned,
// 512..4096 bytes by default, with 0 on success or negative errno. Writes to the
// first sector must be atomic. Flush must persist all preceding writes.
// Keep ctx alive until the last handle closes.
struct tee_block {
    void *ctx;
    uint64_t bytes;
    int (*read)(void *, uint64_t offset, void *buf, size_t len);
    int (*write)(void *, uint64_t offset, const void *buf, size_t len);
    int (*flush)(void *);
};

// Open may provision an empty volume. Reopen never provisions. Provision
// only on the explicit first boot path, never after authentication failure.
// The caller supplies an independent 32-byte test key and wipes outputs.
int tee_store_open(const struct tee_block *, const uint8_t master[32], struct tee_store **out);
int tee_store_reopen(const struct tee_block *, const uint8_t master[32], struct tee_store **out);

// Explicit opt-in for providers with larger contiguous I/O. max_transfer
// is the limit of both callbacks, 512..1048576 bytes in multiples of 512.
// provision=1 permits initialization only on a verified blank volume.
// Existing open/reopen callers keep the original 4096 byte limit.
int tee_store_open_with_limit(const struct tee_block *, const uint8_t master[32],
                              struct tee_store **out, int provision, size_t max_transfer);

// Trusted service only. Preserve storage_daemon idempotent create and
// monotonic per-user lock until the service restarts. Share one handle
// for all requests and perform caller authorization before these methods.
int tee_store_fbex_create(struct tee_store *, const struct tee_store_id *, uint8_t out[64]);
int tee_store_fbex_lock(struct tee_store *, uint32_t single_id);

// Internal access. Do not expose load as an RPC.
int tee_store_generate(struct tee_store *store, const struct tee_store_id *id);
int tee_store_generate_load(struct tee_store *store, const struct tee_store_id *id, uint8_t out[64]);
int tee_store_load(struct tee_store *store, const struct tee_store_id *id, uint8_t out[64]);
int tee_store_destroy(struct tee_store *store, const struct tee_store_id *id);

// Authenticated variable-length objects for software service providers. The
// domain and identifier are bound into the same encrypted snapshot as data.
// Writes are atomic. may_replace must be zero for key-generation operations.
enum {
    TEE_STORE_MAX_OBJECT_ID = 1024,
    TEE_STORE_MAX_OBJECT_DATA = 1u << 20,
    TEE_STORE_MAX_OBJECTS = 4096,
};
int tee_store_object_create(struct tee_store *store, uint32_t domain,
                            const void *id, size_t id_size,
                            const void *data, size_t data_size, int may_replace);
int tee_store_object_load(struct tee_store *store, uint32_t domain,
                          const void *id, size_t id_size,
                          void *data, size_t *data_size);
int tee_store_object_destroy(struct tee_store *store, uint32_t domain,
                             const void *id, size_t id_size);

// Lock erases this handle's master key. Close only after all its users exit.
int tee_store_lock(struct tee_store *store);
void tee_store_close(struct tee_store *store);

#endif
