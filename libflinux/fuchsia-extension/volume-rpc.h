// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <zircon/types.h>

// Private supervisor protocol. Callers must check guest access before passing
// an object ID. No guest pointers cross this interface; only the bulk VMO ops
// transfer a duplicated VMO handle on the private PID 1 supervisor channel.
// PID 1 only. Children continue to submit validated operations via the hub.
#define FL_VOLUME_CONTROL_SLOT 53u
#define FL_VOLUME_TEE 35u
#define FL_VOLUME_CRYPT 38u
#define FL_VOLUME_MAX_IO 4096u
#define FL_VOLUME_BULK_IO 16384u
#define FL_VOLUME_KSTAT_SIZE 160u
#define FL_VOLUME_STORE_SMALL 46u
#define FL_VOLUME_PIN_INFO 47u
#define FL_VOLUME_READ_VMO 48u
#define FL_VOLUME_WRITE_VMO 49u
// Ops 50..73 belong to fl-secure ext4. Combined file RPCs avoid multi-hop
// hub round trips: one call creates, writes, labels, fsyncs and verifies a
// fresh object and optionally returns an isolated verified cache VMO plus
// pin_info; FL_VOLUME_READ_PIN fills a fresh VMO from ext4 and returns pin_info.
#define FL_VOLUME_STORE_FILE 74u
#define FL_VOLUME_READ_PIN 75u
// Same input as native ops 8/10. On successful mutation the start of
// the caller's request buffer receives a fl_volume_seal_result.
#define FL_VOLUME_ENABLE_PIN 76u
#define FL_VOLUME_SIGN_PIN 77u
#define FL_VOLUME_STORE_CACHE 1u
// Matches hub bundle_rights | ZX_RIGHT_DUPLICATE for materialized cache VMOs.
#define FL_VOLUME_CACHE_VMO_RIGHTS (ZX_RIGHT_READ | ZX_RIGHT_MAP | ZX_RIGHT_TRANSFER | \
                                    ZX_RIGHT_GET_PROPERTY | ZX_RIGHT_INSPECT | ZX_RIGHT_DUPLICATE)
// Per-RPC VMO byte count. One channel call transfers 8 MiB while the server
// loops 256 KiB local fl_volume_io requests, far inside the 30s file timeout.
#define FL_VOLUME_VMO_CHUNK (8u * 1024u * 1024u)
// Bound dirty bytes per unpublished object. Combined stores write and wait
// on each completed window. Legacy multi-RPC stores use fsync for pacing.
// Both require a final full fsync after the last write and any label.
#define FL_VOLUME_DIRTY_WINDOW (16u * 1024u * 1024u)

static inline size_t fl_volume_write_len(uint64_t pos, uint64_t left, size_t chunk) {
    size_t room = FL_VOLUME_DIRTY_WINDOW - pos % FL_VOLUME_DIRTY_WINDOW;
    size_t limit = room < chunk ? room : chunk;
    return left < limit ? (size_t)left : limit;
}

// Combined store/read-pin move bytes locally on the server (VMO handle only
// crosses the wire), so one RPC covers up to 256 MiB (largest observed HAP/module
// is ~224 MiB) inside the 30s timeout without fanning out into chunk RPCs.
#define FL_VOLUME_COMBINED_MAX (256ULL * 1024ULL * 1024ULL)
struct fl_volume_store_req {
    uint32_t txid, op;
    uint64_t sent_ns;
    uint64_t id, size;
    char label[256];
    uint32_t label_len, flags;
};
_Static_assert(sizeof(struct fl_volume_store_req) == 296 &&
               sizeof(struct fl_volume_store_req) <= 16384u,
               "combined store request fits fixed channel envelope");
struct fl_volume_vmo_request {
    uint32_t txid, op;
    uint64_t sent_ns;
    uint64_t id, offset, len;
    uint64_t vmo_offset;
};
struct fl_volume_pin_info {
    uint64_t stat[FL_VOLUME_KSTAT_SIZE / sizeof(uint64_t)];
    uint32_t flags, reserved;
};

struct fl_volume_seal_result {
    struct fl_volume_pin_info info;
    int32_t metadata_status;
    uint32_t reserved;
};
_Static_assert(sizeof(struct fl_volume_seal_result) == 176, "seal reply ABI");

// Zircon can stall committing pages while reclaiming memory. One native
// filesystem request must fit inside the larger multi-request transaction.
#define FL_VOLUME_FILE_TIMEOUT_NS 30000000000LL
#define FL_VOLUME_TRANSACTION_NS 120000000000LL

// Directory creation and inspection use a nonzero object ID, offset zero
// and one nonempty label including its final NUL. Both return status only.
long fl_volume_call(zx_handle_t ch, unsigned op, uint64_t id, uint64_t offset,
                    void *buf, size_t len);
long fl_volume_call_vmo(zx_handle_t ch, unsigned op, uint64_t id, uint64_t offset,
                        uint64_t vmo_offset, size_t len, zx_handle_t vmo);
// Single-RPC combined publication. label may be NULL/empty for no label.
// With FL_VOLUME_STORE_CACHE set, *cache_out receives a fresh VMO populated
// from verified ext4 bytes (never an alias of the caller's source VMO).
long fl_volume_store_file(zx_handle_t ch, zx_handle_t vmo, uint64_t id, uint64_t size,
                          const char *label, uint32_t flags,
                          struct fl_volume_pin_info *info_out, zx_handle_t *cache_out);
long fl_volume_read_pin(zx_handle_t ch, uint64_t id, uint64_t size,
                        struct fl_volume_pin_info *info_out, zx_handle_t *vmo_out);
#ifdef FL_VOLUME_SERVER
void fl_volume_check_stall(void);
#ifdef FL_CORE_LAUNCH
int fl_volume_control_start(zx_handle_t *client);
int fl_volume_control_stop(void);
int fl_volume_bulk_start(zx_handle_t server);
void fl_volume_bulk_stop(void);
#endif
int fl_volume_serve_one(zx_handle_t ch);
#endif
