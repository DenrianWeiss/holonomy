// SPDX-License-Identifier: GPL-2.0-only
#include "volume-rpc.h"
#include "volume.h"
#include "volume-ext4.h"
#include "hguard.h"
#include "bbox-memcheck.h"
#include "proc-global.h"
#include "proc-ext-state.h"
#include "fscrypt-wire.h"
#include "../tee-sim/store-wire.h"
#ifdef FL_TEE_PORT
#include "tee-store.inc"
#endif
#include "code-sign.h"
#include "usb-view.h"
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <zircon/process.h>
#include <zircon/processargs.h>
#include <zircon/syscalls.h>

// Zircon assigns the first word on zx_channel_call and matches the response.
// Write and enable requests carry len bytes. Replies carry data only
// on success. Send just the initialized prefix of each packet.
struct request {
    uint32_t txid, op;
    uint64_t sent_ns;
    uint64_t id, offset, len;
    unsigned char bytes[FL_VOLUME_BULK_IO];
};
struct reply {
    uint32_t txid;
    int32_t result;
    unsigned char bytes[FL_VOLUME_BULK_IO];
};
#define REQUEST_SIZE offsetof(struct request, bytes)
#define REPLY_SIZE offsetof(struct reply, bytes)
#define VOLUME_CONTROL_TIMEOUT_NS 5000000000LL
_Static_assert(REQUEST_SIZE == 40 && REPLY_SIZE == 8, "volume channel ABI");
_Static_assert(sizeof(struct fl_volume_enable) == 4020 &&
               sizeof(struct fl_volume_enable) <= FL_VOLUME_MAX_IO, "enable payload");

// Keep each stateful interface on exactly one queue, including bind/close
// and proc writes. Filesystem mutations, signatures and TEE stay ordered on
// the native init thread. Never replay a failed call on the other channel.
#if defined(FL_CORE_IMAGES) || defined(FL_VOLUME_SERVER)
static int volume_control_op(unsigned op) {
    // The kernel snapshots new_utsname once, before starting control_main.
    // As with /proc/sys/kernel, a reader never touches the ext4 signing queue.
    // Mutable hostname and domainname are overlaid in the per-VM hub.
    return (op >= 17 && op <= 19) || op == 21 || op == FL_VOLUME_PROC ||
           op == FL_VOLUME_PROC_READ || op == FL_VOLUME_PROC_WRITE ||
           op == FL_VOLUME_BBOX || op == FL_VOLUME_CRYPT;
}
#endif
#ifdef FL_VOLUME_SERVER
// The standalone server and dedicated control thread must expire identical
// requests. Close and write operations still execute in FIFO order.
static int expired_control(unsigned op, uint64_t sent, uint64_t now) {
    return sent && now >= sent && now - sent >= VOLUME_CONTROL_TIMEOUT_NS &&
           volume_control_op(op) && op != 19 && op != FL_VOLUME_PROC_WRITE;
}
#endif
#ifdef FL_CORE_IMAGES
static zx_handle_t volume_control;
static pthread_once_t control_once = PTHREAD_ONCE_INIT;
static void take_control(void) {
    volume_control = zx_take_startup_handle(PA_HND(PA_USER0, FL_VOLUME_CONTROL_SLOT));
}
#endif

static int directory_label_input(unsigned op) {
    return op == 30 || op == FL_VOLUME_DIRECTORY_INSPECT;
}

static int seal_with_pin(unsigned op) {
    return op == FL_VOLUME_ENABLE_PIN || op == FL_VOLUME_SIGN_PIN;
}
_Static_assert(sizeof(struct fl_volume_seal_result) <= sizeof(struct fl_sign_request) &&
               sizeof(struct fl_volume_seal_result) <= sizeof(struct fl_volume_enable),
               "seal response fits both input packets");

static int input(unsigned op) {
    if (seal_with_pin(op))
        return 1;
    if (fl_ext4_op_known(op))
        return fl_ext4_input(op);
    return op == FL_VOLUME_STORE_SMALL || op == FL_VOLUME_APP_POLICY || op == FL_VOLUME_CRYPT || op == FL_VOLUME_TEE || op == 2 || op == 8 || op == 10 || op == 16 || (op >= 22 && op <= 26) || op == 28 || op == 29 ||
           directory_label_input(op) || op == FL_VOLUME_FILE_SETLABEL || op == FL_VOLUME_DIRECTORY_RELABEL ||
           op == FL_VOLUME_PROC_WRITE || op == FL_VOLUME_QUOTACTL;
}

static int valid(unsigned op, uint64_t id, uint64_t offset, uint64_t len) {
    if (op == FL_VOLUME_READ_VMO || op == FL_VOLUME_WRITE_VMO)
        return id && len && len <= FL_VOLUME_VMO_CHUNK && offset <= INT64_MAX - len;
    if (fl_ext4_op_known(op))
        return fl_ext4_valid(op, id, offset, len);
    // Quota requests address the superblock named by the payload, not a
    // bundle object. Validate both ends before the nonzero object-id rule.
    if (op == FL_VOLUME_QUOTACTL)
        return !id && !offset && len == sizeof(struct fl_quotactl_msg);
    if (!id || len > ((op == 2 || op == 3 || op == FL_VOLUME_STORE_SMALL) ? FL_VOLUME_BULK_IO : FL_VOLUME_MAX_IO))
        return 0;
    switch (op) {
    case FL_VOLUME_STORE_SMALL: return !offset;
    case FL_VOLUME_PIN_INFO: return !offset && len == sizeof(struct fl_volume_pin_info);
    case FL_VOLUME_BBOX: return bbox_volume_valid(id, offset, len);
    case FL_VOLUME_HUNG: return hg_volume_valid(id, offset, len);
    case FL_VOLUME_PROC:
        return id < FL_P_COUNT && offset <= 1024 * 1024 && len == FL_PROC_PAGE;
    case FL_VOLUME_PROC_READ:
        return id && id <= PE_N_COUNT && offset <= 16u * 1024 * 1024 && len && len <= FL_PROC_PAGE;
    case FL_VOLUME_PROC_WRITE:
        return id && id <= PE_N_COUNT && !offset && len && len <= 500;
    case FL_VOLUME_APP_POLICY:
        return !offset && len == sizeof(struct fl_app_policy);
    case FL_VOLUME_CRYPT:
        return id <= UINT32_MAX && fl_crypt_command(id) && !offset && len == sizeof(struct fl_crypt_packet);
    case FL_VOLUME_TEE:
        if ((id == FL_STORE_CREATE || id == FL_STORE_LOCK) && !offset && len == 64)
            return 1;
        return id >= FL_STORE_OBJECT_CREATE && id <= FL_STORE_OBJECT_REPLACE && !offset &&
               len >= FL_STORE_OBJECT_REQUEST_SIZE &&
               len <= FL_STORE_OBJECT_REQUEST_SIZE + FL_STORE_OBJECT_CHUNK;
    case FL_VOLUME_FILE_SETLABEL:
        return offset <= 2 && len >= 2 && len <= FL_VOLUME_LABEL_MAX;
    case FL_VOLUME_DIRECTORY_RELABEL:
        return offset <= 1 && len == sizeof(struct fl_directory_labels);
    case 30:
    case FL_VOLUME_DIRECTORY_INSPECT:
        return !offset && len >= 2 && len <= FL_VOLUME_LABEL_MAX;
    case FL_VOLUME_FILE_GETLABEL:
    case 32: // native directory label
        return !offset && len && len <= FL_VOLUME_LABEL_MAX;
    case 31: // retire directory
    case 1: // exclusive create
    case 4: // fsync
    case 6: // unlink
        return !offset && !len;
    case 2: // write
    case 3: // read
        return offset <= INT64_MAX - len;
#ifdef FL_EXT4_PROBE
    case 20: return id == 1 && !offset && !len;
#endif
    case 27: return id == 1 && !offset && len == sizeof(uint64_t);
    case 25: case 26: return !offset && len == sizeof(struct fl_chain_request);
    case 28: case 29: // local certificate, server checks AFU
    case 24: // deactivate
    case 23: // activate the pinned root only
    case 22: return !offset && len > 0; // parse X.509 on a live code_sign ticket
    case 21: return id == 1 && !offset && len == sizeof(struct fl_utsname);
    case 17: return offset <= UINT32_MAX && len == 4;
    case 18: return !offset && len == FL_VOLUME_MAX_IO;
    case 19: return !offset && !len;
    case 16:
        return id == 1 && !offset && len == sizeof(struct fl_usb_op);
    case 14: // open native code_sign using only the access mode
        return !len && offset <= 2;
    case 15: // release the corresponding native file
        return !len && !offset;
    case 12: // read require_signatures
    case 13: // enable and read back, no input value
        return id == 1 && !offset && len == 2;
    case 11:
        return id == 1 && !offset && len == FL_PROC_LINE;
    case FL_VOLUME_SIGN_PIN:
    case 10:
        return !offset && len == sizeof(struct fl_sign_request);
    case 9:
        return !offset && len == sizeof(uint32_t);
    case 7: // measure verity on the actual inode
        return !offset && len == sizeof(struct fl_volume_digest);
    case FL_VOLUME_ENABLE_PIN:
    case 8:
        return !offset && len == sizeof(struct fl_volume_enable);
    case 5: // getattr
        return !offset && len == FL_VOLUME_KSTAT_SIZE;
    default:
        return 0;
    }
}

// Check the copied bytes, after validating the length and packet framing.
static int valid_payload(const struct request *req) {
    return !directory_label_input(req->op) ||
           memchr(req->bytes, 0, req->len) == req->bytes + req->len - 1;
}

static int variable_reply(unsigned op) {
    if (fl_ext4_op_known(op))
        return fl_ext4_var_reply(op);
    return op == FL_VOLUME_STORE_SMALL || op == FL_VOLUME_PROC || op == FL_VOLUME_PROC_READ || op == 3 || op == 11 || op == 18 ||
           op == 32 || op == FL_VOLUME_FILE_GETLABEL || op == FL_VOLUME_QUOTACTL;
}

static int valid_result(unsigned op, size_t len, long result) {
    if (fl_ext4_op_known(op))
        return fl_ext4_valid_result(op, len, result);
    if (result <= 0)
        return result >= -4095;
    return (op == 2 || variable_reply(op)) && (unsigned long)result <= len;
}

static size_t reply_size(unsigned op, uint64_t id, long result, int size_query) {
    if (size_query)
        return REPLY_SIZE;
    if (fl_ext4_op_known(op)) {
        if (fl_ext4_var_reply(op) && result > 0)
            return REPLY_SIZE + (size_t)result;
        return REPLY_SIZE + (!result ? fl_ext4_fixed_reply(op) : 0);
    }
    if (op == FL_VOLUME_BBOX && !result)
        return REPLY_SIZE + BBOX_REPLY;
    if (op == FL_VOLUME_HUNG && !result)
        return REPLY_SIZE + sizeof(uint32_t);
    if (op == FL_VOLUME_CRYPT && !result)
        return REPLY_SIZE + fl_crypt_response_size(id);
    if (op == FL_VOLUME_TEE && id >= FL_STORE_OBJECT_CREATE && id <= FL_STORE_OBJECT_REPLACE)
        return REPLY_SIZE + sizeof(struct fl_store_object_reply);
    if (op == FL_VOLUME_TEE && !result)
        return REPLY_SIZE + 64;
    if (variable_reply(op) && result > 0)
        return REPLY_SIZE + result;
    if ((op == 12 || op == 13) && !result)
        return REPLY_SIZE + 2;
    if (op == 27 && !result)
        return REPLY_SIZE + sizeof(uint64_t);
    if (op == 21 && !result)
        return REPLY_SIZE + sizeof(struct fl_utsname);
    if (op == 16 && !result)
        return REPLY_SIZE + sizeof(struct fl_usb_op);
    if ((op == 9 || op == 17) && !result)
        return REPLY_SIZE + sizeof(uint32_t);
    if (op == 7 && !result)
        return REPLY_SIZE + sizeof(struct fl_volume_digest);
    if (seal_with_pin(op) && !result)
        return REPLY_SIZE + sizeof(struct fl_volume_seal_result);
    if (op == FL_VOLUME_PIN_INFO && !result)
        return REPLY_SIZE + sizeof(struct fl_volume_pin_info);
    if (op == 5 && !result)
        return REPLY_SIZE + FL_VOLUME_KSTAT_SIZE;
    return REPLY_SIZE;
}

// Zircon assigns txid inside the kernel. Use the send timestamp to
// correlate a caller with the server even if a response never arrives.
// Replies that arrive after a zx_channel_call deadline go to the channel's general
// inbound queue (Zircon delivers only matching in-flight txids directly to waiters).
// Nothing on this RPC channel issues unsolicited messages, so non-blocking reads
// with options == 0 reap only orphaned replies and close any handles they carry.
static pthread_mutex_t vol_orphan_mu[2] = {PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER};
static uint64_t vol_orphan_next_ns[2];

static void volume_drain_orphans(zx_handle_t ch, unsigned lane, int force) {
    uint64_t now = zx_clock_get_monotonic();
    if (!force && now < __atomic_load_n(&vol_orphan_next_ns[lane], __ATOMIC_RELAXED))
        return;
    if (pthread_mutex_trylock(&vol_orphan_mu[lane]))
        return;
    now = zx_clock_get_monotonic();
    __atomic_store_n(&vol_orphan_next_ns[lane], now + 2000000000ULL, __ATOMIC_RELAXED);
    unsigned char *buf = malloc(sizeof(struct request));
    zx_handle_t hs[ZX_CHANNEL_MAX_MSG_HANDLES];
    if (buf) {
        for (unsigned i = 0; i < 256; ++i) {
            uint32_t bytes = 0, handles = 0;
            zx_status_t st = zx_channel_read(ch, 0, buf, hs, (uint32_t)sizeof(struct request),
                                             ZX_CHANNEL_MAX_MSG_HANDLES, &bytes, &handles);
            if (st != ZX_OK)
                break;
            if (handles)
                zx_handle_close_many(hs, handles);
        }
    }
    free(buf);
    pthread_mutex_unlock(&vol_orphan_mu[lane]);
}

static zx_status_t volume_exchange(zx_handle_t ch, unsigned op, uint64_t *sent,
                                   zx_duration_t timeout, const zx_channel_call_args_t *args,
                                   uint32_t *bytes, uint32_t *handles) {
    unsigned lane = 0;
#ifdef FL_CORE_IMAGES
    if (volume_control_op(op)) {
        pthread_once(&control_once, take_control);
        if (volume_control) {
            ch = volume_control;
            lane = 1;
        }
    }
#endif
    *sent = zx_deadline_after(0);
    zx_status_t rc = zx_channel_call(ch, 0, (zx_time_t)*sent + timeout, args, bytes, handles);
    volume_drain_orphans(ch, lane, rc == ZX_ERR_TIMED_OUT);
#ifdef FL_CORE_IMAGES
    if (rc == ZX_ERR_TIMED_OUT) {
        char line[128];
        snprintf(line, sizeof line, "FL_VOL_TIMEOUT op=%u sent_ns=%llu timeout_ms=%lld\n",
                 op, (unsigned long long)*sent, (long long)timeout / 1000000);
        zx_debug_write(line, strlen(line));
    }
#else
    (void)op;
#endif
    return rc;
}

long fl_volume_call(zx_handle_t ch, unsigned op, uint64_t id, uint64_t offset,
                    void *buf, size_t len) {
    if (!valid(op, id, offset, len) || (!buf && (len || fl_ext4_fixed_reply(op) || op == FL_EXT4_READLINK)))
        return -EINVAL;
    struct request req;
    req.txid = 0;
    req.op = op;
    req.id = id;
    req.offset = offset;
    req.len = len;
    if (op == 8 || op == FL_VOLUME_ENABLE_PIN) {
        const size_t prefix = offsetof(struct fl_volume_enable, data);
        uint32_t sizes[2];
        memcpy(req.bytes, buf, prefix);
        memcpy(sizes, req.bytes + offsetof(struct fl_volume_enable, salt_size), sizeof sizes);
        if (!fl_volume_enable_fits(sizes[0], sizes[1]))
            return -EMSGSIZE;
        size_t used = prefix + sizes[0] + sizes[1];
        memcpy(req.bytes + prefix, (const unsigned char *)buf + prefix, used - prefix);
        memset(req.bytes + used, 0, len - used);
    } else if (input(op) && len)
        memcpy(req.bytes, buf, len);
    if (!valid_payload(&req))
        return -EINVAL;
    struct reply rep;
    zx_channel_call_args_t args = {
        .wr_bytes = &req, .wr_num_bytes = REQUEST_SIZE + (input(op) ? len : 0),
        .rd_bytes = &rep, .rd_num_bytes = sizeof rep,
    };
    uint32_t bytes, handles;
    // Never automatically retry a mutating call. A timeout does not imply
    // that the server failed to execute the operation.
    int file_io = seal_with_pin(op) || op == FL_VOLUME_STORE_SMALL || op == FL_VOLUME_PIN_INFO || (op >= 1 && op <= 10) || op == 27 || (op >= 30 && op <= FL_VOLUME_FILE_GETLABEL) ||
                  op == FL_VOLUME_DIRECTORY_RELABEL || op == FL_VOLUME_DIRECTORY_INSPECT ||
                  fl_ext4_op_known(op);
    zx_duration_t timeout = (file_io || op == 16 || op == FL_VOLUME_TEE) ? FL_VOLUME_FILE_TIMEOUT_NS : VOLUME_CONTROL_TIMEOUT_NS;
    zx_status_t status = volume_exchange(ch, op, &req.sent_ns, timeout, &args, &bytes, &handles);
    if (op == FL_VOLUME_TEE && id >= FL_STORE_OBJECT_CREATE && id <= FL_STORE_OBJECT_REPLACE)
        fl_store_clear(&req, sizeof req);
    else if (op == FL_VOLUME_CRYPT) {
        fl_crypt_clear(req.bytes, len);
        fl_crypt_clear(buf, len);
    }
    long result;
    if (status != ZX_OK)
        result = status == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    else if (handles || bytes < REPLY_SIZE || !valid_result(op, len, rep.result) ||
             bytes != reply_size(op, id, rep.result, fl_ext4_size_query(op, req.bytes)))
        result = -EIO;
    else {
        result = rep.result;
        if (bytes > REPLY_SIZE)
            memcpy(buf, rep.bytes, bytes - REPLY_SIZE);
    }
    if (op == FL_VOLUME_TEE && id >= FL_STORE_OBJECT_CREATE && id <= FL_STORE_OBJECT_REPLACE)
        fl_store_clear(&rep, sizeof rep);
    else if (op == FL_VOLUME_TEE || op == FL_VOLUME_CRYPT)
        fl_crypt_clear(rep.bytes, sizeof(struct fl_crypt_packet));
    return result;
}

_Static_assert(sizeof(struct fl_volume_vmo_request) == 48 &&
               sizeof(struct fl_volume_vmo_request) <= ZX_CHANNEL_MAX_MSG_BYTES,
               "VMO request must carry only fixed header fields");

long fl_volume_call_vmo(zx_handle_t ch, unsigned op, uint64_t id, uint64_t offset,
                        uint64_t vmo_offset, size_t len, zx_handle_t vmo) {
    if (!ch || (op != FL_VOLUME_READ_VMO && op != FL_VOLUME_WRITE_VMO) ||
        !vmo || vmo == ZX_HANDLE_INVALID || !valid(op, id, offset, len) ||
        vmo_offset > (uint64_t)INT64_MAX - len)
        return -EINVAL;
    zx_rights_t rights = op == FL_VOLUME_READ_VMO ?
        (ZX_RIGHT_READ | ZX_RIGHT_WRITE | ZX_RIGHT_MAP | ZX_RIGHT_TRANSFER) :
        (ZX_RIGHT_READ | ZX_RIGHT_MAP | ZX_RIGHT_TRANSFER);
    zx_handle_t copy = 0;
    if (zx_handle_duplicate(vmo, rights, &copy))
        return -EIO;
    struct fl_volume_vmo_request req = {
        .txid = 0, .op = op, .id = id, .offset = offset,
        .len = (uint64_t)len, .vmo_offset = vmo_offset,
    };
    struct reply rep;
    zx_channel_call_args_t args = {
        .wr_bytes = &req, .wr_num_bytes = sizeof req,
        .wr_handles = &copy, .wr_num_handles = 1,
        .rd_bytes = &rep, .rd_num_bytes = sizeof rep,
    };
    uint32_t bytes = 0, handles = 0;
    // Never close copy after zx_channel_call returns: like hub.c handle
    // transfers, the kernel owns it on write and even a timeout may have sent it.
    int status = volume_exchange(ch, req.op, &req.sent_ns, FL_VOLUME_FILE_TIMEOUT_NS,
                                 &args, &bytes, &handles);
    if (status != ZX_OK)
        return status == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (handles || bytes != REPLY_SIZE || !valid_result(op, len, rep.result))
        return -EIO;
    return rep.result;
}

#define FL_VOLUME_COMBINED_REPLY_BYTES (2 * sizeof(uint32_t) + sizeof(struct fl_volume_pin_info))
struct fl_volume_combined_reply {
    uint32_t txid;
    int32_t result;
    struct fl_volume_pin_info info;
};
_Static_assert(offsetof(struct fl_volume_combined_reply, info) == 8 &&
               sizeof(struct fl_volume_combined_reply) == FL_VOLUME_COMBINED_REPLY_BYTES,
               "combined reply wire layout");

long fl_volume_store_file(zx_handle_t ch, zx_handle_t vmo, uint64_t id, uint64_t size,
                          const char *label, uint32_t flags,
                          struct fl_volume_pin_info *info_out, zx_handle_t *cache_out) {
    if (cache_out)
        *cache_out = 0;
    if (!ch || !vmo || !id || size > FL_VOLUME_COMBINED_MAX || (flags & ~FL_VOLUME_STORE_CACHE) ||
        ((flags & FL_VOLUME_STORE_CACHE) && !cache_out))
        return -EINVAL;
    struct fl_volume_store_req req = {0};
    req.op = FL_VOLUME_STORE_FILE;
    req.id = id;
    req.size = size;
    req.flags = flags;
    req.label_len = 0;
    uint64_t capacity = 0;
    if (zx_vmo_get_size(vmo, &capacity) || size > capacity)
        return -ESTALE;
    if (label && label[0]) {
        size_t n = strnlen(label, FL_VOLUME_LABEL_MAX);
        if (!n || n >= FL_VOLUME_LABEL_MAX)
            return -EINVAL;
        req.label_len = (uint32_t)(n + 1);
        memcpy(req.label, label, req.label_len);
    }
    // Permit direct reads of large, fixed-size objects on the trusted
    // volume channel. The source never needs WRITE or RESIZE authority.
    zx_handle_t copy = 0;
    const zx_rights_t access = ZX_RIGHT_READ | ZX_RIGHT_TRANSFER;
    if ((size < 65536 || zx_handle_duplicate(vmo, access | ZX_RIGHT_MAP, &copy)) &&
        zx_handle_duplicate(vmo, access, &copy))
        return -EIO;
    struct fl_volume_combined_reply rep = {0};
    zx_handle_t got = 0;
    zx_channel_call_args_t args = {
        .wr_bytes = &req, .wr_num_bytes = sizeof req,
        .wr_handles = &copy, .wr_num_handles = 1,
        .rd_bytes = &rep, .rd_num_bytes = sizeof rep,
        .rd_handles = &got, .rd_num_handles = 1,
    };
    uint32_t bytes = 0, handles = 0;
    // Kernel takes `copy` ownership on write; never close `copy` here.
    int status = volume_exchange(ch, req.op, &req.sent_ns, FL_VOLUME_FILE_TIMEOUT_NS,
                                 &args, &bytes, &handles);
    if (status != ZX_OK) {
        if (got)
            zx_handle_close(got);
        return status == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    }
    int want_handle = !!(flags & FL_VOLUME_STORE_CACHE);
    if (rep.result == 0) {
        if (bytes != FL_VOLUME_COMBINED_REPLY_BYTES || handles != (want_handle ? 1u : 0u) ||
            (want_handle && !got) || rep.info.stat[7] != size || rep.info.reserved) {
            if (got)
                zx_handle_close(got);
            return -EIO;
        }
        if (info_out)
            *info_out = rep.info;
        if (want_handle)
            *cache_out = got;
        return 0;
    }
    if (got || handles || bytes != 2 * sizeof(uint32_t) || rep.result < -4095)
        return -EIO;
    return rep.result;
}

long fl_volume_read_pin(zx_handle_t ch, uint64_t id, uint64_t size,
                        struct fl_volume_pin_info *info_out, zx_handle_t *vmo_out) {
    if (!vmo_out)
        return -EINVAL;
    *vmo_out = 0;
    if (!ch || !id || size > FL_VOLUME_COMBINED_MAX)
        return -EINVAL;
    zx_handle_t vmo = 0, copy = 0;
    if (zx_vmo_create(size, 0, &vmo) || !vmo)
        return -ENOMEM;
    if (zx_handle_duplicate(vmo, ZX_RIGHT_READ | ZX_RIGHT_WRITE | ZX_RIGHT_TRANSFER, &copy) || !copy) {
        zx_handle_close(vmo);
        return -EIO;
    }
    struct fl_volume_vmo_request req = {
        .txid = 0, .op = FL_VOLUME_READ_PIN, .id = id, .offset = 0,
        .len = size, .vmo_offset = 0,
    };
    struct fl_volume_combined_reply rep = {0};
    zx_channel_call_args_t args = {
        .wr_bytes = &req, .wr_num_bytes = sizeof req,
        .wr_handles = &copy, .wr_num_handles = 1,
        .rd_bytes = &rep, .rd_num_bytes = sizeof rep,
    };
    uint32_t bytes = 0, handles = 0;
    // Kernel owns `copy` from write onward. `vmo` is our own separate handle.
    int status = volume_exchange(ch, req.op, &req.sent_ns, FL_VOLUME_FILE_TIMEOUT_NS,
                                 &args, &bytes, &handles);
    if (status != ZX_OK) {
        zx_handle_close(vmo);
        return status == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    }
    if (!handles && bytes == 2 * sizeof(uint32_t) && rep.result < 0 && rep.result >= -4095) {
        zx_handle_close(vmo);
        return rep.result;
    }
    if (handles || bytes != FL_VOLUME_COMBINED_REPLY_BYTES ||
        rep.result != 0 || rep.info.stat[7] != size || rep.info.reserved) {
        zx_handle_close(vmo);
        return -EIO;
    }
    if (info_out)
        *info_out = rep.info;
    *vmo_out = vmo;
    return 0;
}

#ifdef FL_VOLUME_SERVER
#include "volume-timing.inc"
static int batch_expired(void) {
    return volume_file_expired(vol_time.sent, zx_deadline_after(0));
}

static long batch_io(unsigned op, uint64_t id, uint64_t off, void *buf, size_t len) {
    if (op == 6)
        return timed_io(op, id, off, buf, len);
    if (batch_expired())
        return -ETIMEDOUT;
    uint64_t before = vol_time.io[0];
    long rc = timed_io(op, id, off, buf, len);
    // io[1] is a subset of the non-read/write/sync total in io[0].
    if (op == FL_VOLUME_PIN_INFO)
        vol_time.io[1] += vol_time.io[0] - before;
    if (op != 1 && rc >= 0 && batch_expired())
        return -ETIMEDOUT;
    return rc;
}

#define FL_BATCH_IO batch_io
#include "volume-batch.inc"
#undef FL_BATCH_IO

#define FL_VOLUME_VMO_IO_SIZE (1024u * 1024u)
// Per-server-thread staging buffers: launcher main thread and kthread workers
// service fl_volume_serve_one concurrently without sharing these buffers.
static _Thread_local unsigned char fl_volume_vmo_buf[FL_VOLUME_VMO_IO_SIZE];
static _Thread_local unsigned char fl_volume_cmp_buf[FL_VOLUME_VMO_IO_SIZE];

static long fl_zx_vmo_read_cb(void *ctx, uint64_t off, void *dst, size_t len) {
    if (batch_expired())
        return -ETIMEDOUT;
    return zx_vmo_read(*(const zx_handle_t *)ctx, dst, off, len) == ZX_OK ? 0 : -EIO;
}

static long fl_zx_vmo_write_cb(void *ctx, uint64_t off, const void *src, size_t len) {
    if (batch_expired())
        return -ETIMEDOUT;
    return zx_vmo_write(*(const zx_handle_t *)ctx, src, off, len) == ZX_OK ? 0 : -EIO;
}

// Consume all received handles. Only a freshly created private object
// can be retired after its unpublished commit misses the caller deadline.
static zx_status_t fl_volume_serve_combined(zx_handle_t ch, const struct request *req,
                                            uint32_t bytes, zx_handle_t *rx_handles, uint32_t handles) {
    struct fl_volume_combined_reply rep = {.txid = req->txid, .result = -EINVAL};
    zx_handle_t cache_vmo = 0, out_handle = 0;
    uint32_t out_handles = 0;
    size_t out_size = 2 * sizeof(uint32_t);
    long rc = -EINVAL;
    if (handles != 1 || !req->txid)
        goto done;
    if (req->op == FL_VOLUME_STORE_FILE && bytes == sizeof(struct fl_volume_store_req)) {
        struct fl_volume_store_req sreq;
        memcpy(&sreq, req, sizeof sreq);
        zx_info_handle_basic_t basic;
        uint64_t capacity = 0;
        int label_ok = sreq.label_len == 0 ? 1 :
            (sreq.label_len >= 2 && sreq.label_len <= FL_VOLUME_LABEL_MAX &&
             sreq.label[sreq.label_len - 1] == 0 &&
             strnlen(sreq.label, sreq.label_len) == sreq.label_len - 1);
        if (!sreq.id || sreq.size > FL_VOLUME_COMBINED_MAX || (sreq.flags & ~FL_VOLUME_STORE_CACHE) ||
            !label_ok || zx_object_get_info(rx_handles[0], ZX_INFO_HANDLE_BASIC, &basic, sizeof basic, NULL, NULL) ||
            basic.type != ZX_OBJ_TYPE_VMO || !(basic.rights & ZX_RIGHT_READ))
            goto done;
        if (zx_vmo_get_size(rx_handles[0], &capacity)) {
            rc = -EINVAL;
            goto done;
        }
        if (sreq.size > capacity) {
            rc = -ESTALE;
            goto done;
        }
        int want_cache = !!(sreq.flags & FL_VOLUME_STORE_CACHE);
        if (want_cache && (zx_vmo_create(sreq.size, 0, &cache_vmo) || !cache_vmo)) {
            cache_vmo = 0;
            rc = -ENOMEM;
            goto done;
        }
        struct fl_volume_pin_info info = {0};
        zx_handle_t src_h = rx_handles[0];
        // Never expose the private readback mapping outside this RPC.
        // Use zx_vmo_read for resizable files: a shrink during I/O must
        // produce an error rather than faulting the volume worker.
        uintptr_t cache_map = 0, src_map = 0;
        if (want_cache && sreq.size &&
            zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                        0, cache_vmo, 0, sreq.size, &cache_map) != ZX_OK)
            cache_map = 0;
        if (sreq.size && (basic.rights & ZX_RIGHT_MAP) &&
            zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_REQUIRE_NON_RESIZABLE,
                        0, src_h, 0, sreq.size, &src_map) != ZX_OK)
            src_map = 0;
        rc = fl_store_verified(sreq.id, sreq.size, sreq.label_len ? sreq.label : NULL, sreq.label_len,
                               fl_volume_vmo_buf, fl_volume_cmp_buf, FL_VOLUME_VMO_IO_SIZE,
                               src_map ? NULL : fl_zx_vmo_read_cb,
                               src_map ? (void *)src_map : (void *)&src_h,
                               want_cache && !cache_map ? fl_zx_vmo_write_cb : NULL,
                               cache_map ? (void *)cache_map : want_cache ? (void *)&cache_vmo : NULL,
                               &info);
        if (src_map)
            zx_vmar_unmap(zx_vmar_root_self(), src_map, sreq.size);
        if (cache_map && zx_vmar_unmap(zx_vmar_root_self(), cache_map, sreq.size) && !rc) {
            timed_io(6, sreq.id, 0, NULL, 0);
            rc = -EIO;
        }
        if (rc) {
            if (cache_vmo) {
                zx_handle_close(cache_vmo);
                cache_vmo = 0;
            }
            goto done;
        }
        if (volume_file_expired(sreq.sent_ns, zx_deadline_after(0))) {
            timed_io(6, sreq.id, 0, NULL, 0);
            rc = -ETIMEDOUT;
            goto done;
        }
        if (want_cache) {
            if (zx_handle_replace(cache_vmo, FL_VOLUME_CACHE_VMO_RIGHTS, &cache_vmo)) {
                cache_vmo = 0;
                timed_io(6, sreq.id, 0, NULL, 0);
                rc = -EIO;
                goto done;
            }
            out_handle = cache_vmo;
            out_handles = 1;
        }
        rep.info = info;
        out_size = FL_VOLUME_COMBINED_REPLY_BYTES;
    } else if (req->op == FL_VOLUME_READ_PIN && bytes == sizeof(struct fl_volume_vmo_request)) {
        struct fl_volume_vmo_request vreq;
        memcpy(&vreq, req, sizeof vreq);
        zx_info_handle_basic_t basic;
        uint64_t capacity = 0;
        if (!vreq.id || vreq.offset || vreq.vmo_offset || vreq.len > FL_VOLUME_COMBINED_MAX ||
            zx_object_get_info(rx_handles[0], ZX_INFO_HANDLE_BASIC, &basic, sizeof basic, NULL, NULL) ||
            basic.type != ZX_OBJ_TYPE_VMO || !(basic.rights & ZX_RIGHT_WRITE) ||
            zx_vmo_get_size(rx_handles[0], &capacity) || vreq.len > capacity)
            goto done;
        struct fl_volume_pin_info info = {0};
        rc = fl_read_pin_verified(vreq.id, vreq.len, fl_volume_vmo_buf, FL_VOLUME_VMO_IO_SIZE,
                                  fl_zx_vmo_write_cb, &rx_handles[0], &info);
        if (rc)
            goto done;
        rep.info = info;
        out_size = FL_VOLUME_COMBINED_REPLY_BYTES;
    } else {
        rc = -EINVAL;
    }
done:
    for (uint32_t i = 0; i < handles; ++i)
        zx_handle_close(rx_handles[i]);
    if (rc) {
        if (cache_vmo && cache_vmo != out_handle)
            zx_handle_close(cache_vmo);
        rep.result = (int32_t)(rc >= -4095 ? rc : -EIO);
        out_size = 2 * sizeof(uint32_t);
        out_handle = 0;
        out_handles = 0;
    } else {
        rep.result = 0;
    }
    zx_status_t st = timed_reply(ch, 0, &rep, (uint32_t)out_size,
                                      out_handle ? &out_handle : NULL, out_handles);
    // Channel write consumes the cache handle even on failure.
    if (st && !rc && req->op == FL_VOLUME_STORE_FILE)
        timed_io(6, req->id, 0, NULL, 0);
    return st;
}

// Consumes (closes) vmo on every path. Maps in this process and copies through
// a local 256 KiB buffer so fl_volume_io only ever sees native pointers.
static long fl_volume_vmo_serve(unsigned op, uint64_t id, uint64_t offset,
                                uint64_t vmo_offset, size_t len, zx_handle_t vmo) {
    if (vmo == ZX_HANDLE_INVALID)
        return -EINVAL;
    long rc = -EINVAL;
    uintptr_t addr = 0;
    size_t map_len = 0, delta = 0;
    zx_info_handle_basic_t basic;
    uint64_t capacity = 0;
    zx_rights_t need = op == FL_VOLUME_READ_VMO ?
        (ZX_RIGHT_READ | ZX_RIGHT_WRITE | ZX_RIGHT_MAP) :
        (ZX_RIGHT_READ | ZX_RIGHT_MAP);
    if (!valid(op, id, offset, len) || vmo_offset > (uint64_t)INT64_MAX - len ||
        zx_object_get_info(vmo, ZX_INFO_HANDLE_BASIC, &basic, sizeof basic, NULL, NULL) ||
        basic.type != ZX_OBJ_TYPE_VMO || (basic.rights & need) != need ||
        zx_vmo_get_size(vmo, &capacity) || vmo_offset > capacity || len > capacity - vmo_offset) {
        rc = -EINVAL;
        goto out;
    }
    size_t page = zx_system_get_page_size();
    size_t map_off = (size_t)(vmo_offset & ~((uint64_t)page - 1));
    delta = (size_t)(vmo_offset - map_off);
    map_len = delta + len;
    zx_vm_option_t perm = op == FL_VOLUME_READ_VMO ? (ZX_VM_PERM_READ | ZX_VM_PERM_WRITE) : ZX_VM_PERM_READ;
    if (zx_vmar_map(zx_vmar_root_self(), perm, 0, vmo, map_off, map_len, &addr) != ZX_OK) {
        rc = -EIO;
        goto out;
    }
    unsigned char *base = (unsigned char *)addr + delta;
    rc = 0;
    for (size_t pos = 0; pos < len;) {
        if (volume_file_expired(vol_time.sent, zx_deadline_after(0))) {
            rc = -ETIMEDOUT;
            break;
        }
        size_t want = len - pos < sizeof fl_volume_vmo_buf ? len - pos : sizeof fl_volume_vmo_buf;
        long n;
        if (op == FL_VOLUME_READ_VMO) {
            n = timed_io(3, id, offset + pos, fl_volume_vmo_buf, want);
            if (n <= 0 || n > (long)want) {
                rc = n < 0 ? n : -EIO;
                break;
            }
            if (volume_file_expired(vol_time.sent, zx_deadline_after(0))) {
                rc = -ETIMEDOUT;
                break;
            }
            memcpy(base + pos, fl_volume_vmo_buf, (size_t)n);
        } else {
            memcpy(fl_volume_vmo_buf, base + pos, want);
            if (volume_file_expired(vol_time.sent, zx_deadline_after(0))) {
                rc = -ETIMEDOUT;
                break;
            }
            n = timed_io(2, id, offset + pos, fl_volume_vmo_buf, want);
            if (n <= 0 || n > (long)want) {
                rc = n < 0 ? n : -EIO;
                break;
            }
        }
        pos += (size_t)n;
    }
    if (!rc && volume_file_expired(vol_time.sent, zx_deadline_after(0)))
        rc = -ETIMEDOUT;
    if (rc < -4095 || rc > 0)
        rc = -EIO;
out:
    if (map_len)
        zx_vmar_unmap(zx_vmar_root_self(), addr, map_len);
    zx_handle_close(vmo);
    return rc;
}

#ifdef FL_CORE_LAUNCH
// Sample only validated file traffic. Service threads retain their own
// clocks. Cross-worker totals are approximate at the reporting boundary.
static void pin_timing(unsigned op, uint64_t object, int result) {
    static struct counters {
        _Atomic uint64_t queue, native, metadata;
        _Atomic unsigned n, slow;
    } totals[3];
    struct counters *p = &totals[op == FL_VOLUME_PIN_INFO ? 0 :
                                 op == FL_VOLUME_ENABLE_PIN ? 1 : 2];
    uint64_t start = vol_time.start, sent = vol_time.sent;
    if (!sent || sent > start)
        return;
    uint64_t q = start - sent, m = vol_time.io[1], native = vol_time.io[0] - m;
    uint64_t aq = atomic_fetch_add_explicit(&p->queue, q, memory_order_relaxed) + q;
    uint64_t an = atomic_fetch_add_explicit(&p->native, native, memory_order_relaxed) + native;
    uint64_t am = atomic_fetch_add_explicit(&p->metadata, m, memory_order_relaxed) + m;
    unsigned n = atomic_fetch_add_explicit(&p->n, 1, memory_order_relaxed) + 1;
    if (n != 1 && n % 512 && (q + native + m < 100000000 ||
            atomic_fetch_add_explicit(&p->slow, 1, memory_order_relaxed) >= 8))
        return;
    char line[320];
    int len = snprintf(line, sizeof line,
        "FL_PIN_TIME op=%u object=%llu ms=%llu n=%u rc=%d queue_us=%llu native_us=%llu meta_us=%llu sum_queue_us=%llu sum_native_us=%llu sum_meta_us=%llu\n",
        op, (unsigned long long)object, (unsigned long long)sent / 1000000, n, result,
        (unsigned long long)q / 1000, (unsigned long long)native / 1000,
        (unsigned long long)m / 1000, (unsigned long long)aq / 1000,
        (unsigned long long)an / 1000, (unsigned long long)am / 1000);
    if (len > 0 && (size_t)len < sizeof line)
        zx_debug_write(line, (size_t)len);
}
#endif

static int dispatch_volume(zx_handle_t ch, struct request *req, uint32_t bytes,
                           zx_handle_t *rx_handles, uint32_t handles) {
    zx_status_t status;
    if (bytes >= 8 && (req->op == FL_VOLUME_STORE_FILE || req->op == FL_VOLUME_READ_PIN))
        return fl_volume_serve_combined(ch, req, bytes, rx_handles, handles);
    if (bytes >= 8 && (req->op == FL_VOLUME_READ_VMO || req->op == FL_VOLUME_WRITE_VMO)) {
        struct fl_volume_vmo_request vreq = {0};
        size_t copy = bytes < sizeof vreq ? bytes : sizeof vreq;
        memcpy(&vreq, req, copy);
        struct reply vrep = {.txid = req->txid, .result = -EINVAL};
        if (bytes == sizeof vreq && handles == 1 && req->txid) {
            vrep.result = (int32_t)fl_volume_vmo_serve(vreq.op, vreq.id, vreq.offset,
                                                       vreq.vmo_offset, (size_t)vreq.len, rx_handles[0]);
            handles = 0; // rx_handles[0] closed by fl_volume_vmo_serve
        }
        if (handles)
            zx_handle_close_many(rx_handles, handles);
        return timed_reply(ch, 0, &vrep, REPLY_SIZE, NULL, 0);
    }
    if (handles || bytes < sizeof req->txid || !req->txid) {
        if (handles)
            zx_handle_close_many(rx_handles, handles);
        fl_crypt_clear(req->bytes, sizeof(struct fl_crypt_packet));
        // Never propagate a per-packet protocol error to the server's main loop.
        if (bytes >= sizeof(uint32_t) && req->txid) {
            struct { uint32_t txid; int32_t result; } bad = {req->txid, -EINVAL};
            (void)timed_reply(ch, 0, &bad, sizeof bad, NULL, 0);
        }
        return ZX_OK;
    }
    struct reply rep = {.txid = req->txid, .result = -EINVAL};
    size_t size = REPLY_SIZE;
    int stored_small = 0;
#ifdef FL_CORE_LAUNCH
    int trace_pin = 0;
#endif
    if (bytes >= REQUEST_SIZE && valid(req->op, req->id, req->offset, req->len) &&
        bytes == REQUEST_SIZE + (input(req->op) ? req->len : 0) && valid_payload(req)) {
        void *data = input(req->op) ? req->bytes : rep.bytes;
        struct fl_usb_op usb;
        if (req->op == 16) {
            memcpy(&usb, req->bytes, sizeof usb);
            data = &usb;
        }
#ifdef FL_CORE_LAUNCH
        trace_pin = seal_with_pin(req->op) || req->op == FL_VOLUME_PIN_INFO;
#endif
        int size_query = fl_ext4_size_query(req->op, data);
        long rc;
        if (req->op == FL_VOLUME_STORE_SMALL) {
            rc = fl_store_small(req->id, req->bytes, rep.bytes, req->len);
            if (rc >= 0 && volume_file_expired(req->sent_ns, zx_deadline_after(0))) {
                timed_io(6, req->id, 0, NULL, 0);
                rc = -ETIMEDOUT;
            }
            stored_small = rc >= 0;
        } else if (seal_with_pin(req->op)) {
            rc = fl_seal_and_sample(req->op, req->id, data, req->len, rep.bytes);
        } else if (req->op == FL_VOLUME_PIN_INFO) {
            rc = fl_pin_metadata(req->id, rep.bytes);
        } else if (req->op == FL_VOLUME_TEE) {
#ifdef FL_TEE_PORT
            if (req->id >= FL_STORE_OBJECT_CREATE && req->id <= FL_STORE_OBJECT_REPLACE) {
                rc = store_object_packet(req->id, (const struct fl_store_object_packet *)req->bytes, req->len,
                                         (struct fl_store_object_reply *)rep.bytes);
            } else {
                uint32_t id[3];
                memcpy(id, req->bytes, sizeof id);
                rc = store_issue(req->id, id, rep.bytes);
            }
#else
            rc = -ENOSYS;
#endif
        } else {
            rc = timed_io(req->op, req->id, req->offset, data, req->len);
        }
        if (req->op == FL_VOLUME_CRYPT && !rc)
            memcpy(rep.bytes, req->bytes, fl_crypt_response_size(req->id));
        if (req->op == 16 && !rc)
            memcpy(rep.bytes, &usb, sizeof usb);
        rep.result = valid_result(req->op, req->len, rc) ? rc : -EIO;
        size = reply_size(req->op, req->id, rep.result, size_query);
        if (!size_query && data != rep.bytes) {
            if (!rep.result && fl_ext4_fixed_reply(req->op))
                memcpy(rep.bytes, data, fl_ext4_fixed_reply(req->op));
            else if (rep.result > 0 && fl_ext4_var_reply(req->op))
                memcpy(rep.bytes, data, (size_t)rep.result);
            else if (rep.result > 0 && req->op == FL_VOLUME_QUOTACTL)
                memcpy(rep.bytes, data, (size_t)rep.result);
        }
    }
    if (bytes >= REQUEST_SIZE && req->op == FL_VOLUME_CRYPT)
        fl_crypt_clear(req->bytes, sizeof(struct fl_crypt_packet));
    status = timed_reply(ch, 0, &rep, size, NULL, 0);
#ifdef FL_CORE_LAUNCH
    if (trace_pin)
        pin_timing(req->op, req->id, rep.result);
#endif
    if (status && stored_small)
        timed_io(6, req->id, 0, NULL, 0);
    if (bytes >= REQUEST_SIZE && req->op == FL_VOLUME_TEE &&
        req->id >= FL_STORE_OBJECT_CREATE && req->id <= FL_STORE_OBJECT_REPLACE) {
        fl_store_clear(req, sizeof *req);
        fl_store_clear(&rep, sizeof rep);
    } else if (bytes >= REQUEST_SIZE && (req->op == FL_VOLUME_TEE || req->op == FL_VOLUME_CRYPT)) {
        fl_crypt_clear(rep.bytes, sizeof(struct fl_crypt_packet));
    }
    return status;
}
#if defined(FL_CORE_LAUNCH) || defined(FL_VOLUME_CONTROL_TEST)
// No use of vol_time or bulk staging buffers on the kernel control thread.
static size_t control_dispatch(struct request *req, uint32_t bytes, uint32_t handles,
                               uint64_t now, struct reply *rep) {
    rep->txid = req->txid;
    rep->result = -EINVAL;
    if (handles || bytes < REQUEST_SIZE || !volume_control_op(req->op) ||
        !valid(req->op, req->id, req->offset, req->len) ||
        bytes != REQUEST_SIZE + (input(req->op) ? req->len : 0) || !valid_payload(req))
        return REPLY_SIZE;
    if (expired_control(req->op, req->sent_ns, now)) {
        rep->result = -ETIMEDOUT;
        return REPLY_SIZE;
    }
    void *data = input(req->op) ? req->bytes : rep->bytes;
    long rc = fl_volume_io(req->op, req->id, req->offset, data, req->len);
    if (req->op == FL_VOLUME_CRYPT && !rc)
        memcpy(rep->bytes, data, fl_crypt_response_size(req->id));
    rep->result = valid_result(req->op, req->len, rc) ? rc : -EIO;
    return reply_size(req->op, req->id, rep->result, 0);
}
#endif
#ifdef FL_CORE_LAUNCH
static zx_handle_t control_server, control_event;
static int control_main(void *unused) {
    (void)unused;
    // One kernel task owns these buffers and every uevent subscription.
    static struct request req;
    static struct reply rep;
    zx_wait_item_t wait[] = {
        {control_event, ZX_USER_SIGNAL_0, 0},
        {control_server, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED, 0}
    };
    for (;;) {
        wait[0].pending = wait[1].pending = 0;
        if (zx_object_wait_many(wait, 2, ZX_TIME_INFINITE) || wait[0].pending ||
            !(wait[1].pending & ZX_CHANNEL_READABLE))
            break;
        zx_handle_t rx[ZX_CHANNEL_MAX_MSG_HANDLES];
        uint32_t bytes, handles;
        int st = zx_channel_read(control_server, ZX_CHANNEL_READ_MAY_DISCARD, &req, rx,
                                 sizeof req, ZX_CHANNEL_MAX_MSG_HANDLES, &bytes, &handles);
        if (st == ZX_ERR_SHOULD_WAIT || st == ZX_ERR_BUFFER_TOO_SMALL)
            continue;
        if (st)
            break;
        if (handles)
            zx_handle_close_many(rx, handles);
        if (bytes < sizeof req.txid || !req.txid)
            continue;
        uint64_t start = zx_clock_get_monotonic();
        size_t len = control_dispatch(&req, bytes, handles, start, &rep);
        st = zx_channel_write(control_server, 0, &rep, len, NULL, 0);
        if (bytes >= REQUEST_SIZE && req.op == FL_VOLUME_CRYPT) {
            fl_crypt_clear(req.bytes, sizeof(struct fl_crypt_packet));
            fl_crypt_clear(rep.bytes, sizeof(struct fl_crypt_packet));
        }
        if (st == ZX_ERR_PEER_CLOSED)
            break;
        uint64_t end = zx_clock_get_monotonic();
        if (bytes >= REQUEST_SIZE && start >= req.sent_ns && end - req.sent_ns >= 100000000) {
            char line[176];
            int n = snprintf(line, sizeof line,
                "FL_VOL_CTRL op=%u sent_ns=%llu queue_ms=%llu service_ms=%llu rc=%d transport=%d\n",
                req.op, (unsigned long long)req.sent_ns, (unsigned long long)(start - req.sent_ns)/1000000,
                (unsigned long long)(end - start)/1000000, rep.result, st);
            if (n > 0 && (size_t)n < sizeof line)
                zx_debug_write(line, n);
        }
    }
    zx_handle_close(control_server);
    zx_object_signal(control_event, 0, ZX_USER_SIGNAL_1);
    return 0;
}

extern int fl_volume_kernel_thread(int (*entry)(void *));
int fl_volume_control_start(zx_handle_t *client) {
    int rc = zx_event_create(0, &control_event);
    if (rc)
        return rc;
    rc = zx_channel_create(0, &control_server, client);
    if (!rc) {
        rc = fl_volume_kernel_thread(control_main);
        if (rc >= 0) {
            static const char msg[] = "FL_VOL_CTRL started\n";
            zx_debug_write(msg, sizeof msg - 1);
            return 0;
        }
        zx_handle_close(control_server);
        zx_handle_close(*client);
        *client = 0;
    }
    zx_handle_close(control_event);
    control_event = 0;
    return rc;
}
int fl_volume_control_stop(void) {
    int rc = zx_object_signal(control_event, 0, ZX_USER_SIGNAL_0);
    if (!rc)
        rc = zx_object_wait_one(control_event, ZX_USER_SIGNAL_1, zx_deadline_after(5000000000LL), NULL);
    if (!rc)
        zx_handle_close(control_event);
    return rc;
}
#endif

int fl_volume_serve_one(zx_handle_t ch) {
    struct request req;
    zx_handle_t rx_handles[ZX_CHANNEL_MAX_MSG_HANDLES];
    uint32_t bytes, handles;
    zx_status_t status = zx_channel_read(ch, ZX_CHANNEL_READ_MAY_DISCARD, &req, rx_handles,
                                         sizeof req, ZX_CHANNEL_MAX_MSG_HANDLES, &bytes, &handles);
    if (status != ZX_OK)
        return status == ZX_ERR_BUFFER_TOO_SMALL ? ZX_OK : status;
    uint64_t start = zx_deadline_after(0);
    uint64_t sent = bytes >= 16 ? req.sent_ns : 0;
    volume_begin(bytes >= 4 ? req.txid : 0, bytes >= 8 ? req.op : 0, start, sent);
    // Drop queued bulk transfers before touching an expired caller's
    // VMO. Preserve FIFO execution of cleanup, rollback and close requests.
    int stale_control = bytes >= 16 && expired_control(req.op, sent, start);
    int stale_bulk = volume_file_expired(sent, start) &&
                     (req.op == FL_EXT4_STAT || req.op == FL_EXT4_STATFS ||
                      req.op == FL_EXT4_XGET || req.op == FL_EXT4_XLIST ||
                      req.op == FL_VOLUME_STORE_FILE || req.op == FL_VOLUME_STORE_SMALL ||
                      seal_with_pin(req.op) || req.op == FL_VOLUME_READ_PIN || req.op == FL_VOLUME_PIN_INFO ||
                      req.op == FL_VOLUME_READ_VMO || req.op == FL_VOLUME_WRITE_VMO);
#ifdef FL_CORE_LAUNCH
    // A malformed request on the file lane must not race control state.
    if (bytes >= 8 && req.txid && volume_control_op(req.op)) {
        if (handles)
            zx_handle_close_many(rx_handles, handles);
        struct { uint32_t txid; int32_t result; } bad = {req.txid, -EINVAL};
        status = timed_reply(ch, 0, &bad, REPLY_SIZE, NULL, 0);
    } else
#endif
    if (bytes >= 16 && req.txid && (stale_control || stale_bulk)) {
        if (handles)
            zx_handle_close_many(rx_handles, handles);
        struct { uint32_t txid; int32_t result; } expired = {.txid = req.txid, .result = -ETIMEDOUT};
        status = timed_reply(ch, 0, &expired, REPLY_SIZE, NULL, 0);
    } else {
        status = dispatch_volume(ch, &req, bytes, rx_handles, handles);
    }
    volume_end(start, sent, status);
    if (status != ZX_OK && status != ZX_ERR_PEER_CLOSED)
        status = ZX_OK;
    return status;
}
#endif

#if defined(FL_CORE_LAUNCH) && defined(FL_VOLUME_SERVER)
#include "volume-bulk-workers.inc"
#endif
