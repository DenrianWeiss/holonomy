// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <stddef.h>

// Native providers call the private storage adapter directly, in process.
#if defined(__Fuchsia__) || defined(IZ_NATIVE_STORE)
#define IZ_DIRECT_STORE 1
int store_issue_object(unsigned, uint32_t, const void *, size_t, void *, size_t *);
#endif

// Legacy action numbers are retained for interoperability. The guest cannot select a host path or
// supply the master key. Legacy actions operate on fixed 64-byte FBEX records.
// Object actions bind a service domain and binary identifier to variable data.
enum { FL_STORE_CREATE = 1, FL_STORE_LOCK = 2, FL_STORE_PROBE = 3, FL_STORE_TEST_VOLUME = 4,
       FL_STORE_OBJECT_CREATE = 5, FL_STORE_OBJECT_LOAD = 6, FL_STORE_OBJECT_DESTROY = 7,
       FL_STORE_OBJECT_REPLACE = 8 };
enum { FL_STORE_OK, FL_STORE_EXISTS, FL_STORE_DENIED, FL_STORE_ERROR, FL_STORE_SHORT, FL_STORE_MISSING };
enum { FL_STORE_DOMAIN_HUKS = 1, FL_STORE_DOMAIN_ACCOUNT = 2,
       FL_STORE_DOMAIN_COMPANION = 3, FL_STORE_DOMAIN_DEVICE = 4 };
enum { FL_STORE_MAX_OBJECT_ID = 1024, FL_STORE_MAX_OBJECT_DATA = 1u << 20,
       FL_STORE_OBJECT_CHUNK = 3000 };
struct fl_store_object_packet {
    uint64_t transaction, offset;
    uint32_t domain, peer_pid, id_size, input_size, capacity, chunk_size;
    uint8_t bytes[FL_STORE_OBJECT_CHUNK];
};
struct fl_store_object_reply {
    uint32_t required, chunk_size;
    uint8_t bytes[FL_STORE_OBJECT_CHUNK];
};
#define FL_STORE_OBJECT_REQUEST_SIZE offsetof(struct fl_store_object_packet, bytes)
_Static_assert(sizeof(struct fl_store_object_reply) <= 4096, "TEE object volume reply");
#define FL_STORE_MAGIC 0x31534c46u
struct fl_store_request {
    uint32_t magic, serial, action, double_id, single_id, status;
};
struct fl_store_response {
    uint32_t magic, serial, result, reserved;
    uint8_t fresh[64];
};
_Static_assert(sizeof(struct fl_store_request) == 24 && sizeof(struct fl_store_response) == 80,
               "TEE private wire ABI");
static inline void fl_store_clear(void *ptr, size_t n) {
    volatile uint8_t *p = ptr;
    while (n--)
        *p++ = 0;
}

#ifdef FL_FSCRYPT_RESTART
struct fl_test_volume_request {
    struct fl_store_request header;
    uint8_t uuid[16];
};
_Static_assert(sizeof(struct fl_test_volume_request) == 40, "volume request ABI");
#endif
