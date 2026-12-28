// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <stddef.h>
#define FL_CRYPT_READY 1u
// Supervisor-only operations. Never accepted as guest ioctl numbers.
#define FL_CRYPT_LINK 2u
#define FL_CRYPT_UNLINK 3u
#define FL_CRYPT_CLOSE 4u
struct fl_app_claim {
    uint64_t publisher;
    uint32_t user, reserved;
    uint8_t id[8], raw[64];
};
static inline int fl_app_command(unsigned cmd) {
    return cmd == FL_CRYPT_LINK || cmd == FL_CRYPT_UNLINK || cmd == FL_CRYPT_CLOSE;
}
#define FL_FSCRYPT_ADD        0xc0506617u
#define FL_FSCRYPT_REMOVE     0xc0406618u
#define FL_FSCRYPT_REMOVE_ALL 0xc0406619u
#define FL_FSCRYPT_STATUS     0xc080661au
struct fl_crypt_spec {
    uint32_t type, reserved;
    uint8_t selector[32];
};
struct fl_crypt_add {
    struct fl_crypt_spec spec;
    uint32_t raw_size, key_id, reserved[8];
};
struct fl_crypt_remove {
    struct fl_crypt_spec spec;
    uint32_t flags, reserved[5];
};
struct fl_crypt_status {
    struct fl_crypt_spec spec;
    uint32_t reserved[6], status, flags, users, out_reserved[13];
};
_Static_assert(sizeof(struct fl_crypt_spec) == 40 && sizeof(struct fl_crypt_add) == 80 &&
               sizeof(struct fl_crypt_remove) == 64 && sizeof(struct fl_crypt_status) == 128 &&
               offsetof(struct fl_crypt_add, raw_size) == 40 &&
               offsetof(struct fl_crypt_status, status) == 64, "arm64 fscrypt key ioctl ABI");

static inline int fscrypt_key_command(unsigned cmd) {
    return cmd == FL_FSCRYPT_ADD || cmd == FL_FSCRYPT_REMOVE ||
           cmd == FL_FSCRYPT_REMOVE_ALL || cmd == FL_FSCRYPT_STATUS;
}


struct fl_crypt_packet { _Alignas(8) uint8_t bytes[144]; };
_Static_assert(sizeof(struct fl_crypt_packet) == 144, "bounded fscrypt input");
static inline int fl_crypt_command(unsigned cmd) {
    return cmd == FL_CRYPT_READY || fl_app_command(cmd) || fscrypt_key_command(cmd);
}
static inline size_t fl_crypt_response_size(unsigned cmd) {
    if (cmd == FL_FSCRYPT_ADD) return sizeof(struct fl_crypt_add);
    if (cmd == FL_FSCRYPT_STATUS) return sizeof(struct fl_crypt_status);
    if (cmd == FL_FSCRYPT_REMOVE || cmd == FL_FSCRYPT_REMOVE_ALL)
        return sizeof(struct fl_crypt_remove);
    return 0;
}
static inline void fl_crypt_clear(void *ptr, size_t len) {
    volatile uint8_t *p = ptr;
    while (len--) *p++ = 0;
}
