// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <string.h>

// HarmonyOS ARM64, verified against libtokensetproc_shared.z.so and
// OH security_access_token 17d88bfb, token_setproc/src/spm_setproc.c.
#define FL_SPM_ADD       0xc0084110u
#define FL_SPM_SET       0xc0084111u
#define FL_SPM_GET       0x80d84112u
#define FL_SPM_REMOVE    0x40044113u
#define FL_SPM_UID_SET   0x400c4114u
#define FL_SPM_UID_GET   0x80104115u
#define FL_SPM_TOKEN_SET 0x400c4116u
#define FL_SPM_TOKEN_GET 0x80104117u
#define FL_SPM_CLEAR     0x40044118u
#define FL_SPM_VERSION   0x80044119u

enum { SPM_VERSION = 1, SPM_BATCH = 50, SPM_NAME = 256, SPM_PERMS = 8192,
       SPM_EXTRA = 4096, SPM_BYTES = SPM_NAME + SPM_PERMS + SPM_EXTRA, SPM_SPAWNERS = 5 };

struct spm_fields {
    uint32_t version, uid, token, attr, index, name_size;
    uint64_t name_offset;
    uint16_t apl, distribution;
    uint32_t id_type;
    uint64_t owner;
    uint32_t perm_size, extra_size;
    uint64_t perm_offset, extra_offset;
};
struct spm_entry {
    struct spm_fields f;
    uint64_t content;
    uint32_t reserved[32];
};
struct spm_batch { uint8_t count, failed, pad[6]; };
struct spm_query { uint32_t token, pad; struct spm_entry entry; };
struct spm_ref_op { uint8_t op, pad[3]; uint32_t key, spawn; };
struct spm_ref_query { uint32_t key, pad; uint64_t count; };
_Static_assert(sizeof(struct spm_entry) == 208 && offsetof(struct spm_entry, content) == 72 &&
               sizeof(struct spm_batch) == 8 && sizeof(struct spm_query) == 216 &&
               sizeof(struct spm_ref_op) == 12 && sizeof(struct spm_ref_query) == 16, "SPM v1 ABI");

// Only copied values travel through the guest's Zircon registry channel.
struct spm_call {
    uint32_t cmd, key, spawn, op;
    uint64_t count;
    struct spm_fields f;
    unsigned char data[SPM_BYTES];
};
static inline int spm_command(unsigned cmd) {
    switch (cmd) {
    case FL_SPM_ADD: case FL_SPM_SET: case FL_SPM_GET: case FL_SPM_REMOVE:
    case FL_SPM_UID_SET: case FL_SPM_UID_GET: case FL_SPM_TOKEN_SET:
    case FL_SPM_TOKEN_GET: case FL_SPM_CLEAR: case FL_SPM_VERSION:
        return 1;
    default: return 0;
    }
}

static inline int spm_layout(const struct spm_fields *f) {
    if (f->version != SPM_VERSION || !f->name_size || f->name_size > SPM_NAME ||
        !f->perm_size || f->perm_size > SPM_PERMS || f->extra_size > SPM_EXTRA ||
        f->name_offset || f->perm_offset != f->name_size ||
        f->extra_offset != (uint64_t)f->name_size + f->perm_size)
        return -EINVAL;
    return (int)(f->extra_offset + f->extra_size);
}

enum spm_role { SPM_NONE, SPM_INIT, SPM_SERVICE, SPM_FOUNDATION, SPM_SPAWN_BASE = 10 };
static inline unsigned spm_role_of(unsigned pid, unsigned uid, const char *domain) {
    if (pid == 1 && !uid && !strcmp(domain, "u:r:init:s0"))
        return SPM_INIT;
    if (pid <= 1)
        return SPM_NONE;
    if (uid == 3020 && !strcmp(domain, "u:r:accesstoken_service:s0"))
        return SPM_SERVICE;
    if (uid == 5523 && !strcmp(domain, "u:r:foundation:s0"))
        return SPM_FOUNDATION;
    // startup_appspawn modules/spm/spm.c RunModeToSpawnId().
    static const char *const labels[] = {"u:r:appspawn:s0", "u:r:nwebspawn:s0",
        "u:r:nativespawn:s0", "u:r:cjappspawn:s0", "u:r:hybridspawn:s0"};
    for (unsigned i = 0; i < SPM_SPAWNERS; ++i)
        if (uid == (i == 1 ? 3081u : 0u) && !strcmp(domain, labels[i]))
            return SPM_SPAWN_BASE + i + 1;
    return SPM_NONE;
}
