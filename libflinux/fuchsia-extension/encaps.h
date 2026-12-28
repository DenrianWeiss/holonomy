// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

// Huawei libsec/encaps_common_struct.h, libhmencaps/encaps_str2int.cfg.
// Never store a guest pointer. Keys without a registered handler, including
// the kernel test keys, cannot confer privileges.
enum { EC_SYS = 3, EC_HAP = 4, EC_AFTER_EXEC = 7, EC_BOOL = 1, EC_INT = 2,
       EC_BOOLS = 11, EC_INTS = 12, EC_BYTES = 13, EC_MAX = 64, EC_BYTES_MAX = 512 };
enum { EC_FORK_COUNT = 13, EC_FORT_EXEC = 17, EC_FORT_INTERFACE = 27, EC_NET_RAW = 10000 };
struct encaps_key { const char *name; unsigned id; };
static const struct encaps_key encaps_keys[] = {
    {"ohos.filesystem.dfs", 11},
    {"ohos.fileguard.rwdev", 12},
    {"ohos.encaps.fork.count", 13},
    {"ohos.encaps.fork.source", 14},
    {"ohos.permission.kernel.ALLOW_WRITABLE_CODE_MEMORY", 15},
    {"ohos.permission.kernel.DISABLE_CODE_MEMORY_PROTECTION", 16},
    {"ohos.permission.kernel.ALLOW_EXECUTABLE_FORT_MEMORY", 17},
    {"ohos.permission.kernel.DISABLE_GOTPLT_RO_PROTECTION", 18},
    {"ohos.permission.kernel.SUPPORT_PLUGIN", 19},
    {"ohos.permission.kernel.AUTH_AUDIT_EVENT", 20},
    {"ohos.permission.kernel.ALLOW_APP_CODE_DECRYPT", 21},
    {"ohos.permission.kernel.CODE_PROTECT_MANAGE", 22},
    {"ohos.permission.kernel.READ_PROTECT_RANGE", 23},
    {"ohos.permission.kernel.IGNORE_LIBRARY_VALIDATION", 24},
    {"ohos.permission.kernel.LOAD_INDEPENDENT_LIBRARY", 25},
    {"ohos.permission.kernel.EXEMPT_ANONYMOUS_EXECUTABLE_MEMORY", 26},
    {"ohos.permission.kernel.ALLOW_USE_JITFORT_INTERFACE", 27},
    {"ohos.permission.kernel.LOAD_CERTSIGN_LIBRARY_FOR_WEB", 28},
    {"ohos.permission.kernel.SUPPORT_LOCAL_PLUGIN", 29},
    {"ohos.permission.kernel.NET_RAW", 10000},
    {"ohos.permission.kernel.DEBUGGER", 10001},
    {"ohos.permission.kernel.ALLOW_DEBUG", 10002},
};
enum { EC_KEYS = sizeof encaps_keys / sizeof *encaps_keys };
struct encaps_entry {
    uint16_t id, type, len;
    union { uint64_t integer; uint8_t bytes[EC_BYTES_MAX]; } value;
};
struct encaps_state {
    unsigned origin, type, flags, assigned, count;
    struct encaps_entry entries[EC_KEYS];
};
extern struct encaps_state fl_encaps;

static inline const struct encaps_entry *encaps_find(const struct encaps_state *s, unsigned id) {
    if (!id || !s->assigned || s->count > EC_KEYS || id == EC_NET_RAW)
        return NULL; // NET_RAW additionally requires explicit flag activation.
    for (unsigned i = 0; i < s->count; ++i)
        if (s->entries[i].id == id)
            return &s->entries[i];
    return NULL;
}

static inline int encaps_enabled(const struct encaps_state *s, unsigned id) {
    const struct encaps_entry *e = encaps_find(s, id);
    return e && e->type == EC_BOOL && e->value.integer == 1;
}

static inline unsigned encaps_fork_limit(const struct encaps_state *s) {
    const struct encaps_entry *e = encaps_find(s, EC_FORK_COUNT);
    return e && e->type == EC_INT && e->value.integer && e->value.integer <= UINT32_MAX ?
           (unsigned)e->value.integer : UINT32_MAX;
}

// The supervisor owns this field. Even a second fork of an unexec'd child
// cannot transfer the creator's authority to assign new permissions.
static inline void encaps_inherit(struct encaps_state *dst, const struct encaps_state *src,
                                  int init_child, int app_child) {
    *dst = *src;
    dst->origin = init_child ? EC_SYS : app_child ? EC_HAP : 0;
}
static inline void encaps_exec(struct encaps_state *s) {
    s->origin = 0;
    if (s->type)
        s->type = EC_AFTER_EXEC;
}
