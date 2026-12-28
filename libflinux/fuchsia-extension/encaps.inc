// SPDX-License-Identifier: GPL-2.0-only
#include "encaps.h"
#include <stdlib.h>

// Huawei vfs_dev_encaps.h and OpenHarmony encaps_static.c/appspawn_encaps.c.
// All calls run under the guest process gate. The fork snapshot conveys the
// origin; neither an inherited descriptor nor a label suffices by itself.
static const struct file encaps_node = {"/dev/encaps", NULL, 0, 0020600};
struct encaps_state fl_encaps;
struct encaps_user { uint64_t entries; uint32_t count, pad; };
struct encaps_item { char key[64]; uint32_t type, pad; uint64_t value; uint32_t len, tail; };
_Static_assert(sizeof(struct encaps_user) == 16 && sizeof(struct encaps_item) == 88 &&
               offsetof(struct encaps_item, value) == 72, "arm64 encaps ABI");

static int encaps_access(void) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    const char *ctx = guest_domain();
    if (pid <= 1 || uid || guest_real_uid() || !ctx || !exe_path)
        return -EACCES;
    if (fl_encaps.origin == EC_SYS && fl_session_parent() == 1 &&
        !strcmp(exe_path, "/system/bin/init") &&
        (!strcmp(ctx, "u:r:init:s0") || !strcmp(ctx, "u:r:chipset_init:s0")))
        return 0;
    if (fl_encaps.origin == EC_HAP && !strcmp(exe_path, "/system/bin/appspawn") &&
        !strcmp(ctx, "u:r:appspawn:s0"))
        return 0;
    return -EACCES;
}

static int encaps_insert(struct encaps_state *s, const struct encaps_item *v) {
    if (!v->key[0] || !memchr(v->key, 0, sizeof v->key) || !v->len || v->len > EC_BYTES_MAX)
        return -EINVAL;
    unsigned id = 0;
    for (unsigned i = 0; i < EC_KEYS; ++i)
        if (!strcmp(v->key, encaps_keys[i].name))
            id = encaps_keys[i].id;
    if (!id)
        return 0; // libhmencaps sort_ulv_encaps skips unsupported names.
    unsigned slot = 0;
    while (slot < s->count && s->entries[slot].id != id)
        ++slot;
    if (slot >= EC_KEYS)
        return -E2BIG;
    struct encaps_entry *e = &s->entries[slot];
    *e = (struct encaps_entry){.id = id, .type = v->type, .len = v->len};
    switch (v->type) {
    case EC_BOOL:
        if ((v->len != 1 && v->len != 8) || v->value > 1)
            return -EINVAL;
        e->value.integer = v->value;
        break;
    case EC_INT:
        if (v->len != 4 && v->len != 8)
            return -EINVAL;
        if (id == EC_FORK_COUNT && (!v->value || v->value > UINT32_MAX))
            return -EINVAL;
        e->value.integer = v->value;
        break;
    case EC_BOOLS: case EC_INTS: case EC_BYTES:
        if (v->type == EC_INTS && v->len % 4)
            return -EINVAL;
        if (!v->value || v->value > UINTPTR_MAX - v->len ||
            __arch_copy_from_user(e->value.bytes, (const void *)(uintptr_t)v->value, v->len))
            return -EFAULT;
        if (v->type == EC_BOOLS)
            for (unsigned i = 0; i < v->len; ++i)
                if (e->value.bytes[i] > 1)
                    return -EINVAL;
        break;
    default:
        return -EINVAL;
    }
    if (slot == s->count)
        ++s->count; // duplicate keys replace earlier entries
    return 0;
}

static int encaps_struct(struct encaps_state *s, uintptr_t arg) {
    struct encaps_user header;
    if (__arch_copy_from_user(&header, (void *)arg, sizeof header))
        return -EFAULT;
    if (!header.count || header.count > EC_MAX)
        return -EINVAL;
    if (!header.entries || header.entries > UINTPTR_MAX - header.count * sizeof(struct encaps_item))
        return -EFAULT;
    for (unsigned i = 0; i < header.count; ++i) {
        struct encaps_item item;
        if (__arch_copy_from_user(&item, (void *)(uintptr_t)(header.entries + i * sizeof item), sizeof item))
            return -EFAULT;
        int rc = encaps_insert(s, &item);
        if (rc)
            return rc;
    }
    return 0;
}

// init_service_manager.c creates a single encaps object, count first, then
// scalar booleans and unsigned integers. No arbitrary nested JSON or casts.
static int encaps_token(const char **p, const char *word) {
    *p += strspn(*p, " \n\r\t");
    size_t len = strlen(word);
    if (strncmp(*p, word, len))
        return 0;
    *p += len;
    return 1;
}
static int encaps_number(const char **p, uint64_t *out) {
    *p += strspn(*p, " \n\r\t");
    if (**p < '0' || **p > '9')
        return -EINVAL;
    uint64_t n = 0;
    do {
        n = n * 10 + (*(*p)++ - '0');
        if (n > UINT32_MAX)
            return -EINVAL;
    } while (**p >= '0' && **p <= '9');
    *out = n;
    return 0;
}
static int encaps_json(struct encaps_state *s, uintptr_t arg) {
    char json[1025];
    int rc = strncpy_from_user_nofault(json, (void *)arg, sizeof json);
    if (rc)
        return rc;
    const char *p = json;
    uint64_t count;
    if (!encaps_token(&p, "{") || !encaps_token(&p, "\"encaps\"") || !encaps_token(&p, ":") ||
        !encaps_token(&p, "{") || !encaps_token(&p, "\"ohos.encaps.count\"") ||
        !encaps_token(&p, ":") || encaps_number(&p, &count) || count > EC_MAX)
        return -EINVAL;
    for (unsigned i = 0; i < count; ++i) {
        struct encaps_item item = {.type = EC_BOOL, .len = 8};
        if (!encaps_token(&p, ",") || !encaps_token(&p, "\""))
            return -EINVAL;
        size_t n = strcspn(p, "\"\\\n\r\t");
        if (!n || n >= sizeof item.key || p[n] != '"')
            return -EINVAL;
        memcpy(item.key, p, n);
        p += n + 1;
        if (!encaps_token(&p, ":"))
            return -EINVAL;
        if (encaps_token(&p, "true"))
            item.value = 1;
        else if (!encaps_token(&p, "false")) {
            item.type = EC_INT;
            if (encaps_number(&p, &item.value))
                return -EINVAL;
        }
        rc = encaps_insert(s, &item);
        if (rc)
            return rc;
    }
    return encaps_token(&p, "}") && encaps_token(&p, "}") && !p[strspn(p, " \n\r\t")] ? 0 : -EINVAL;
}

static long encaps_ioctl(unsigned cmd, uintptr_t arg) {
    int rc = encaps_access();
    if (rc)
        return rc;
    uint32_t value;
    switch (cmd) {
    case 0x40044518: // SET_PROC_TYPE_CMD
    case 0x4004451f: // SET_ULV_PROC_TYPE_CMD
        if (!arg || __arch_copy_from_user(&value, (void *)arg, sizeof value))
            return -EFAULT;
        if (cmd == 0x40044518) {
            if (value != fl_encaps.origin || fl_encaps.type)
                return -EPERM;
            fl_encaps.type = value;
        } else {
            if (fl_encaps.type != EC_HAP || fl_encaps.assigned || fl_encaps.flags)
                return -EPERM;
            if (value != 1)
                return -EINVAL;
            fl_encaps.flags = value;
        }
        return 0;
    case 0x4008451a: // ASSIGN_ENCAPS_CMD
    case 0x4010451e: // ASSIGN_ENCAPS_STRUCT_CMD
        if (!fl_encaps.type || fl_encaps.assigned)
            return -EPERM;
        if (!arg)
            return -EFAULT;
        struct encaps_state *next = calloc(1, sizeof *next);
        if (!next)
            return -ENOMEM;
        next->origin = fl_encaps.origin;
        next->type = fl_encaps.type;
        next->flags = fl_encaps.flags;
        rc = cmd == 0x4008451a ? encaps_json(next, arg) : encaps_struct(next, arg);
        if (!rc) {
            next->assigned = 1;
            fl_encaps = *next;
        }
        free(next);
        return rc;
    default:
        return -ENOTTY;
    }
}
