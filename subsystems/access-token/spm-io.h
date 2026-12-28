// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "spm.h"
#include <stdlib.h>

// Caller supplies checked user copies and the per-boot hub. Never pass
// guest pointers through the hub or retain them beyond the current ioctl.
static inline int spm_input(void *to, uintptr_t addr, size_t n) {
    return !addr || addr > UINTPTR_MAX - n ||
           __arch_copy_from_user(to, (void *)addr, n) ? -EFAULT : 0;
}
static inline int spm_output(uintptr_t addr, const void *from, size_t n) {
    return !addr || addr > UINTPTR_MAX - n ||
           __arch_copy_to_user((void *)addr, from, n) ? -EFAULT : 0;
}
static inline int spm_copy_layout(const struct spm_entry *e) {
    for (unsigned i = 0; i < 32; ++i)
        if (e->reserved[i])
            return -EINVAL;
    return spm_layout(&e->f);
}

static inline int spm_submit(struct spm_call *c, uintptr_t addr) {
    if (c->cmd == FL_SPM_ADD || c->cmd == FL_SPM_SET) {
        struct spm_batch batch;
        if (spm_input(&batch, addr, sizeof batch))
            return -EFAULT;
        if (!batch.count || batch.count > SPM_BATCH)
            return -EINVAL;
        if (addr > UINTPTR_MAX - sizeof batch - batch.count * sizeof(struct spm_entry))
            return -EFAULT;
        for (uint8_t i = 0; i < batch.count; ++i) {
            struct spm_entry e;
            int rc = spm_input(&e, addr + sizeof batch + i * sizeof e, sizeof e);
            if (!rc) {
                int n = spm_copy_layout(&e);
                rc = n < 0 ? n : spm_input(c->data, e.content, n);
                if (!rc) {
                    c->key = e.f.token;
                    c->f = e.f;
                    rc = hub_spm(c);
                }
            }
            // OH retries from idxErr. Earlier entries stay committed.
            if (rc)
                return spm_output(addr + 1, &i, 1) ? -EFAULT : rc;
        }
        return 0;
    }
    if (c->cmd == FL_SPM_GET) {
        struct spm_query q;
        if (spm_input(&q, addr, sizeof q))
            return -EFAULT;
        int n = spm_copy_layout(&q.entry);
        if (n < 0)
            return n;
        c->key = q.token;
        int rc = hub_spm(c);
        if (rc)
            return rc;
        int size = spm_layout(&c->f);
        if (size < 0 || q.token != c->f.token)
            return -EIO;
        if (q.entry.f.name_size < c->f.name_size || q.entry.f.perm_size < c->f.perm_size ||
            q.entry.f.extra_size < c->f.extra_size)
            return -ERANGE;
        q.entry.f = c->f;
        if (spm_output(q.entry.content, c->data, size))
            return -EFAULT;
        return spm_output(addr, &q, sizeof q);
    }
    if (c->cmd == FL_SPM_UID_SET || c->cmd == FL_SPM_TOKEN_SET) {
        struct spm_ref_op op;
        if (spm_input(&op, addr, sizeof op))
            return -EFAULT;
        c->op = op.op;
        c->key = op.key;
        c->spawn = op.spawn;
    } else if (c->cmd == FL_SPM_UID_GET || c->cmd == FL_SPM_TOKEN_GET) {
        struct spm_ref_query q;
        if (spm_input(&q, addr, sizeof q))
            return -EFAULT;
        c->key = q.key;
        int rc = hub_spm(c);
        if (rc)
            return rc;
        q.count = c->count;
        return spm_output(addr, &q, sizeof q);
    } else if (c->cmd == FL_SPM_VERSION) {
        int rc = hub_spm(c);
        return rc ? rc : spm_output(addr, &c->key, sizeof c->key);
    } else if (c->cmd == FL_SPM_CLEAR || c->cmd == FL_SPM_REMOVE) {
        if (spm_input(c->cmd == FL_SPM_CLEAR ? &c->spawn : &c->key, addr, sizeof c->key))
            return -EFAULT;
    } else {
        return -ENOTTY;
    }
    return hub_spm(c);
}
static inline int spm_ioctl(unsigned cmd, uintptr_t addr) {
    if (!spm_command(cmd))
        return -ENOTTY;
    struct spm_call *c = calloc(1, sizeof *c);
    if (!c)
        return -ENOMEM;
    c->cmd = cmd;
    int rc = spm_submit(c, addr);
    free(c);
    return rc;
}
