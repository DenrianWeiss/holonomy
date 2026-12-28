// SPDX-License-Identifier: GPL-2.0-only
#include "runtime.h"
#include "commercial_ta.h"
#include "service.h"
#include "wire.h"
#include <errno.h>
#include <stdlib.h>
enum { NC = 16, NS = 64 };
struct peer {
    unsigned roles;
    uint32_t next, ctx[NC], sid[NS];
    TEEC_Context c[NC];
    TEEC_Session s[NS];
};
static void finish(struct peer *p, int i) {
    for (int j = 0; j < NS; j++)
        if (p->sid[j] && p->s[j].context == p->c + i) {
            TEEK_CloseSession(p->s + j);
            p->sid[j] = 0;
        }
    TEEK_FinalizeContext(p->c + i);
    p->ctx[i] = 0;
}
static TEEC_Result dispatch(struct peer *p, struct iz_header *h, TEEC_Operation *op) {
    int i = 0, j = 0;
    if (h->verb == IZ_FBEX_CREATE || h->verb == IZ_FBEX_LOCK) {
        if (!(p->roles & IZ_ROLE_FBEX))
            return TEEC_ERROR_ACCESS_DENIED;
        if (!op || op->cancel_flag)
            return TEEC_ERROR_BAD_PARAMETERS;
        int rc;
        if (h->verb == IZ_FBEX_CREATE) {
            if (op->paramTypes != 0x611 || op->params[2].tmpref.size != 64)
                return TEEC_ERROR_BAD_PARAMETERS;
            struct tee_store_id id = {op->params[0].value.a, op->params[0].value.b,
                                      op->params[1].value.a};
            rc = tee_store_fbex_create(volume, &id, op->params[2].tmpref.buffer);
        } else {
            if (op->paramTypes != 1)
                return TEEC_ERROR_BAD_PARAMETERS;
            rc = tee_store_fbex_lock(volume, op->params[0].value.a);
        }
        return !rc ? 0 : rc == -EACCES ? TEEC_ERROR_ACCESS_DENIED : TEEC_ERROR_GENERIC;
    }
    if (h->verb == IZ_INIT) {
        while (i < NC && p->ctx[i])
            i++;
        if (i == NC || p->next == UINT32_MAX)
            return TEEC_ERROR_OUT_OF_MEMORY;
        TEEC_Result r = TEEK_InitializeContext(NULL, p->c + i);
        if (!r)
            h->context = p->ctx[i] = ++p->next;
        return r;
    }
    while (i < NC && p->ctx[i] != h->context)
        i++;
    if (i == NC || !h->context)
        return TEEC_ERROR_BAD_STATE;
    if (h->verb == IZ_REGISTER_UUID) {
        if (!(p->roles & IZ_ROLE_REGISTER))
            return TEEC_ERROR_ACCESS_DENIED;
        if (op || h->session || h->command)
            return TEEC_ERROR_BAD_PARAMETERS;
        // Vendor manifests can include nil entries. No TA payload crosses
        // this interface. Runtime role checks still apply on each open.
        if (!memcmp(&h->uuid, &(TEEC_UUID){0}, sizeof h->uuid))
            return TEEC_SUCCESS;
        fl_sim_register_loaded_uuid((const uint8_t *)&h->uuid);
        return fl_sim_commercial_kind(&h->uuid) == FL_COMM_NONE
                   ? TEEC_ERROR_OUT_OF_MEMORY : TEEC_SUCCESS;
    }
    if (h->verb == IZ_FINI) {
        finish(p, i);
        return 0;
    }
    if (h->verb == IZ_OPEN) {
        while (j < NS && p->sid[j])
            j++;
        if (j == NS || p->next == UINT32_MAX)
            return TEEC_ERROR_OUT_OF_MEMORY;
        TEEC_Result r =
            iz_ta_open(p->c + i, p->s + j, &h->uuid, p->roles, h->command, op, &h->origin);
        if (!r)
            h->session = p->sid[j] = ++p->next;
        return r;
    }
    while (j < NS && p->sid[j] != h->session)
        j++;
    if (j == NS || !h->session || p->s[j].context != p->c + i)
        return TEEC_ERROR_BAD_STATE;
    if (h->verb == IZ_CLOSE) {
        TEEK_CloseSession(p->s + j);
        p->sid[j] = 0;
        return 0;
    }
    if (h->verb == IZ_INVOKE)
        return iz_ta_invoke(p->s + j, h->command, op, &h->origin);
    return TEEC_ERROR_BAD_PARAMETERS;
}
static int transact(struct peer *p, zx_handle_t ch, struct iz_packet *m, unsigned bytes,
                    zx_handle_t v) {
    struct iz_header *h = &m->h;
    size_t off[4], n;
    if (bytes < sizeof *h || layout(h, off, &n) || (!!v != (n > IZ_INLINE)) ||
        bytes != sizeof *h + (v ? 0 : n))
        return -1;
    uint8_t *data = v ? calloc(1, n) : m->data;
    if (!data)
        return -1;
    int rc = -1;
    TEEC_Operation op = {.started = h->started, .cancel_flag = h->cancel, .paramTypes = h->types};
    for (int i = 0; i < 4; i++) {
        unsigned t = kind(h, i), len = h->p[i].size;
        if (t >= 5) {
            op.params[i].tmpref = (TEEC_TempMemoryReference){len ? data + off[i] : NULL, len};
            if (!(t & 1))
                memset(data + off[i], 0, len);
            else if (v && len && zx_vmo_read(v, data + off[i], off[i], len))
                goto done;
        } else if (t & 1)
            op.params[i].value = (TEEC_Value){h->p[i].a, h->p[i].b};
    }
    h->origin = TEEC_ORIGIN_API;
    h->result = dispatch(p, h, h->present ? &op : NULL);
    for (int i = 0; i < 4; i++) {
        unsigned t = kind(h, i);
        if (!(t & 2))
            continue;
        if (t >= 5) {
            size_t len = op.params[i].tmpref.size;
            if (len > UINT32_MAX || (!h->result && len > h->p[i].size))
                goto done;
            if (v && len && len <= h->p[i].size && zx_vmo_write(v, data + off[i], off[i], len))
                goto done;
            h->p[i].size = len;
        } else {
            h->p[i].a = op.params[i].value.a;
            h->p[i].b = op.params[i].value.b;
        }
    }
    rc = zx_channel_write(ch, 0, m, bytes, NULL, 0);
done:
    wipe(data, n);
    if (v)
        free(data);
    return rc;
}
int iz_serve(zx_handle_t ch, unsigned roles) {
    struct peer p = {.roles = roles};
    int rc;
    for (;;) {
        rc = zx_object_wait_one(ch, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED, ZX_TIME_INFINITE,
                                NULL);
        if (rc)
            break;
        struct iz_packet m;
        zx_handle_t v = 0;
        unsigned bytes, count;
        rc = zx_channel_read(ch, 0, &m, &v, sizeof m, 1, &bytes, &count);
        if (rc)
            break;
        rc = transact(&p, ch, &m, bytes, v);
        if (count)
            zx_handle_close(v);
        if (rc)
            break;
    }
    for (int i = 0; i < NC; i++)
        if (p.ctx[i])
            finish(&p, i);
    zx_handle_close(ch);
    return rc == ZX_ERR_PEER_CLOSED ? 0 : rc;
}
