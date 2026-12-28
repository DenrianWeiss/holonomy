// SPDX-License-Identifier: GPL-2.0-only
#include "wire.h"
#include <errno.h>
#include <pthread.h>
static TEEC_Context *parents[64];
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static zx_handle_t channel, arena;
static zx_handle_t (*connect_once)(void);
static TEEC_Context *contexts[16];
static TEEC_Session *sessions[64];
static TEEC_Result call(struct iz_header *h, TEEC_Operation *op, uint32_t *origin) {
    if (!channel && connect_once) {
        channel = connect_once();
        if (channel)
            connect_once = NULL;
    }
    if (!channel) {
        if (origin)
            *origin = TEEC_ORIGIN_COMMS;
        return TEEC_ERROR_COMMUNICATION;
    }
    struct iz_packet req, rsp;
    h->version = IZ_VERSION;
    if (origin)
        *origin = TEEC_ORIGIN_API;
    if (op) {
        h->present = 1;
        h->types = op->paramTypes;
        h->started = op->started;
        h->cancel = op->cancel_flag;
        for (int i = 0; i < 4; i++) {
            unsigned t = kind(h, i);
            if (t >= 5) {
                TEEC_TempMemoryReference r = op->params[i].tmpref;
                if (r.size > IZ_MAX || (r.size && !r.buffer))
                    return TEEC_ERROR_BAD_PARAMETERS;
                h->p[i].size = r.size;
            } else if (t & 1) {
                h->p[i].a = op->params[i].value.a;
                h->p[i].b = op->params[i].value.b;
            }
        }
    }
    size_t off[4], n;
    if (layout(h, off, &n))
        return TEEC_ERROR_BAD_PARAMETERS;
    bool large = n > IZ_INLINE;
    if (origin)
        *origin = TEEC_ORIGIN_COMMS;
    if (large && !arena && zx_vmo_create(IZ_MAX, 0, &arena))
        return TEEC_ERROR_OUT_OF_MEMORY;
    TEEC_Result ret = TEEC_ERROR_COMMUNICATION;
    req.h = *h;
    if (!large)
        memset(req.data, 0, n);
    for (int i = 0; i < 4; i++)
        if (kind(h, i) & 1 && h->p[i].size) {
            void *buf = op->params[i].tmpref.buffer;
            if (large) {
                if (zx_vmo_write(arena, buf, off[i], h->p[i].size))
                    goto done;
            } else
                memcpy(req.data + off[i], buf, h->p[i].size);
        }
    zx_handle_t v = 0;
    if (large && zx_handle_duplicate(arena, ZX_RIGHT_TRANSFER | ZX_RIGHT_READ | ZX_RIGHT_WRITE, &v))
        goto done;
    uint32_t bytes = sizeof *h + (large ? 0 : n), got, nh;
    zx_channel_call_args_t args = {.wr_bytes = &req,
                                   .wr_num_bytes = bytes,
                                   .wr_handles = &v,
                                   .wr_num_handles = large,
                                   .rd_bytes = &rsp,
                                   .rd_num_bytes = sizeof rsp};
    if (zx_channel_call(channel, 0, zx_deadline_after(60000000000LL), &args, &got, &nh) ||
        got != bytes || rsp.h.version != IZ_VERSION || rsp.h.verb != h->verb ||
        rsp.h.types != h->types) {
        // Never reuse a timed-out transaction's VMO or retry non-idempotent commands.
        zx_handle_close(channel);
        channel = 0;
        goto done;
    }
    for (int i = 0; i < 4; i++) {
        unsigned t = kind(h, i);
        if (!(t & 2))
            continue;
        if (t >= 5) {
            size_t len = rsp.h.p[i].size;
            TEEC_TempMemoryReference *r = &op->params[i].tmpref;
            if (len && len <= r->size && rsp.h.result != TEEC_ERROR_SHORT_BUFFER) {
                if (large) {
                    if (zx_vmo_read(arena, r->buffer, off[i], len))
                        goto done;
                } else
                    memcpy(r->buffer, rsp.data + off[i], len);
            }
            r->size = len;
        } else
            op->params[i].value = (TEEC_Value){rsp.h.p[i].a, rsp.h.p[i].b};
    }
    *h = rsp.h;
    if (origin)
        *origin = h->origin;
    ret = h->result;
done:
    if (large) {
        if (!channel || zx_vmo_op_range(arena, ZX_VMO_OP_ZERO, 0, n, NULL, 0)) {
            zx_handle_close(arena);
            arena = 0;
        }
    } else {
        wipe(req.data, n);
        wipe(rsp.data, n);
    }
    return ret;
}
static int find_ctx(TEEC_Context *c) {
    for (int i = 0; i < 16; i++)
        if (contexts[i] == c)
            return i;
    return -1;
}
static int find_session(TEEC_Session *s) {
    for (int i = 0; i < 64; i++)
        if (sessions[i] == s)
            return i;
    return -1;
}
int iz_register_uuid(TEEC_Context *ctx, const uint8_t id[16]) {
    if (!ctx || !id)
        return -EINVAL;
    struct iz_header h = {.verb = IZ_REGISTER_UUID};
    memcpy(&h.uuid, id, sizeof h.uuid);
    pthread_mutex_lock(&mutex);
    TEEC_Result r = TEEC_ERROR_BAD_STATE;
    if (find_ctx(ctx) >= 0) {
        h.context = (uintptr_t)ctx->dev;
        r = call(&h, NULL, NULL);
    }
    pthread_mutex_unlock(&mutex);
    if (r == TEEC_ERROR_OUT_OF_MEMORY)
        return -ENOSPC;
    return !r ? 0 : r == TEEC_ERROR_ACCESS_DENIED ? -EACCES : -EIO;
}
static TEEC_Result init(const char *name, TEEC_Context *c) {
    if (!c)
        return TEEC_ERROR_BAD_PARAMETERS;
    if (name && *name)
        return TEEC_ERROR_ITEM_NOT_FOUND;
    pthread_mutex_lock(&mutex);
    struct iz_header h = {.verb = IZ_INIT};
    int i = find_ctx(NULL);
    TEEC_Result r = find_ctx(c) >= 0 ? TEEC_ERROR_BAD_STATE
                    : i < 0          ? TEEC_ERROR_OUT_OF_MEMORY
                                     : call(&h, NULL, NULL);
    if (!r) {
        contexts[i] = c;
        *c = (TEEC_Context){.dev = (void *)(uintptr_t)h.context};
        c->shrd_mem_list.next = c->shrd_mem_list.prev = &c->shrd_mem_list;
    }
    pthread_mutex_unlock(&mutex);
    return r;
}
static void fini(TEEC_Context *c) {
    if (!c)
        return;
    pthread_mutex_lock(&mutex);
    int i = find_ctx(c);
    if (i >= 0) {
        struct iz_header h = {.verb = IZ_FINI, .context = (uintptr_t)c->dev};
        call(&h, NULL, NULL);
        for (int j = 0; j < 64; j++)
            if (sessions[j] && parents[j] == c)
                sessions[j] = NULL;
        contexts[i] = NULL;
        *c = (TEEC_Context){0};
    }
    pthread_mutex_unlock(&mutex);
}
static TEEC_Result open_session(TEEC_Context *c, TEEC_Session *s, const TEEC_UUID *id,
                                uint32_t method, const void *data, TEEC_Operation *op,
                                uint32_t *origin) {
    if (origin)
        *origin = TEEC_ORIGIN_API;
    if (!c || !id || !s || data)
        return TEEC_ERROR_BAD_PARAMETERS;
    pthread_mutex_lock(&mutex);
    int i = find_session(NULL);
    struct iz_header h = {
        .verb = IZ_OPEN, .uuid = *id, .command = method, .context = (uintptr_t)c->dev};
    TEEC_Result r = find_ctx(c) < 0 || find_session(s) >= 0 ? TEEC_ERROR_BAD_STATE
                    : i < 0                                 ? TEEC_ERROR_OUT_OF_MEMORY
                                                            : call(&h, op, origin);
    if (!r) {
        *s = (TEEC_Session){.session_id = h.session, .service_id = *id, .context = c};
        sessions[i] = s;
        parents[i] = c;
    }
    pthread_mutex_unlock(&mutex);
    return r;
}
static TEEC_Result session_call(TEEC_Session *s, uint32_t verb, uint32_t cmd, TEEC_Operation *op,
                                uint32_t *origin) {
    if (origin)
        *origin = TEEC_ORIGIN_API;
    pthread_mutex_lock(&mutex);
    int i = s ? find_session(s) : -1;
    TEEC_Result r = TEEC_ERROR_BAD_STATE;
    if (i >= 0 && s->context == parents[i] && find_ctx(s->context) >= 0) {
        struct iz_header h = {.verb = verb,
                              .command = cmd,
                              .context = (uintptr_t)s->context->dev,
                              .session = s->session_id};
        r = call(&h, op, origin);
        if (verb == IZ_CLOSE) {
            sessions[i] = NULL;
            *s = (TEEC_Session){0};
        }
    }
    pthread_mutex_unlock(&mutex);
    return r;
}
static void close_session(TEEC_Session *s) { session_call(s, IZ_CLOSE, 0, NULL, NULL); }
static TEEC_Result invoke(TEEC_Session *s, uint32_t cmd, TEEC_Operation *op, uint32_t *origin) {
    return session_call(s, IZ_INVOKE, cmd, op, origin);
}
int iz_bind(zx_handle_t ch) {
    if (!ch)
        return -1;
    pthread_mutex_lock(&mutex);
    struct fl_tee_backend backend = {init, fini, open_session, close_session, invoke};
    int rc = fl_tee_bind(&backend);
    if (!rc)
        channel = ch;
    pthread_mutex_unlock(&mutex);
    return rc;
}
static int fbex(unsigned verb, TEEC_Operation *op) {
    struct iz_header h = {.verb = verb};
    pthread_mutex_lock(&mutex);
    TEEC_Result r = call(&h, op, NULL);
    pthread_mutex_unlock(&mutex);
    return !r ? 0 : r == TEEC_ERROR_ACCESS_DENIED ? -EACCES : -EIO;
}
int iz_fbex_create(const uint32_t id[3], uint8_t out[64]) {
    if (!id || !out)
        return -EINVAL;
    TEEC_Operation op = {.started = 1, .paramTypes = 0x611};
    op.params[0].value = (TEEC_Value){id[0], id[1]};
    op.params[1].value.a = id[2];
    op.params[2].tmpref = (TEEC_TempMemoryReference){out, 64};
    int rc = fbex(IZ_FBEX_CREATE, &op);
    if (rc)
        wipe(out, 64);
    return rc;
}
int iz_fbex_lock(uint32_t single_id) {
    TEEC_Operation op = {.started = 1, .paramTypes = 1};
    op.params[0].value.a = single_id;
    return fbex(IZ_FBEX_LOCK, &op);
}

int iz_bind_lazy(zx_handle_t (*provider)(void)) {
    if (!provider)
        return -EINVAL;
    pthread_mutex_lock(&mutex);
    struct fl_tee_backend backend = {init, fini, open_session, close_session, invoke};
    int rc = fl_tee_bind(&backend);
    if (!rc)
        connect_once = provider;
    pthread_mutex_unlock(&mutex);
    return rc;
}

void iz_disconnect(void) {
    pthread_mutex_lock(&mutex);
    connect_once = NULL;
    if (channel)
        zx_handle_close(channel);
    if (arena)
        zx_handle_close(arena);
    channel = arena = ZX_HANDLE_INVALID;
    pthread_mutex_unlock(&mutex);
}
