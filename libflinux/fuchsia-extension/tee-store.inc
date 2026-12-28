// SPDX-License-Identifier: GPL-2.0-only
// The scheduler services requests serially on the private volume channel.
#include "../tee-sim/store-wire.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#ifdef __Fuchsia__
#include <stdio.h>
#include <zircon/syscalls.h>
#endif
extern int tee_port_call(const void *, size_t, void *, size_t);
static uint32_t store_serial;
static int store_failed;
// Private volume thread only. Never log IDs, sizes or object contents.
static void store_stage(const char *stage, int status) {
#ifdef __Fuchsia__
    static unsigned samples;
    if (samples >= 32)
        return;
    ++samples;
    char line[96];
    int n = snprintf(line, sizeof line, "FL_STORE stage=%s rc=%d\n", stage, status);
    if (n > 0 && (size_t)n < sizeof line)
        zx_debug_write(line, (size_t)n);
#else
    (void)stage;
    (void)status;
#endif
}
int store_issue(unsigned action, const uint32_t id[3], uint8_t *out) {
    if (store_failed || store_serial == UINT32_MAX)
        return -EIO;
    struct fl_store_request req = {FL_STORE_MAGIC, ++store_serial, action, id[0], id[1], id[2]};
    struct fl_store_response rep = {0};
    int rc = tee_port_call(&req, sizeof req, &rep, sizeof rep);
    if (rc || rep.magic != FL_STORE_MAGIC || rep.serial != store_serial || rep.reserved ||
        rep.result > FL_STORE_ERROR) {
        store_failed = 1;
        rc = -EIO;
    } else if (rep.result == FL_STORE_OK) {
        if (action == FL_STORE_CREATE)
            memcpy(out, rep.fresh, sizeof rep.fresh);
    } else {
        rc = rep.result == FL_STORE_EXISTS ? -EEXIST :
             rep.result == FL_STORE_DENIED ? -EACCES : -EIO;
    }
    fl_store_clear(&rep, sizeof rep);
    return rc;
}

int store_issue_object(unsigned action, uint32_t domain, const void *id, size_t id_size,
                       void *data, size_t *data_size) {
    if (store_failed || store_serial == UINT32_MAX)
        return -EIO;
    if (!id || !id_size || id_size > FL_STORE_MAX_OBJECT_ID || !data_size ||
        domain < FL_STORE_DOMAIN_HUKS || domain > FL_STORE_DOMAIN_DEVICE ||
        action < FL_STORE_OBJECT_CREATE || action > FL_STORE_OBJECT_REPLACE ||
        *data_size > FL_STORE_MAX_OBJECT_DATA)
        return -EINVAL;
    int loading = action == FL_STORE_OBJECT_LOAD;
    int destroying = action == FL_STORE_OBJECT_DESTROY;
    size_t capacity = loading ? *data_size : 0;
    size_t input_size = !loading && !destroying ? *data_size : 0;
    if ((capacity && !data) || (input_size && !data) || (destroying && *data_size))
        return -EINVAL;
    size_t tx_size = sizeof(struct fl_store_request) + id_size + input_size;
    struct fl_store_request *tx = malloc(tx_size);
    if (!tx)
        return -ENOMEM;
    *tx = (struct fl_store_request){FL_STORE_MAGIC, ++store_serial, action,
                                   domain, id_size, loading ? capacity : input_size};
    memcpy(tx + 1, id, id_size);
    if (input_size)
        memcpy((uint8_t *)(tx + 1) + id_size, data, input_size);
    struct fl_store_response rep = {0};
    int rc = tee_port_call(tx, tx_size, &rep, sizeof rep);
    if (rc)
        store_stage("header", rc);
    if (!rc && loading && rep.magic == FL_STORE_MAGIC && rep.serial == store_serial &&
        rep.result == FL_STORE_OK && rep.reserved && rep.reserved <= capacity)
    {
        rc = tee_port_call(NULL, 0, data, rep.reserved);
        if (rc)
            store_stage("payload", rc);
    }
    int bad = rc || rep.magic != FL_STORE_MAGIC || rep.serial != store_serial ||
              rep.result > FL_STORE_MISSING;
    if (!bad) {
        for (unsigned i = 0; i < sizeof rep.fresh; ++i)
            bad |= rep.fresh[i] != 0;
    }
    if (!bad && loading) {
        if (rep.result == FL_STORE_OK && rep.reserved > capacity)
            bad = 1;
        else if (rep.result != FL_STORE_OK && rep.result != FL_STORE_SHORT && rep.reserved)
            bad = 1;
    } else if (!bad && rep.reserved) {
        bad = 1;
    }
    if (bad) {
        store_stage("framing", -EIO);
        store_failed = 1;
        rc = -EIO;
    } else if (rep.result == FL_STORE_OK) {
        if (loading)
            *data_size = rep.reserved;
        rc = 0;
    } else {
        if (rep.result == FL_STORE_SHORT && loading)
            *data_size = rep.reserved;
        else if (!loading)
            *data_size = input_size;
        rc = rep.result == FL_STORE_EXISTS ? -EEXIST :
             rep.result == FL_STORE_DENIED ? -EACCES :
             rep.result == FL_STORE_SHORT ? -ENOSPC :
             rep.result == FL_STORE_MISSING ? -ENOENT : -EIO;
    }
    if (rc && loading && rc != -ENOSPC)
        *data_size = 0;
    if (rc && loading && data && capacity)
        fl_store_clear(data, capacity);
    fl_store_clear(tx, tx_size);
    fl_store_clear(&rep, sizeof rep);
    free(tx);
    return rc;
}

extern int64_t zx_clock_get_monotonic(void);
static struct {
    uint64_t transaction, offset;
    uint32_t domain, peer_pid, id_size, input_size, capacity, action;
    int64_t deadline;
    uint8_t *input, *output;
    size_t received, output_size;
    int ready;
} object_active;
static void store_object_reset(void) {
    if (object_active.input)
        fl_store_clear(object_active.input, (size_t)object_active.input_size + 1);
    if (object_active.output)
        fl_store_clear(object_active.output, (size_t)object_active.capacity + 1);
    free(object_active.input);
    free(object_active.output);
    memset(&object_active, 0, sizeof object_active);
}
static int store_object_begin(unsigned action, const struct fl_store_object_packet *p) {
    size_t input_size = p->input_size;
    if (!p->transaction || p->peer_pid <= 1 || p->domain < FL_STORE_DOMAIN_HUKS ||
        p->domain > FL_STORE_DOMAIN_DEVICE || !p->id_size || p->id_size > FL_STORE_MAX_OBJECT_ID ||
        p->capacity > FL_STORE_MAX_OBJECT_DATA ||
        (action == FL_STORE_OBJECT_LOAD && (input_size != p->id_size || p->offset > p->capacity)) ||
        (action == FL_STORE_OBJECT_DESTROY && (input_size != p->id_size || p->capacity)) ||
        ((action == FL_STORE_OBJECT_CREATE || action == FL_STORE_OBJECT_REPLACE) &&
         (input_size < p->id_size || input_size - p->id_size > FL_STORE_MAX_OBJECT_DATA || p->capacity)))
        return -EINVAL;
    object_active.transaction = p->transaction;
    object_active.action = action;
    object_active.domain = p->domain;
    object_active.peer_pid = p->peer_pid;
    object_active.id_size = p->id_size;
    object_active.input_size = input_size;
    object_active.capacity = p->capacity;
    object_active.input = calloc(1, input_size + 1);
    object_active.output = action == FL_STORE_OBJECT_LOAD ? calloc(1, (size_t)p->capacity + 1) : NULL;
    if (!object_active.input || (action == FL_STORE_OBJECT_LOAD && !object_active.output)) {
        store_object_reset();
        return -ENOMEM;
    }
    return 0;
}
static int store_object_same(unsigned action, const struct fl_store_object_packet *p) {
    return object_active.transaction == p->transaction && object_active.action == action &&
           object_active.domain == p->domain && object_active.peer_pid == p->peer_pid &&
           object_active.id_size == p->id_size && object_active.input_size == p->input_size &&
           object_active.capacity == p->capacity;
}
int store_object_packet(unsigned action, const struct fl_store_object_packet *p, size_t packet_size,
                        struct fl_store_object_reply *rep) {
    if (!p || !rep || action < FL_STORE_OBJECT_CREATE || action > FL_STORE_OBJECT_REPLACE ||
        p->chunk_size > FL_STORE_OBJECT_CHUNK || packet_size != FL_STORE_OBJECT_REQUEST_SIZE + p->chunk_size)
        return -EINVAL;
    memset(rep, 0, sizeof *rep);
    int64_t now = zx_clock_get_monotonic();
    if (object_active.transaction && now >= object_active.deadline)
        store_object_reset();
    if (object_active.transaction && (object_active.transaction != p->transaction ||
                                      object_active.peer_pid != p->peer_pid))
        return -EBUSY;
    if (!object_active.transaction) {
        if (p->offset)
            return -EINVAL;
        int rc = store_object_begin(action, p);
        if (rc)
            return rc;
    } else if (!store_object_same(action, p)) {
        return -EINVAL;
    }
    object_active.deadline = now + 30000000000LL;
    if (action == FL_STORE_OBJECT_LOAD && object_active.ready) {
        if (p->chunk_size || p->offset != object_active.offset || p->offset > object_active.output_size)
            return -EINVAL;
        size_t chunk = object_active.output_size - p->offset;
        if (chunk > FL_STORE_OBJECT_CHUNK)
            chunk = FL_STORE_OBJECT_CHUNK;
        memcpy(rep->bytes, object_active.output + p->offset, chunk);
        rep->required = object_active.output_size;
        rep->chunk_size = chunk;
        int complete = p->offset + chunk == object_active.output_size;
        if (complete)
            store_object_reset();
        else
            object_active.offset = p->offset + chunk;
        return 0;
    }
    if (p->offset != object_active.received || !p->chunk_size ||
        p->chunk_size > object_active.input_size - object_active.received)
        return -EINVAL;
    memcpy(object_active.input + object_active.received, p->bytes, p->chunk_size);
    object_active.received += p->chunk_size;
    if (object_active.received != object_active.input_size)
        return 0;
    const void *id = object_active.input;
    void *data = object_active.input + object_active.id_size;
    size_t size = action == FL_STORE_OBJECT_LOAD ? object_active.capacity :
                  action == FL_STORE_OBJECT_DESTROY ? 0 : object_active.input_size - object_active.id_size;
    if (action == FL_STORE_OBJECT_LOAD)
        data = object_active.output;
    if (action == FL_STORE_OBJECT_DESTROY)
        data = NULL;
    int rc = store_issue_object(action, object_active.domain, id, object_active.id_size, data, &size);
    if (object_active.domain == FL_STORE_DOMAIN_ACCOUNT || object_active.domain == FL_STORE_DOMAIN_COMPANION)
        store_stage(action == FL_STORE_OBJECT_LOAD ? "load" : "modify", rc);
    if (action == FL_STORE_OBJECT_LOAD && !rc) {
        object_active.output_size = size;
        object_active.ready = 1;
        rep->required = size;
        size_t chunk = size > FL_STORE_OBJECT_CHUNK ? FL_STORE_OBJECT_CHUNK : size;
        memcpy(rep->bytes, object_active.output, chunk);
        rep->chunk_size = chunk;
        if (!size) {
            store_object_reset();
            return 0;
        }
        if (chunk == size) {
            store_object_reset();
            return 0;
        }
        object_active.offset = chunk;
        return 0;
    }
    if (action == FL_STORE_OBJECT_LOAD && rc == -ENOSPC)
        rep->required = size;
    store_object_reset();
    return rc;
}
