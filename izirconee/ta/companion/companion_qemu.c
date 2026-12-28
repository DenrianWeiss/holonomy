// SPDX-License-Identifier: GPL-2.0-only
#include "companion.h"
#include "companion_crypto.h"
#include "../store-wire.h"
#include <errno.h>
#include <string.h>
#ifdef __Fuchsia__
#include <zircon/syscalls.h>
#else
#include <stdlib.h>
#include <time.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#endif

#if defined(FL_CHILD) && !defined(IZ_DIRECT_STORE)
__attribute__((weak))
extern int hub_tee_object(unsigned action, uint32_t domain, const void *id,
                          size_t id_size, void *data, size_t *data_size);
#endif

static int fl_co_qemu_random_bytes(void *context, void *out, size_t size) {
    (void)context;
    if (size && !out)
        return -EINVAL;
#ifdef __Fuchsia__
    zx_cprng_draw(out, size);
    return 0;
#elif defined(__APPLE__)
    arc4random_buf(out, size);
    return 0;
#elif defined(__linux__)
    uint8_t *p = out;
    size_t left = size;
    while (left) {
        ssize_t n = getrandom(p, left, 0);
        if (n <= 0)
            return -EIO;
        p += n;
        left -= (size_t)n;
    }
    return 0;
#else
    (void)out;
    (void)size;
    return -ENOSYS;
#endif
}

static uint64_t fl_co_qemu_monotonic_seconds(void *context) {
    (void)context;
#ifdef __Fuchsia__
    return zx_clock_get_monotonic() / 1000000000u;
#else
    struct timespec ts;
    return clock_gettime(CLOCK_MONOTONIC, &ts) ? UINT64_MAX : (uint64_t)ts.tv_sec;
#endif
}

static int object_call(unsigned action, const void *id, size_t id_size,
                       void *data, size_t *data_size) {
#ifdef IZ_DIRECT_STORE
    return store_issue_object(action, FL_STORE_DOMAIN_COMPANION, id, id_size, data, data_size);
#elif defined(FL_CHILD)
    if (!hub_tee_object)
        return -ENOSYS;
    return hub_tee_object(action, FL_STORE_DOMAIN_COMPANION, id, id_size,
                          data, data_size);
#else
    (void)action;
    (void)id;
    (void)id_size;
    (void)data;
    (void)data_size;
    return -ENOSYS;
#endif
}

static int load_object(void *context, const void *id, size_t id_size,
                       void *data, size_t *data_size) {
    (void)context;
    return object_call(FL_STORE_OBJECT_LOAD, id, id_size, data, data_size);
}

static int create_object(void *context, const void *id, size_t id_size,
                         const void *data, size_t size) {
    (void)context;
    size_t actual = size;
    return object_call(FL_STORE_OBJECT_CREATE, id, id_size, (void *)data, &actual);
}

static int replace_object(void *context, const void *id, size_t id_size,
                          const void *data, size_t size) {
    (void)context;
    size_t actual = size;
    return object_call(FL_STORE_OBJECT_REPLACE, id, id_size, (void *)data, &actual);
}

static int destroy_object(void *context, const void *id, size_t id_size) {
    (void)context;
    size_t none = 0;
    return object_call(FL_STORE_OBJECT_DESTROY, id, id_size, NULL, &none);
}

void fl_companion_default_provider(struct fl_companion_provider *provider,
                                   void *context) {
    if (!provider)
        return;
    memset(provider, 0, sizeof *provider);
    provider->context = context;
    provider->random = fl_co_qemu_random_bytes;
    provider->monotonic_seconds = fl_co_qemu_monotonic_seconds;
    provider->load = load_object;
    provider->create = create_object;
    provider->replace = replace_object;
    provider->destroy = destroy_object;
    provider->trust_peer = NULL;
    provider->authorize = NULL;
}

static int fl_co_qemu_ready;
static struct fl_companion *fl_co_qemu_active;
static struct fl_companion_provider fl_co_qemu_installed;
static int fl_co_qemu_has_installed;

void fl_companion_qemu_install(const struct fl_companion_provider *provider) {
    fl_companion_qemu_stop();
    if (provider) {
        fl_co_qemu_installed = *provider;
        fl_co_qemu_has_installed = 1;
    }
}

TEEC_Result fl_companion_qemu_dispatch(uint32_t command, TEEC_Operation *operation) {
    if (!fl_co_qemu_ready) {
        struct fl_companion_provider provider;
        if (fl_co_qemu_has_installed) {
            provider = fl_co_qemu_installed;
        } else {
            fl_companion_default_provider(&provider, NULL);
        }
        int rc = fl_companion_init(&fl_co_qemu_active, &provider);
        if (fl_co_qemu_has_installed)
            fl_co_wipe(&provider, sizeof provider);
        if (rc)
            return (rc == -ENOSYS || rc == -EACCES || rc == -ENOENT)
                       ? TEEC_ERROR_BAD_STATE : TEEC_ERROR_GENERIC;
        fl_co_qemu_ready = 1;
    }
    return fl_companion_dispatch(fl_co_qemu_active, command, operation);
}

void fl_companion_qemu_stop(void) {
    if (fl_co_qemu_ready && fl_co_qemu_active)
        fl_companion_close(fl_co_qemu_active);
    fl_co_qemu_active = NULL;
    fl_co_qemu_ready = 0;
    if (fl_co_qemu_has_installed) {
        fl_co_wipe(&fl_co_qemu_installed, sizeof fl_co_qemu_installed);
        fl_co_qemu_has_installed = 0;
    }
}
