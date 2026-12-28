// SPDX-License-Identifier: GPL-2.0-only
#include "account_qemu.h"
#include "store-wire.h"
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
#ifdef __Fuchsia__
extern int store_issue_object(unsigned action, uint32_t domain, const void *id, size_t id_size,
                              void *data, size_t *data_size) __attribute__((weak));
extern int hub_tee_object(unsigned action, uint32_t domain, const void *id, size_t id_size,
                          void *data, size_t *data_size) __attribute__((weak));
#elif defined(FL_CHILD)
extern int hub_tee_object(unsigned action, uint32_t domain, const void *id, size_t id_size,
                          void *data, size_t *data_size);
#endif

static int random_bytes(void *context, void *out, size_t size) {
    (void)context;
#ifdef __Fuchsia__
    zx_cprng_draw(out, size);
    return 0;
#elif defined(__APPLE__)
    arc4random_buf(out, size);
    return 0;
#elif defined(__linux__)
    return getrandom(out, size, 0) == (ssize_t)size ? 0 : -EIO;
#else
    return -ENOSYS;
#endif
}
static uint64_t monotonic_seconds(void *context) {
    (void)context;
#ifdef __Fuchsia__
    return zx_clock_get_monotonic() / 1000000000;
#else
    struct timespec ts;
    return clock_gettime(CLOCK_MONOTONIC, &ts) ? UINT64_MAX : (uint64_t)ts.tv_sec;
#endif
}
static int load(void *context, const void *id, size_t id_size, void *data, size_t *size) {
    (void)context;
#if defined(__Fuchsia__)
    if (store_issue_object)
        return store_issue_object(FL_STORE_OBJECT_LOAD, FL_STORE_DOMAIN_ACCOUNT, id, id_size, data, size);
    if (hub_tee_object)
        return hub_tee_object(FL_STORE_OBJECT_LOAD, FL_STORE_DOMAIN_ACCOUNT, id, id_size, data, size);
#elif defined(FL_CHILD)
    return hub_tee_object(FL_STORE_OBJECT_LOAD, FL_STORE_DOMAIN_ACCOUNT, id, id_size, data, size);
#else
    (void)id; (void)id_size; (void)data; (void)size;
#endif
    return -ENOSYS;
}
static int store(void *context, const void *id, size_t id_size,
                 const void *data, size_t size, int replace) {
    (void)context;
    size_t actual = size;
#if defined(__Fuchsia__)
    unsigned action = replace ? FL_STORE_OBJECT_REPLACE : FL_STORE_OBJECT_CREATE;
    if (store_issue_object)
        return store_issue_object(action, FL_STORE_DOMAIN_ACCOUNT, id, id_size, (void *)data, &actual);
    if (hub_tee_object)
        return hub_tee_object(action, FL_STORE_DOMAIN_ACCOUNT, id, id_size, (void *)data, &actual);
#elif defined(FL_CHILD)
    return hub_tee_object(replace ? FL_STORE_OBJECT_REPLACE : FL_STORE_OBJECT_CREATE,
                          FL_STORE_DOMAIN_ACCOUNT, id, id_size, (void *)data, &actual);
#else
    (void)id; (void)id_size; (void)data; (void)size; (void)replace; (void)actual;
#endif
    return -ENOSYS;
}
static int remove_object(void *context, const void *id, size_t id_size) {
    (void)context;
#if defined(__Fuchsia__)
    size_t none = 0;
    if (store_issue_object)
        return store_issue_object(FL_STORE_OBJECT_DESTROY, FL_STORE_DOMAIN_ACCOUNT,
                                  id, id_size, NULL, &none);
    if (hub_tee_object)
        return hub_tee_object(FL_STORE_OBJECT_DESTROY, FL_STORE_DOMAIN_ACCOUNT,
                              id, id_size, NULL, &none);
#elif defined(FL_CHILD)
    size_t none = 0;
    return hub_tee_object(FL_STORE_OBJECT_DESTROY, FL_STORE_DOMAIN_ACCOUNT,
                          id, id_size, NULL, &none);
#else
    (void)id; (void)id_size;
#endif
    return -ENOSYS;
}
void fl_account_qemu_provider(struct fl_account_auth *provider, void *context) {
    memset(provider, 0, sizeof *provider);
    provider->context = context;
    provider->random = random_bytes;
    provider->now = monotonic_seconds;
    provider->load = load;
    provider->store = store;
    provider->remove = remove_object;
}

static int ready;
static struct fl_account_auth installed;
static int has_installed;
void fl_account_qemu_install(const struct fl_account_auth *callbacks) {
    fl_account_qemu_stop();
    if (callbacks) {
        installed = *callbacks;
        has_installed = 1;
    }
}
TEEC_Result fl_account_qemu_dispatch(uint32_t command, TEEC_Operation *operation) {
    if (!ready) {
        struct fl_account_auth provider;
        if (has_installed)
            provider = installed;
        else
            fl_account_qemu_provider(&provider, NULL);
        int rc = fl_account_ta_start(&provider);
        fl_account_auth_wipe(&provider, sizeof provider);
        if (rc)
            return rc == -ENOSYS || rc == -EACCES || rc == -ENOENT ?
                   TEEC_ERROR_BAD_STATE : TEEC_ERROR_GENERIC;
        ready = 1;
    }
    return fl_account_ta_dispatch(command, operation);
}
void fl_account_qemu_stop(void) {
    if (ready)
        fl_account_ta_stop();
    ready = 0;
    if (has_installed) {
        fl_account_auth_wipe(&installed, sizeof installed);
        has_installed = 0;
    }
}
