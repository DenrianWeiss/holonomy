// SPDX-License-Identifier: GPL-2.0-only
#include "runtime.h"
#include "service.h"
#include "store-wire.h"
#include <errno.h>
struct tee_store *volume;
static struct tee_block disk;
int store_issue_object(unsigned action, uint32_t domain, const void *id, size_t id_size, void *buf,
                       size_t *size) {
    if (!volume)
        return -EINVAL;
    if (action == FL_STORE_OBJECT_DESTROY)
        return tee_store_object_destroy(volume, domain, id, id_size);
    if (!size)
        return -EINVAL;
    switch (action) {
    case FL_STORE_OBJECT_CREATE:
    case FL_STORE_OBJECT_REPLACE:
        return tee_store_object_create(volume, domain, id, id_size, buf, *size,
                                       action == FL_STORE_OBJECT_REPLACE);
    case FL_STORE_OBJECT_LOAD:
        return tee_store_object_load(volume, domain, id, id_size, buf, size);
    default:
        return -EINVAL;
    }
}
int iz_start(struct config *cfg) {
    int rc = iz_disk_start(&disk);
    if (!rc)
#ifdef IZ_INTEGRATED
        rc=tee_store_open_with_limit(&disk,cfg->key,&volume,cfg->provision,65536);
#else
        rc = (cfg->provision ? tee_store_open : tee_store_reopen)(&disk, cfg->key, &volume);
#endif
    fl_store_clear(cfg->key, sizeof cfg->key);
    return rc ? rc : fl_tee_sim_start();
}
int iz_stop(void) {
    tee_store_close(volume);
    volume = NULL;
    return iz_disk_stop();
}
