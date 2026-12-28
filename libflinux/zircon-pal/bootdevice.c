// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/bootdevice.h>
#include <pthread.h>
#include <string.h>

// Supervisor state only. VirtIO is not one of Huawei's four boot media.
// A board selects the medium before the Linux storage driver probes it.
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned medium = FL_BOOT_UNKNOWN;
static struct fl_boot_identity identity;
enum { CID = 1, PRODUCT = 2, MANUFACTURER = 4 };
static unsigned fields;

void set_bootdevice_type(unsigned type) {
    pthread_mutex_lock(&lock);
    medium = type < FL_BOOT_UNKNOWN ? type : FL_BOOT_UNKNOWN;
    identity = (struct fl_boot_identity){0};
    fields = 0;
    pthread_mutex_unlock(&lock);
}

unsigned get_bootdevice_type(void) {
    pthread_mutex_lock(&lock);
    unsigned result = medium;
    pthread_mutex_unlock(&lock);
    return result;
}

void set_bootdevice_cid(unsigned *cid) {
    pthread_mutex_lock(&lock);
    // mmc.c starts a new identity with the CID on every probe.
    fields = 0;
    identity = (struct fl_boot_identity){0};
    if (medium == FL_BOOT_EMMC && cid) {
        memcpy(identity.cid, cid, sizeof identity.cid);
        fields = CID;
    }
    pthread_mutex_unlock(&lock);
}

void set_bootdevice_product_name(char *name) {
    pthread_mutex_lock(&lock);
    fields &= ~PRODUCT;
    if ((fields & CID) && name) {
        size_t n = 0;
        while (n < sizeof identity.product - 1 && name[n])
            ++n;
        memcpy(identity.product, name, n);
        identity.product[n] = 0;
        fields |= PRODUCT;
    }
    pthread_mutex_unlock(&lock);
}

void set_bootdevice_manfid(unsigned id) {
    pthread_mutex_lock(&lock);
    if (fields & CID) {
        identity.manufacturer = id;
        fields |= MANUFACTURER;
    }
    pthread_mutex_unlock(&lock);
}

int fl_boot_identity_read(struct fl_boot_identity *out) {
    if (!out)
        return -22;
    pthread_mutex_lock(&lock);
    int rc = fields == (CID | PRODUCT | MANUFACTURER) ? 0 : -61;
    *out = rc ? (struct fl_boot_identity){0} : identity;
    pthread_mutex_unlock(&lock);
    return rc;
}
