// SPDX-License-Identifier: GPL-2.0-only
// XDP obtains a range, then releases pages individually with vaddr == 0.
// Use one Zircon PMT per page. No guest-provided handle is accepted.
#include <liblinux/pin.h>
#include "../dma-buf/dma.h"
#include <pthread.h>
#include <stdlib.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>

struct page_pin {
    unsigned long long pa;
    unsigned long va;
    zx_handle_t pmt;
    struct page_pin *next;
};
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct page_pin *pins;
static zx_handle_t device;
static fl_page_address page_address;

int fl_xdp_bind(zx_handle_t bti, fl_page_address translate) {
    zx_info_handle_basic_t info;
    if (!translate || zx_object_get_info(bti, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL)
        || info.type != ZX_OBJ_TYPE_BTI)
        return -22;
    pthread_mutex_lock(&lock);
    int rc = -16;
    if (!device) {
        zx_handle_t copy;
        rc = zx_handle_duplicate(bti, ZX_RIGHT_MAP, &copy) ? -13 : 0;
        if (!rc) {
            device = copy;
            page_address = translate;
        }
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

int fl_xdp_unbind(void) {
    pthread_mutex_lock(&lock);
    int rc = pins ? -16 : 0;
    if (!rc && device) {
        zx_handle_close(device);
        device = ZX_HANDLE_INVALID;
        page_address = NULL;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

static int drop(struct page_pin *list) {
    int rc = 0;
    while (list) {
        struct page_pin *next = list->next;
        if (zx_pmt_unpin(list->pmt))
            rc = -5;
        free(list);
        list = next;
    }
    return rc;
}

static int valid(unsigned long va, size_t len, unsigned long long *pa, size_t count) {
    return pa && len && !((va | len) & 4095) && va <= UINTPTR_MAX - len && len / 4096 == count;
}

int liblinux_pal_get_user_pages(unsigned long va, size_t len, unsigned long long *pa, size_t count) {
    if (!va || !valid(va, len, pa, count))
        return -22;
    pthread_mutex_lock(&lock);
    int rc = -19;
    zx_handle_t vmo;
    zx_koid_t koid;
    size_t offset;
    if (!device)
        goto done;
    rc = fl_dma_mapped_rw(va, len, &vmo, &koid, &offset);
    if (rc)
        goto done;
    struct page_pin *fresh = NULL;
    struct page_pin **tail = &fresh;
    for (size_t i = 0; i < count; ++i, offset += 4096) {
        struct page_pin *p = calloc(1, sizeof *p);
        if (!p) {
            rc = -12;
            break;
        }
        zx_paddr_t iova;
        zx_status_t status = zx_bti_pin(device, ZX_BTI_PERM_READ | ZX_BTI_PERM_WRITE,
                                        vmo, offset, 4096, &iova, 1, &p->pmt);
        if (status) {
            free(p);
            rc = status == ZX_ERR_ACCESS_DENIED ? -13 : -5;
            break;
        }
        p->va = va + i * 4096;
        *tail = p;
        tail = &p->next;
        rc = page_address(koid, offset, iova, &p->pa);
        if (rc || !p->pa || (p->pa & 4095)) {
            if (rc >= 0)
                rc = -14;
            break;
        }
    }
    zx_handle_close(vmo);
    if (rc) {
        drop(fresh);
    } else {
        size_t i = 0;
        for (struct page_pin *p = fresh; p; p = p->next)
            pa[i++] = p->pa;
        *tail = pins;
        pins = fresh;
    }
done:
    pthread_mutex_unlock(&lock);
    return rc;
}

int liblinux_pal_put_user_pages(unsigned long va, size_t len, unsigned long long *pa, size_t count) {
    if (!valid(va, len, pa, count))
        return -22;
    pthread_mutex_lock(&lock);
    struct page_pin *release = NULL;
    int rc = 0;
    for (size_t i = 0; i < count; i++) {
        struct page_pin **at = &pins;
        while (*at && ((*at)->pa != pa[i] || (va && (*at)->va != va + i * 4096)))
            at = &(*at)->next;
        if (!*at) {
            rc = -2;
            break;
        }
        struct page_pin *p = *at;
        *at = p->next;
        p->next = release;
        release = p;
    }
    if (rc) {
        while (release) {
            struct page_pin *p = release;
            release = p->next;
            p->next = pins;
            pins = p;
        }
    } else {
        rc = drop(release);
    }
    pthread_mutex_unlock(&lock);
    return rc;
}
