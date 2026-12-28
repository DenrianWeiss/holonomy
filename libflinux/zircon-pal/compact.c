// SPDX-License-Identifier: GPL-2.0-only
// ldk_compact.c hands off isolated, free Linux blocks from a single zone.
// Each word contains a physical byte address and a 4 KiB page order.
// Coalesce existing buddies only. Never relocate live pages or invent PFNs.
#include <liblinux/pin.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long long block;
static int compare(const void *a, const void *b) {
    block x = *(const block *)a, y = *(const block *)b;
    return (x > y) - (x < y);
}

int lnxbase_iofast_compact_pfn_v(unsigned target, block *array, unsigned long count,
                                  unsigned flags, unsigned *result) {
    if (!result || target > 10 || count > UINT_MAX || (!array && count))
        return -22;
    if (flags)
        return -95;
    if (!count) {
        *result = 0;
        return 0;
    }
    block local[16];
    block *sorted = count <= 16 ? local : malloc(count * sizeof(block));
    if (!sorted)
        return -12;
    memcpy(sorted, array, count * sizeof(block));
    qsort(sorted, count, sizeof(block), compare);
    block last = 0;
    unsigned n = 0;
    int rc = -22;
    for (unsigned long i = 0; i < count; i++) {
        unsigned order = sorted[i] & 4095;
        block addr = sorted[i] & ~4095ULL;
        if (order > target || addr < last)
            goto done;
        block size = 4096ULL << order;
        if ((addr & (size - 1)) || addr > ULLONG_MAX - size)
            goto done;
        last = addr + size;
        while (order < target && n && (addr & size) &&
               sorted[n - 1] == ((addr - size) | order)) {
            n--;
            addr -= size;
            order++;
            size *= 2;
        }
        sorted[n++] = addr | order;
    }
    memcpy(array, sorted, n * sizeof(block));
    *result = n;
    rc = 0;
done:
    if (sorted != local)
        free(sorted);
    return rc;
}
