// SPDX-License-Identifier: GPL-2.0-only
// Concurrent-safe: no shared scratch and no dependency on the descriptor gate.
// Reading VMO handles directly avoids VMAR address-space lock churn (runner
// shares root VMAR with guest mappings via map_guest) and keeps short reads
// reported as EIO rather than a fault in the supervisor. 256 KiB chunks cut
// zx_vmo_read syscall count 4x over 64 KiB with bounded 512 KiB scratch.
#include <errno.h>
#include <stdlib.h>
#include <string.h>
static int install_compare_bytes(zx_handle_t source, zx_handle_t pin, size_t size) {
    enum { BLOCK = 256 * 1024 };
    if (!size)
        return 0;
    // Small extracted modules vastly outnumber multi-MiB bundles.
    size_t capacity = size < BLOCK ? size : BLOCK;
    // One private allocation per pin. Round the second half up for
    // aligned VMO copies even when the last page is incomplete.
    size_t stride = (capacity + 15) & ~(size_t)15;
    unsigned char *input = malloc(stride + capacity);
    if (!input)
        return -ENOMEM;
    unsigned char *copy = input + stride;
    int rc = 0;
    for (size_t off = 0; off < size;) {
        size_t len = size - off < BLOCK ? size - off : BLOCK;
        if (zx_vmo_read(source, input, off, len) || zx_vmo_read(pin, copy, off, len)) {
            rc = -EIO;
            break;
        }
        if (memcmp(input, copy, len)) {
            rc = -ESTALE;
            break;
        }
        off += len;
    }
    free(input);
    return rc;
}
