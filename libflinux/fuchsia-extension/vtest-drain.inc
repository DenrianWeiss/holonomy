// SPDX-License-Identifier: GPL-2.0-only
// The scalar vtest stream carries neither records nor SCM_RIGHTS.
// Borrow one scratch area per supervisor, and return it before sleeping.
// A failed allocation or empty socket falls through to normal stream I/O.
static _Atomic(char *) vtest_scratch;
static int vtest_drain(zx_handle_t socket, struct vector *vec, long *result) {
    const size_t limit = 192 * 1024;
    size_t n = vec->len < limit ? vec->len : limit;
    char local[256], *p = local;
    if (!n)
        return 0;
    if (n > sizeof local) {
        p = atomic_exchange_explicit(&vtest_scratch, NULL, memory_order_acquire);
        if (!p && !(p = malloc(limit)))
            return 0;
    }
    size_t actual = 0;
    int status = zx_socket_read(socket, 0, p, n, &actual);
    if (!status)
        *result = scatter_io(vec, 1, p, actual);
    if (p != local)
        free(atomic_exchange_explicit(&vtest_scratch, p, memory_order_acq_rel));
    return !status;
}
