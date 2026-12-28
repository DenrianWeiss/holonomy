// SPDX-License-Identifier: GPL-2.0-only
// Same command layout as samples/ldk/vendor/sd_helper.c. The local PAL
// supplies a bounded call frame in place of a HongMeng RPC activation.
#include <liblinux/proxy.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
enum { MAJORS = 64 };
static _Atomic(fl_proxy_fn) methods[MAJORS];
struct buffer {
    uintptr_t base;
    size_t size;
};
struct frame {
    struct buffer request, reply;
};
static _Thread_local const struct frame *current;

int liblinux_pal_proxy_register(unsigned cmd, fl_proxy_fn fn) {
    unsigned major = cmd >> 16;
    if (major >= MAJORS || !fn)
        return -22;
    fl_proxy_fn empty = NULL;
    return atomic_compare_exchange_strong(methods + major, &empty, fn) ? 0 : -17;
}

int liblinux_pal_proxy_handler(unsigned cmd, void *rd, size_t n, void *wr, size_t m) {
    unsigned major = cmd >> 16;
    if (major >= MAJORS)
        return -22;
    fl_proxy_fn fn = atomic_load(methods + major);
    if (!fn)
        return -38;
    if ((n && !rd) || (m && !wr) || n > UINTPTR_MAX - (uintptr_t)rd ||
        m > UINTPTR_MAX - (uintptr_t)wr)
        return -14;
    const struct frame frame = {{(uintptr_t)rd, n}, {(uintptr_t)wr, m}};
    const struct frame *parent = current;
    current = &frame;
    int rc = fn(cmd, rd, n, wr, m);
    current = parent;
    return rc;
}
static int contains(struct buffer window, const void *ptr, size_t n) {
    uintptr_t addr = (uintptr_t)ptr;
    return addr >= window.base && n <= window.size && addr - window.base <= window.size - n;
}
int liblinux_pal_copy_from_caller(void *dst, const void *src, unsigned long n) {
    if (!current || (n && !dst) || !contains(current->request, src, n))
        return -14;
    if (n)
        memmove(dst, src, n);
    return 0;
}
int liblinux_pal_copy_to_caller(void *dst, const void *src, unsigned long n) {
    if (!current || (n && !src) || !contains(current->reply, dst, n))
        return -14;
    if (n)
        memmove(dst, src, n);
    return 0;
}
