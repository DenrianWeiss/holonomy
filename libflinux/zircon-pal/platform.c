#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE
#include <string.h>
#define _POSIX_C_SOURCE 200809L
#include <liblinux/fl_port.h>
#include <unistd.h>
#ifdef __Fuchsia__
#include <zircon/process.h>
#include <zircon/syscalls.h>
#else
#include <string.h>
#include <time.h>
#include <sys/random.h>
#endif

static unsigned long long clocksource_read(void) {
#ifdef __Fuchsia__
    return zx_clock_get_monotonic();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        return UINT64_MAX;
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
#endif
}

const struct lnxbase_clocksource *lnxbase_default_clocksource(void) {
    static const struct lnxbase_clocksource source = {clocksource_read, 1, 0};
    return &source;
}

int fl_monotonic_ns(int64_t *ns) {
    const struct lnxbase_clocksource *source = lnxbase_default_clocksource();
    uint64_t cycles = source->read();
    if (cycles > INT64_MAX)
        return -1;
    *ns = (int64_t)cycles;
    return 0;
}

static int transfer(void *dst, const void *src, unsigned long n, int to_guest) {
    if (!n)
        return 0;
    if (!src || !dst)
        return -14;
#ifdef __Fuchsia__
    // The remote side of the debugger syscalls uses VMO access, ignoring
    // mapping permissions. Keep the guest on the local usercopy side so
    // Zircon checks every page, including protection changes after mmap.
    uintptr_t d = (uintptr_t)dst, s = (uintptr_t)src;
    if (n > UINTPTR_MAX - d || n > UINTPTR_MAX - s)
        return -14;
    while (n) {
        size_t take = n > 262144 ? 262144 : n, actual = 0;
        zx_status_t status =
            to_guest ? zx_process_read_memory(zx_process_self(), s, (void *)d, take, &actual)
                     : zx_process_write_memory(zx_process_self(), d, (const void *)s, take, &actual);
        if (status != ZX_OK || !actual || actual > take)
            return -14;
        d += actual;
        s += actual;
        n -= actual;
    }
    return 0;
#else
    // Native test harness accepts only trusted in-process buffers.
    (void)to_guest;
    memcpy(dst, src, n);
    return 0;
#endif
}
int liblinux_pal_copy_to_user(void *dst, const void *src, unsigned long n) {
    return transfer(dst, src, n, 1);
}
int liblinux_pal_copy_from_user(void *dst, const void *src, unsigned long n) {
    return transfer(dst, src, n, 0);
}
long fl_console_write(int fd, const void *buf, unsigned long size) {
#ifdef __Fuchsia__
    (void)fd;
    return zx_debug_write(buf, size) == ZX_OK ? (long)size : -5;
#else
    long count = write(fd, buf, size);
    return count < 0 ? -5 : count;
#endif
}

unsigned long liblinux_pal_get_time_us(void) {
    int64_t ns;
    return fl_monotonic_ns(&ns) ? 0 : (unsigned long)ns / 1000;
}
int liblinux_pal_copy_in_user(void *dst, const void *src, unsigned long n) {
    unsigned char page[4096];
    if (n && (!dst || !src))
        return -14;
    uintptr_t d = (uintptr_t)dst, s = (uintptr_t)src;
    if (n > UINTPTR_MAX - d || n > UINTPTR_MAX - s)
        return -14;
    for (size_t copied = 0; copied < n;) {
        size_t size = n - copied < sizeof page ? n - copied : sizeof page;
        size_t offset = d > s ? n - copied - size : copied;
        if (liblinux_pal_copy_from_user(page, (void *)(s + offset), size) ||
            liblinux_pal_copy_to_user((void *)(d + offset), page, size))
            return -14;
        copied += size;
    }
    return 0;
}
int liblinux_pal_strcpy_from_user(void *dst, const void *src, unsigned long n) {
    uintptr_t addr = (uintptr_t)src;
    if (!dst || !src || n > UINTPTR_MAX - addr)
        return -14;
    for (size_t i = 0; i < n;) {
        size_t size = 4096 - ((addr + i) & 4095);
        if (size > n - i)
            size = n - i;
        char *p = (char *)dst + i;
#ifdef __Fuchsia__
        if (liblinux_pal_copy_from_user(p, (void *)(addr + i), size))
            return -14;
        if (memchr(p, 0, size))
            return 0;
#else
        for (size_t j = 0; j < size; j++)
            if (!(p[j] = ((const char *)src)[i + j]))
                return 0;
#endif
        i += size;
    }
    return -36;
}
int liblinux_pal_get_random_bytes(void *buf, int size) {
    if (size < 0)
        return -22;
    if (!size)
        return 0;
    if (!buf)
        return -14;
#ifdef __Fuchsia__
    zx_cprng_draw(buf, (size_t)size);
    return 0;
#else
    for (int pos = 0; pos < size;) {
        int n = size - pos > 256 ? 256 : size - pos;
        if (getentropy((char *)buf + pos, n))
            return -5;
        pos += n;
    }
    return 0;
#endif
}
int liblinux_pal_get_random_u32(uint32_t *v) { return liblinux_pal_get_random_bytes(v, sizeof *v); }
int liblinux_pal_get_random_u64(uint64_t *v) { return liblinux_pal_get_random_bytes(v, sizeof *v); }
int fl_strncpy_s(char *to, size_t size, const char *from, size_t limit) {
    if (!to || !from || !size || size != limit)
        return 22;
    for (size_t i = 0; i < size; i++) {
        to[i] = from[i];
        if (!to[i])
            return 0;
    }
    to[0] = 0;
    return 34;
}
