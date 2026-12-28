#include "fl_abi.h"
#include <liblinux/fl_port.h>

// Guest errno values are Linux AArch64 values, independent of the host libc.
long fl_dispatch(long a, long b, long c, long d, long e, long f, long nr) {
    (void)d;
    (void)e;
    (void)f;
    switch (nr) {
    case FL_clock_gettime: {
        if (a != 1 && a != 6)
            return -22;
        int64_t ns;
        if (fl_monotonic_ns(&ns) < 0)
            return -5;
        struct fl_timespec ts = {ns / 1000000000, ns % 1000000000};
        return __arch_copy_to_user((void *)b, &ts, sizeof ts) ? -14 : 0;
    }
    case FL_write: {
        if (a != 1 && a != 2)
            return -9;
        if (c < 0)
            return -22;
        if (!c)
            return 0;
        char buf[4096];
        unsigned long size = c > (long)sizeof buf ? sizeof buf : (unsigned long)c;
        if (__arch_copy_from_user(buf, (void *)b, size))
            return -14;
        return fl_console_write((int)a, buf, size);
    }
    default:
        return -38;
    }
}
#ifdef FL_HOST_TEST
long fl_call(long nr, long a, long b, long c, long d, long e, long f) {
    return fl_dispatch(a, b, c, d, e, f, nr);
}
#endif
