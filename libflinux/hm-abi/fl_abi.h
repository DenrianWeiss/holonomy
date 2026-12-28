#pragma once
#include <stdint.h>
#define LSCNO_DEF(name, nr) FL_##name = nr,
enum fl_nr {
#include "lscno_def.h"
};
#undef LSCNO_DEF
struct fl_timespec {
    int64_t sec, nsec;
};
_Static_assert(sizeof(long) == 8 && sizeof(void *) == 8, "LP64 required");
long fl_call(long nr, long a, long b, long c, long d, long e, long f);
long fl_dispatch(long a, long b, long c, long d, long e, long f, long nr);
