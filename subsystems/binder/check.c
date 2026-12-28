#include <sys/types.h>
#include "binder.h"
_Static_assert(BINDER_CURRENT_PROTOCOL_VERSION == 8, "protocol");
_Static_assert(BINDER_VERSION == 0xc0046209UL, "version ioctl");
_Static_assert(BINDER_SET_MAX_THREADS == 0x40046205UL, "threads ioctl");
