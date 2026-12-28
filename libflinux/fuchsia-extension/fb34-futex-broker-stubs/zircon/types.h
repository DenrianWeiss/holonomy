#pragma once
#include <stddef.h>
#include <stdint.h>
typedef int zx_handle_t;
typedef int zx_status_t;
typedef uint64_t zx_koid_t;
typedef int64_t zx_time_t;
typedef uint32_t zx_signals_t;
typedef uint32_t zx_rights_t;
typedef uint32_t zx_vm_option_t;
#define ZX_HANDLE_INVALID 0
#define ZX_TIME_INFINITE INT64_MAX
#define ZX_ERR_TIMED_OUT (-21)
#define ZX_ERR_BAD_HANDLE (-11)
#define ZX_ERR_INVALID_ARGS (-10)
#define ZX_ERR_BAD_STATE (-20)
#define ZX_USER_SIGNAL_0 1u
#define ZX_RIGHT_DUPLICATE (1u << 0)
#define ZX_RIGHT_TRANSFER (1u << 1)
#define ZX_RIGHT_READ (1u << 2)
#define ZX_RIGHT_WRITE (1u << 3)
#define ZX_RIGHT_MAP (1u << 4)
#define ZX_RIGHT_SAME_RIGHTS 0u
#define ZX_VM_PERM_READ 1u
#define ZX_VM_PERM_WRITE 2u
#define ZX_INFO_HANDLE_BASIC 1u
