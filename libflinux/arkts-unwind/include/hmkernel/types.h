#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
typedef uintptr_t uptr_t, __uptr_t;
typedef uint8_t __u8;
typedef uint64_t __u64;
typedef bool __bool;
#define __false false
#define __true true
#ifndef __NULL
#define __NULL NULL
#endif
#define ptr_to_type(ptr,type) ((type)(const void *)(ptr))
#define mem_zero_s(frame) ((frame) = (struct stack_frame_s){0})
#define FL_COUNT(_1,_2,_3,_4,_5,_6,_7,_8,_9,_10,_11,_12,_13,_14,_15,_16,_17,_18,N,...) N
#define VA_ARGS_NUM(...) FL_COUNT(__VA_ARGS__,18,17,16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0)
