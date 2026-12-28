#pragma once
// Guest access always uses the PAL. No in-kernel address limit override.
typedef unsigned mm_segment_t;
#define USER_DS 1U
static inline mm_segment_t get_fs(void) { return USER_DS; }
static inline void set_fs(mm_segment_t segment) { (void)segment; }
