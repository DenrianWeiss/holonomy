// SPDX-License-Identifier: GPL-2.0-only
#ifndef FL_STALL_DIAG_H_
#define FL_STALL_DIAG_H_

#include <pthread.h>
#include <stdint.h>
#include <zircon/types.h>

#ifdef __cplusplus
extern "C" {
#endif

void fl_cpu_queues_diag(char *buf, unsigned cap);
void fl_pal_futex_watch(pthread_t self_tid);
void fl_pal_futex_snapshot(uintptr_t *word, int *expected, int64_t *timeout,
                           uintptr_t *lr, char *wchan, unsigned cap);

#ifdef __cplusplus
}
#endif

#endif
