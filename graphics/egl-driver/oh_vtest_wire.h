// SPDX-License-Identifier: MIT
#pragma once
#include <pthread.h>

// A vtest stream carries untagged response bytes. Serialize whole protocol
// transactions, not individual writes. A submit can recursively upload
// changed DMA resources and a shared-memory transfer can issue a busy wait.
static inline int
fl_wire_init(pthread_mutex_t *wire)
{
   pthread_mutexattr_t attr;
   int rc = pthread_mutexattr_init(&attr);
   if (rc)
      return rc;
   rc = pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
   if (!rc)
      rc = pthread_mutex_init(wire, &attr);
   pthread_mutexattr_destroy(&attr);
   return rc;
}

static inline void
fl_wire_unlock(pthread_mutex_t **wire)
{
   pthread_mutex_unlock(*wire);
}

#define FL_VTEST_GUARD(ws) \
   pthread_mutex_t *wire __attribute__((cleanup(fl_wire_unlock))) = &(ws)->wire; \
   pthread_mutex_lock(wire)
