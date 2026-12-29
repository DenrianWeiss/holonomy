// SPDX-License-Identifier: MIT
#pragma once
#include <errno.h>
#include <stdbool.h>

// A CPU rasterizer has no hardware reset interrupt. Propagate loss of its
// backing device to existing contexts; a new context starts at the current
// generation. Backends with a reset notification can use the same publisher.
static inline unsigned oh_reset_epoch(const unsigned *epoch)
{
   return __atomic_load_n(epoch, __ATOMIC_ACQUIRE);
}
static inline void oh_reset_publish(unsigned *epoch)
{
   __atomic_add_fetch(epoch, 1u, __ATOMIC_RELEASE);
}
static inline void oh_reset_map_error(unsigned *epoch, int err)
{
   if (err == ENODEV || err == EIO)
      oh_reset_publish(epoch);
}
static inline bool oh_reset_poll(const unsigned *epoch, unsigned *seen)
{
   unsigned current = oh_reset_epoch(epoch);
   if (current == *seen)
      return false;
   *seen = current;
   return true;
}
