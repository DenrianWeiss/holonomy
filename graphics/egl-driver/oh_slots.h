// SPDX-License-Identifier: MIT
// Private to one serialized vtest connection. A slot owns a reference to
// the sampler, not to a numeric fd or to the producer's mutable frontbuffer.
#pragma once
#include <sys/stat.h>
#include <stdint.h>
#include <stdbool.h>

struct fl_slot_key {
   uint64_t device, inode;
   unsigned width, height, stride, format;
};
struct fl_slot {
   struct fl_slot_key key;
   struct virgl_hw_res *texture;
   uint64_t used;
};
struct fl_slots {
   struct fl_slot entries[4];
   uint64_t clock;
};

static inline struct fl_slot_key
fl_slot_key(int fd, unsigned width, unsigned height, unsigned stride, unsigned format)
{
   struct stat st;
   if (!((width == 1920 && height == 1080) || (width == 2560 && height == 1440)) ||
       stride != width * 4 || fd < 0 || fstat(fd, &st) || !st.st_ino)
      return (struct fl_slot_key){0};
   return (struct fl_slot_key){st.st_dev, st.st_ino, width, height, stride, format};
}

// Only call while holding the connection wire lock. A miss returns the
// eviction candidate without mutating it, so allocation can still fail.
static inline struct fl_slot *
fl_slot_find(struct fl_slots *slots, struct fl_slot_key key, bool *found)
{
   struct fl_slot *victim = slots->entries;
   *found = false;
   if (!key.inode)
      return NULL;
   for (unsigned i = 0; i < 4; ++i) {
      struct fl_slot *s = slots->entries + i;
      if (s->texture && s->key.device == key.device && s->key.inode == key.inode &&
          s->key.width == key.width && s->key.height == key.height &&
          s->key.stride == key.stride && s->key.format == key.format) {
         *found = true;
         s->used = ++slots->clock;
         return s;
      }
      if (s->used < victim->used)
         victim = s;
   }
   return victim;
}
