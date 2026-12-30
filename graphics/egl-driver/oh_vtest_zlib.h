// SPDX-License-Identifier: MIT
#pragma once
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <zlib.h>
#include <time.h>
#if FL_VTEST_SPARSE
#include "oh_vtest_blocks.h"
#endif

static inline uint64_t fl_wire_us(void)
{
   struct timespec ts;
   clock_gettime(CLOCK_MONOTONIC, &ts);
   return (uint64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

// Serialized by the vtest wire lock. Share packet storage between reads
// and writes, and keep a separate XOR workspace while a literal is live.
// Do not retain unusually large allocations across operations.
static uint8_t *
fl_temp_get(struct virgl_vtest_winsys *vws, unsigned index, unsigned size)
{
#if FL_VTEST_SPARSE
   if (size <= (index ? 29491200u : 14745604u)) {
      if (size > vws->fl_capacity[index]) {
         uint8_t *next = malloc(size);
         if (!next)
            return NULL;
         free(vws->fl_temp[index]);
         vws->fl_temp[index] = next;
         vws->fl_capacity[index] = size;
      }
      return vws->fl_temp[index];
   }
#else
   (void)vws;
   (void)index;
#endif
   return malloc(size);
}

static void
fl_temp_put(struct virgl_vtest_winsys *vws, unsigned index, void *ptr)
{
   if (ptr != vws->fl_temp[index])
      free(ptr);
}

// Only the explicitly selected serial endpoint uses this v0 extension.
// Each non-empty transfer payload is preceded by a little-endian byte count.
// A zero count denotes an uncompressed payload of the requested size.
static int
fl_read_payload(struct virgl_vtest_winsys *vws, void *dst, uint32_t size, uint32_t *wire_size, uint64_t *received)
{
   *wire_size = 0;
   if (!size)
      return 0;
   if (size > INT32_MAX)
      return -EOVERFLOW;
   int fd = vws->sock_fd;
   unsigned char header[4];
   if (virgl_block_read(fd, header, 4) != 4)
      return -EIO;
   uint32_t count = header[0] | (uint32_t)header[1] << 8 |
                    (uint32_t)header[2] << 16 | (uint32_t)header[3] << 24;
#if FL_VTEST_DELTA
   bool frame = fl_decompress && (size == 8294400 || size == 14745600);
   bool delta = count >> 31;
   count &= INT32_MAX;
   uint8_t *base = vws->fl_previous;
   uint32_t base_size = vws->fl_previous_size;
#if FL_VTEST_SPARSE
   bool bands = frame && (count & FL_BAND_TAG);
   bool blocks = frame && (count & FL_BLOCK_TAG);
   if (bands && (!delta || blocks || (count & (FL_BAND_TAG-1)) < 24))
      return -EPROTO;
   if (blocks && (!delta || !(count & (FL_BLOCK_TAG-1))))
      return -EPROTO;
   if (frame) {
      unsigned slot = count >> 29;
      bool recent = (count & 0x10000000u) != 0;
      count &= FL_BAND_TAG - 1;
      if (count >= size || (recent && (!slot || !delta)))
         return -EPROTO;
      if (slot) {
         unsigned i = slot-1;
         uint8_t *saved = vws->fl_saved[i];
         uint32_t length = vws->fl_lengths[i];
         if (!recent) {
            base = saved;
            base_size = length;
         }
         if (delta && (!base || base_size != size))
            return -EPROTO;
         /* Exchange slots only on a complete header with a valid base.
          * The previous image remains available for cross-target XOR. */
         vws->fl_saved[i] = vws->fl_previous;
         vws->fl_lengths[i] = vws->fl_previous_size;
         vws->fl_previous = saved;
         vws->fl_previous_size = length;
      }
   }
#endif
   if (delta && (!frame || !base || base_size != size))
      return -EPROTO;
   if (frame && vws->fl_previous_size != size) {
      uint8_t *next = malloc(size);
      if (!next)
         return -ENOMEM;
      free(vws->fl_previous);
      vws->fl_previous = next;
      vws->fl_previous_size = 0;
   }
   if (delta && !count) {
      *received = fl_wire_us();
      memcpy(dst, base, size);
      if (vws->fl_previous != base)
         memcpy(vws->fl_previous, base, size);
      vws->fl_previous_size = size;
      *wire_size = 4;
      return 0;
   }
#endif
   if (!count) {
      *wire_size = size + 4;
      if (virgl_block_read(fd, dst, size) != (int)size)
         return -EIO;
#if FL_VTEST_DELTA
      if (frame) {
         *received = fl_wire_us();
         memcpy(vws->fl_previous, dst, size);
         vws->fl_previous_size = size;
      }
#endif
      return 0;
   }
   if (count > INT32_MAX || count > compressBound(size))
      return -EPROTO;
#if FL_VTEST_LZ4 && FL_VTEST_SPARSE && FL_VTEST_DELTA
   if (bands) {
      // Retire a horizontal slice while the host and virtio deliver the
      // next one. Keep the original predictor for cross-target references.
      uint32_t headers[6];
      unsigned pos = sizeof headers, len = size / 6, capacity = 0;
      vws->fl_previous_size = 0;
      if (virgl_block_read(fd, headers, sizeof headers) != sizeof headers)
         return -EIO;
      for (unsigned i = 0; i < 6; ++i) {
         unsigned n = headers[i] & (FL_MOVE_TAG-1);
         if ((headers[i] & FL_MOVE_TAG) &&
             (!(headers[i] >> 31) || len != FL_MOVE_SIZE || n < FL_MOVE_PREFIX))
            return -EPROTO;
         if (n > count - pos || n > len ||
             ((headers[i] >> 31) && (!n || n == len))) return -EPROTO;
         pos += n;
         if (n < len && n > capacity) capacity = n;
      }
      if (pos != count) return -EPROTO;
      void *packet = capacity ? fl_temp_get(vws, 0, capacity) : NULL;
      if (capacity && !packet) return -ENOMEM;
      int status = 0;
      uint64_t decoding = 0;
      for (unsigned i = 0; i < 6; ++i) {
         unsigned n = headers[i] & (FL_MOVE_TAG-1);
         uint8_t *out = (uint8_t *)dst + i * len;
         const uint8_t *ref = base + i * len;
         uint8_t *history = vws->fl_previous + i * len;
         if (n && virgl_block_read(fd, n == len ? out : packet, n) != (int)n) {
            status = -EIO;
            break;
         }
         uint64_t begin = fl_wire_us();
         if (!n) memcpy(out, ref, len);
         else if (n != len) {
            unsigned prefix = headers[i] & FL_MOVE_TAG ? FL_MOVE_PREFIX : 0;
            if (prefix) {
               if (fl_move_apply(history,ref,packet)) { status = -EPROTO; break; }
               ref = history;
            }
            if (prefix && n == prefix) {
               memcpy(out,history,len);
               decoding += fl_wire_us() - begin;
               continue;
            }
            int got = fl_decompress((char *)packet+prefix, (char *)out, n-prefix, len);
            if (headers[i] >> 31) {
               if (got <= 0 || fl_unpack_blocks(out, got, history, ref, len))
                  status = -EPROTO;
            } else if (got != (int)len) status = -EPROTO;
         }
         if (status) break;
         if (!(headers[i] >> 31) && (n || history != ref))
            memcpy(history, out, len);
         decoding += fl_wire_us() - begin;
      }
      if (packet) fl_temp_put(vws, 0, packet);
      if (status) return status;
      // Preserve the existing trace definition: rx + decode = elapsed.
      *received = fl_wire_us() - decoding;
      vws->fl_previous_size = size;
      *wire_size = count + 4;
      return 0;
   }
#endif
   void *input = fl_temp_get(vws, 0, count);
   if (!input)
      return -ENOMEM;
   uLongf output = size;
   int rc = -EIO;
   if (virgl_block_read(fd, input, count) == (int)count) {
      *received = fl_wire_us();
      int z;
#if FL_VTEST_LZ4
#if FL_VTEST_SPARSE
      if (blocks) {
         int decoded = fl_decompress(input, dst, count, size);
         fl_temp_put(vws, 0, input);
         if (decoded <= 0 || fl_unpack_blocks(dst, decoded, vws->fl_previous, base, size))
            return -EPROTO;
         vws->fl_previous_size = size;
         *wire_size = count + 4;
         return 0;
      }
#endif
      if (fl_decompress)
         z = fl_decompress(input, dst, count, size) == (int)size ? Z_OK : Z_DATA_ERROR;
      else
#endif
         z = uncompress(dst, &output, input, count);
      rc = z == Z_OK && output == size ? 0 : -EPROTO;
   }
   fl_temp_put(vws, 0, input);
#if FL_VTEST_DELTA
   if (!rc && frame) {
      if (delta) {
         // Decode and update history while both cache lines are hot.
         uint8_t *restrict pixels = dst;
         uint8_t *history = vws->fl_previous;
         for (uint32_t i = 0; i < size; ++i)
            history[i] = (pixels[i] ^= base[i]);
      } else {
         memcpy(vws->fl_previous, dst, size);
      }
      vws->fl_previous_size = size;
   }
#endif
   *wire_size = count + 4;
   return rc;
}

static int
fl_vtest_read_frame(struct virgl_vtest_winsys *vws, void *dst, uint32_t size, uint32_t *wire_size)
{
   uint64_t start = fl_wire_us(), received = 0;
   int rc = fl_read_payload(vws, dst, size, wire_size, &received);
   if (!rc && FL_VTEST_SPARSE && (size == 8294400 || size == 14745600)) {
      static unsigned frames;
      unsigned n = __atomic_add_fetch(&frames, 1, __ATOMIC_RELAXED);
      if (n <= 2048 && received >= start) {
         uint64_t end = fl_wire_us();
         char msg[122];
         snprintf(msg, sizeof msg, "read n=%u end=%llu rx=%llu decode=%llu wire=%u", n,
                  (unsigned long long)end, (unsigned long long)(received-start),
                  (unsigned long long)(end-received), *wire_size);
         fl_virgl_trace(msg);
      }
   }
   return rc;
}

#if FL_VIRGL_RS_ZLIB == 2
#if FL_VTEST_SPARSE
static void
fl_xor_upload(uint8_t *restrict dst, const uint8_t *ref, const uint8_t *data, unsigned size)
{
   for (unsigned j = 0; j < size; ++j)
      dst[j] = ref[j] ^ data[j];
}
#endif

static int
fl_vtest_write_frame(struct virgl_vtest_winsys *vws, const void *data, uint32_t size, uint32_t *wire_size)
{
   *wire_size = 0;
   if (!size)
      return 0;
   if (size > INT32_MAX - 4)
      return -EOVERFLOW;
   int fd = vws->sock_fd;
#if FL_VTEST_DUPLEX
   int bulk = fl_compress && size >= 262144 && size <= 14745600;
   // Both peers advance the ring on every literal bulk PUT. A local OOM
   // invalidates that entry only. References never advance the ring.
   if (bulk) {
      for (unsigned i = 0; i < 4; ++i) {
         if (vws->fl_sizes[i] != size || memcmp(vws->fl_uploads[i], data, size))
            continue;
         unsigned char ref[4] = {i, 0, 0, 128};
         *wire_size = 4;
         unsigned hits = ++vws->fl_repeats;
         if (!(hits & (hits - 1))) {
            char msg[96];
            snprintf(msg, sizeof msg, "bulk_put literals=%u repeats=%u bytes=%u", vws->fl_next, hits, size);
            fl_virgl_trace(msg);
         }
         return virgl_block_write(fd, ref, 4) == 4 ? (int)size : -EIO;
      }
   }
#endif
   uint8_t *packet = size >= 64 ? fl_temp_get(vws, 0, 4 + size) : NULL;
   uLongf n = size;
   int rc;
   int compressed = 0;
   uint32_t tag = 0;
#if FL_VTEST_SPARSE
   // Probe newest first. Probes only choose the encoding order, never
   // establish equality. Always encode every byte of a difference.
   unsigned best = 0, slot = 0;
   if (bulk && packet) {
      for (unsigned age = 1; age <= 4 && best < 64; ++age) {
         unsigned i = (vws->fl_next - age) % 4;
         if (vws->fl_sizes[i] != size)
            continue;
         unsigned matches = 0;
         for (unsigned k = 0; k < 64; ++k) {
            unsigned off = k * (size / 64);
            matches += !memcmp(vws->fl_uploads[i]+off, (const uint8_t *)data+off, 16);
         }
         if (matches > best) {
            best = matches;
            slot = i;
         }
      }
   }
   // For mostly unchanged images, avoid compressing the entire literal
   // if a small delta fits directly in the outgoing packet.
   if (best >= 48) {
      uint8_t *scratch = fl_temp_get(vws, 1, size);
      if (scratch) {
         fl_xor_upload(scratch, vws->fl_uploads[slot], data, size);
         int bytes = fl_compress((const char *)scratch, (char *)packet+4, size, size/32);
         if (bytes > 0) {
            n = bytes;
            compressed = 1;
            tag = 0x40000000u | (slot << 28);
         }
         fl_temp_put(vws, 1, scratch);
      }
   }
#endif
   if (packet && !compressed) {
#if FL_VTEST_LZ4
      if (fl_compress) {
         n = fl_compress(data, (char *)packet + 4, size, size);
         compressed = n > 0;
      } else
#endif
         compressed = compress2(packet + 4, &n, data, size, 1) == Z_OK;
   }
#if FL_VTEST_DUPLEX
   if (bulk) {
#if FL_VTEST_SPARSE
      unsigned literal = tag ? 0 : compressed ? n : size;
      if (best >= 8 && literal > size/32) {
         unsigned limit = literal-1;
         uint8_t *scratch = fl_temp_get(vws, 1, size + limit);
         if (scratch) {
            fl_xor_upload(scratch, vws->fl_uploads[slot], data, size);
            int bytes = fl_compress((const char *)scratch, (char *)scratch+size, size, limit);
            if (bytes > 0) {
               memcpy(packet+4, scratch+size, bytes);
               n = bytes;
               compressed = 1;
               tag = 0x40000000u | (slot << 28);
            }
            fl_temp_put(vws, 1, scratch);
         }
      }
      if (tag) {
         unsigned count = ++vws->fl_sparse;
         if (!(count & (count-1))) {
            char msg[96];
            snprintf(msg, sizeof msg, "sparse_put n=%u literal=%u xor=%u", count, literal, (unsigned)n);
            fl_virgl_trace(msg);
         }
      }
#endif
      unsigned i = vws->fl_next++ % 4;
      if (vws->fl_sizes[i] != size) {
         free(vws->fl_uploads[i]);
         vws->fl_uploads[i] = malloc(size);
         vws->fl_sizes[i] = vws->fl_uploads[i] ? size : 0;
      }
      if (vws->fl_uploads[i])
         memcpy(vws->fl_uploads[i], data, size);
   }
#endif
   if (compressed && n < size) {
      for (unsigned i = 0; i < 4; ++i)
         packet[i] = (uint8_t)((n | tag) >> (8 * i));
      *wire_size = n + 4;
      rc = virgl_block_write(fd, packet, n + 4);
   } else {
      uint8_t header[4] = {0};
      *wire_size = size + 4;
      rc = virgl_block_write(fd, header, sizeof(header));
      if (rc == (int)sizeof(header))
         rc = virgl_block_write(fd, (void *)data, size);
   }
   fl_temp_put(vws, 0, packet);
   return rc < 0 ? rc : (int)size;
}
#endif
