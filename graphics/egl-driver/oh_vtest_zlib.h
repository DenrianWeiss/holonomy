// SPDX-License-Identifier: MIT
#pragma once
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <zlib.h>

// Only the explicitly selected serial endpoint uses this v0 extension.
// Each non-empty transfer payload is preceded by a little-endian byte count.
// A zero count denotes an uncompressed payload of the requested size.
static int
fl_vtest_read_frame(int fd, void *dst, uint32_t size, uint32_t *wire_size)
{
   *wire_size = 0;
   if (!size)
      return 0;
   if (size > INT32_MAX)
      return -EOVERFLOW;
   unsigned char header[4];
   if (virgl_block_read(fd, header, 4) != 4)
      return -EIO;
   uint32_t count = header[0] | (uint32_t)header[1] << 8 |
                    (uint32_t)header[2] << 16 | (uint32_t)header[3] << 24;
   if (!count) {
      *wire_size = size + 4;
      return virgl_block_read(fd, dst, size) == (int)size ? 0 : -EIO;
   }
   if (count > INT32_MAX || count > compressBound(size))
      return -EPROTO;
   void *input = malloc(count);
   if (!input)
      return -ENOMEM;
   uLongf output = size;
   int rc = -EIO;
   if (virgl_block_read(fd, input, count) == (int)count) {
      int z;
#if FL_VTEST_LZ4
      if (fl_decompress)
         z = fl_decompress(input, dst, count, size) == (int)size ? Z_OK : Z_DATA_ERROR;
      else
#endif
         z = uncompress(dst, &output, input, count);
      rc = z == Z_OK && output == size ? 0 : -EPROTO;
   }
   free(input);
   *wire_size = count + 4;
   return rc;
}

#if FL_VIRGL_RS_ZLIB == 2
static int
fl_vtest_write_frame(int fd, const void *data, uint32_t size, uint32_t *wire_size)
{
   *wire_size = 0;
   if (!size)
      return 0;
   if (size > INT32_MAX - 4)
      return -EOVERFLOW;
   // Compression must strictly shrink the payload. A failed allocation,
   // short message or incompressible frame uses the raw packet variant.
   uint8_t *packet = size >= 64 ? malloc(4 + size) : NULL;
   uLongf n = size;
   int rc;
   int compressed = 0;
#if FL_VTEST_LZ4
   if (packet && fl_compress) {
      n = fl_compress(data, (char *)packet + 4, size, size);
      compressed = n > 0;
   } else
#endif
   if (packet)
      compressed = compress2(packet + 4, &n, data, size, 1) == Z_OK;
   if (compressed && n < size) {
      for (unsigned i = 0; i < 4; ++i)
         packet[i] = (uint8_t)(n >> (8 * i));
      *wire_size = n + 4;
      rc = virgl_block_write(fd, packet, n + 4);
   } else {
      uint8_t header[4] = {0};
      *wire_size = size + 4;
      rc = virgl_block_write(fd, header, sizeof(header));
      if (rc == (int)sizeof(header))
         rc = virgl_block_write(fd, (void *)data, size);
   }
   free(packet);
   return rc < 0 ? rc : (int)size;
}
#endif
