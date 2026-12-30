// SPDX-License-Identifier: MIT
// A synchronous DRI swap is the only scope in which the loader can
// associate the frontbuffer with an acquired OHOS native buffer.
#if FL_VTEST_SPARSE && defined(__OHOS__)
#include <sys/ioctl.h>
#include <unistd.h>
// Private compositor extension. The supervisor advertises this only when
// the dedicated host control channel is configured. Wire responses are
// serialized with the rest of vtest.
static void fl_io_commit(int fd, uint64_t koid, unsigned token)
{
   int rc = ioctl(fd,0x40046279u,&token);
   if (token <= 32 || !(token & 127)) {
      char msg[128];
      snprintf(msg,sizeof msg,"ioslot koid=%llu token=%u rc=%d",
               (unsigned long long)koid,token,rc);
      fl_virgl_trace(msg);
   }
}
#endif
static _Thread_local struct {
   struct virgl_vtest_winsys *stream;
   unsigned serial;
} fl_pending;

PUBLIC void driSwapPublishOH(int fd, unsigned width, unsigned height,
                             unsigned stride, bool bgra);
PUBLIC void
driSwapPublishOH(int fd, unsigned width, unsigned height, unsigned stride, bool bgra)
{
#if FL_VTEST_SPARSE
   struct virgl_vtest_winsys *ws = fl_pending.stream;
   unsigned serial = fl_pending.serial;
   fl_pending.stream = NULL;
   if (!ws || fd < 0)
      return;
   unsigned format = bgra ? PIPE_FORMAT_B8G8R8A8_UNORM : PIPE_FORMAT_R8G8B8A8_UNORM;
   struct fl_slot_key key = fl_slot_key(fd, width, height, stride, format);
   FL_VTEST_GUARD(ws);
   bool found;
   struct fl_slot *s = fl_slot_find(&ws->slots, key, &found);
   if (!ws->fl_copy_source || ws->fl_reads != serial ||
       ws->fl_copy_width != width || ws->fl_copy_height != height)
      return;
   if (!found) return;
   // Resolve once into the slot's actual EGLImage texture while the
   // front is still live. No transfer PUT or DMA scan here. Mirror the
   // exact source for the subsequent mapped-writer check at submission.
   struct virgl_hw_res *dst = s->texture;
   unsigned src = ws->fl_copy_source, sf = ws->fl_copy_format;
   if (src == dst->res_handle || !ws->fl_previous ||
       ws->fl_previous_size != width * height * 4 ||
       (sf != PIPE_FORMAT_B8G8R8A8_UNORM && sf != PIPE_FORMAT_R8G8B8A8_UNORM))
      return;
   dst->oh_uploaded = fl_gpu_resolve(ws, dst, src, sf);
   if (!dst->oh_uploaded)
      return;
   if (sf == format)
      memcpy(dst->ptr, ws->fl_previous, ws->fl_previous_size);
   else {
      const uint32_t *in = (const uint32_t *)ws->fl_previous;
      uint32_t *out = (uint32_t *)dst->ptr;
      for (unsigned i = 0; i < width*height; ++i) {
         uint32_t rb = ((in[i] >> 16) ^ in[i]) & 255;
         out[i] = in[i] ^ rb ^ (rb << 16);
      }
   }
   if (dst->oh_uploaded) {
      dst->oh_published = serial;
      if (serial <= 2048) {
         char msg[112];
         snprintf(msg, sizeof msg, "publish n=%u dst=%u koid=%llu",
                  serial, dst->res_handle, (unsigned long long)key.inode);
         fl_virgl_trace(msg);
      }
   }
#else
   (void)fd; (void)width; (void)height; (void)stride; (void)bgra;
#endif
}
