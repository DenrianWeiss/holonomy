// SPDX-License-Identifier: MIT
// Keep the resolved resource alive until the OHOS loader actually maps
// the destination. Never hold the wire lock across a BufferQueue call.
static _Thread_local struct {
   void *drawable;
   struct virgl_winsys *vws;
   struct virgl_hw_res *res;
   struct pipe_box box;
   bool crop;
} fl_deferred;

PUBLIC void driSwapBeginOH(void *drawable);
PUBLIC void driSwapResolveOH(bool mapped);
PUBLIC void driSwapBeginOH(void *drawable)
{
   fl_pending.stream = NULL;
   fl_deferred.drawable = drawable;
}

static void virgl_vtest_flush_frontbuffer(struct virgl_winsys *,
                                         struct virgl_cmd_buf *,
                                         struct virgl_hw_res *,
                                         unsigned, unsigned, void *, struct pipe_box *);

PUBLIC void driSwapResolveOH(bool mapped)
{
   void *drawable = fl_deferred.drawable;
   struct virgl_hw_res *res = fl_deferred.res;
   struct virgl_winsys *vws = fl_deferred.vws;
   fl_deferred.drawable = NULL;
   fl_deferred.res = NULL;
   if (!res)
      return;
   if (mapped) {
      struct pipe_box box = fl_deferred.box;
      virgl_vtest_flush_frontbuffer(vws, NULL, res, 0, 0, drawable,
                                    fl_deferred.crop ? &box : NULL);
   } else {
      // The inline GET normally doubles as the completion barrier.
      virgl_vtest_busy_wait(virgl_vtest_winsys(vws), res->res_handle, VCMD_BUSY_WAIT_FLAG_WAIT);
   }
   virgl_vtest_resource_reference(vws, &res, NULL);
}

// Reserve the IOSurface immediately before the corresponding GET. Hold
// the recursive wire guard through both commands, but never through flush.
#if defined(__OHOS__)
static inline uint64_t fl_resolve_us(void)
{
   struct timespec ts;
   clock_gettime(CLOCK_MONOTONIC, &ts);
   return (uint64_t)ts.tv_sec*1000000 + ts.tv_nsec/1000;
}
PUBLIC unsigned driSwapResolveSlotOH(int fd);
PUBLIC unsigned driSwapResolveSlotOH(int fd)
{
#if FL_VTEST_SPARSE
   struct virgl_hw_res *res = fl_deferred.res;
   uint64_t start = fl_resolve_us(), locked, before, done;
   uint32_t clear = 0;
   if (fd >= 0 && !ioctl(fd,0x40046279u,&clear) && res &&
       res->width == 1920 && res->height == 1080 && res->stride == 7680) {
      struct fl_slot_key key = fl_slot_key(fd,1920,1080,7680,PIPE_FORMAT_R8G8B8A8_UNORM);
      struct virgl_vtest_winsys *ws = virgl_vtest_winsys(fl_deferred.vws);
      uint32_t token;
      before = fl_resolve_us();
      {
         FL_VTEST_GUARD(ws);
         locked = fl_resolve_us();
         // One-shot request, consumed only by this resource's GET.
         ws->fl_io_resource = res->res_handle;
         ws->fl_io_mode = !fl_deferred.crop;
         ws->fl_io_key = key.inode;
         ws->fl_io_token = 0;
         driSwapResolveOH(true);
         ws->fl_io_key = 0;
         token = ws->fl_io_token;
      }
      done = fl_resolve_us();
      if (token) fl_io_commit(fd,key.inode,token);
      if (token && token <= 4096) {
         char msg[120];
         snprintf(msg,sizeof msg,"slot token=%u prepare=%llu lock=%llu get=%llu commit=%llu",
                  token,(unsigned long long)(before-start),(unsigned long long)(locked-before),
                  (unsigned long long)(done-locked),(unsigned long long)(fl_resolve_us()-done));
         fl_virgl_trace(msg);
      }
      return token;
   }
#endif
   driSwapResolveOH(true);
   return 0;
}
#endif
