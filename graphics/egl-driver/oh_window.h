// SPDX-License-Identifier: MIT
// Only include in Mesa platform_surfaceless.c in the private OHOS build.
#include <native_window/external_window.h>
#include <native_buffer/native_buffer.h>
#include <poll.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <time.h>

#define OH_WINDOW_SYMBOLS(X) \
 X(opt, OH_NativeWindow_NativeWindowHandleOpt) \
 X(ref, OH_NativeWindow_NativeObjectReference) \
 X(unref, OH_NativeWindow_NativeObjectUnreference) \
 X(request, OH_NativeWindow_NativeWindowRequestBuffer) \
 X(abort, OH_NativeWindow_NativeWindowAbortBuffer) \
 X(flush, OH_NativeWindow_NativeWindowFlushBuffer) \
 X(handle, OH_NativeWindow_GetBufferHandleFromNative)
#define OH_BUFFER_SYMBOLS(X) \
 X(from, OH_NativeBuffer_FromNativeWindowBuffer) \
 X(map, OH_NativeBuffer_Map) \
 X(unmap, OH_NativeBuffer_Unmap)

struct oh_api {
#define OH_FIELD(key, symbol) __typeof__(&symbol) key;
   OH_WINDOW_SYMBOLS(OH_FIELD)
   OH_BUFFER_SYMBOLS(OH_FIELD)
#undef OH_FIELD
   int32_t (*defaults)(OHNativeWindow *, int32_t *, int32_t *);
   __typeof__(&OH_NativeBuffer_GetSeqNum) seq;
   __typeof__(&OH_NativeBuffer_MapPlanes) planes;
   __typeof__(&OH_NativeBuffer_GetColorSpace) colorspace;
   bool ready;
};
static struct oh_api oh;

// NativeWindow passes ownership of the acquire fence to its caller. Keep
// one deadline across interrupted waits, including watchdog stack signals.
static int64_t
oh_monotonic_ns(void)
{
   struct timespec t;
   if (clock_gettime(CLOCK_MONOTONIC, &t))
      return -1;
   return (int64_t)t.tv_sec * 1000000000LL + t.tv_nsec;
}

static bool
oh_wait(int fd)
{
   if (fd < 0)
      return fd == -1;
   struct pollfd pfd = { .fd = fd, .events = POLLIN };
   const int64_t start = oh_monotonic_ns();
   int64_t now = start;
   int result = 0;
   while (start >= 0 && now >= start && now - start < 3000000000LL) {
      int ms = 3000 - (int)((now - start) / 1000000);
      result = poll(&pfd, 1, ms);
      if (result >= 0 || errno != EINTR)
         break;
      now = oh_monotonic_ns();
   }
   close(fd);
   return result == 1 && (pfd.revents & POLLIN) &&
          !(pfd.revents & (POLLERR | POLLNVAL | POLLHUP));
}

static bool
oh_pixel_layout(int format, bool *bgra, bool *opaque)
{
   switch (format) {
   case NATIVEBUFFER_PIXEL_FMT_RGBA_8888:
   case NATIVEBUFFER_PIXEL_FMT_RGBX_8888:
      *bgra = false;
      *opaque = format == NATIVEBUFFER_PIXEL_FMT_RGBX_8888;
      return true;
   case NATIVEBUFFER_PIXEL_FMT_BGRA_8888:
   case NATIVEBUFFER_PIXEL_FMT_BGRX_8888:
      *bgra = true;
      *opaque = format == NATIVEBUFFER_PIXEL_FMT_BGRX_8888;
      return true;
   default:
      return false;
   }
}

static void
oh_copy_row(uint8_t *dst, const uint8_t *src, int width, bool swap, bool opaque)
{
   if (!swap && !opaque) {
      memcpy(dst, src, width * 4);
      return;
   }
   for (int x = 0; x < width * 4; x += 4) {
      dst[x] = src[x + (swap ? 2 : 0)];
      dst[x + 1] = src[x + 1];
      dst[x + 2] = src[x + (swap ? 0 : 2)];
      dst[x + 3] = opaque ? 255 : src[x + 3];
   }
}

static void
oh_trace(const char *stage)
{
#ifndef FL_EGL_BOOT_TRACE
   if (!getenv("FL_EGL_TRACE"))
      return;
#endif
   int saved_errno = errno;
   char message[160];
   snprintf(message, sizeof message, "FL_EGL_WINDOW pid=%d ms=%lld %s", (int)getpid(),
            (long long)(oh_monotonic_ns() / 1000000), stage);
   int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
   if (fd >= 0) {
      (void)write(fd, message, strlen(message));
      close(fd);
   }
   errno = saved_errno;
}

// Each site emits at most once per process, including repeated swap errors.
#define OH_TRACE_ONCE(stage) do {                                   \
   static unsigned reported;                                        \
   if (!__atomic_exchange_n(&reported, 1, __ATOMIC_RELAXED))         \
      oh_trace(stage);                                              \
} while (0)

// Do not change namespaces or use absolute vendor paths. Some OHOS
// images expose only the common provider under chipset-pub-sdk, although
// the SDK aliases both refer to it under chipset-sdk-sp.
static bool
oh_resolve(void *window, void *buffer)
{
   struct oh_api api = {0};
#define OH_RESOLVE(lib, key, symbol) do {                           \
   if (!(api.key = dlsym(lib, #symbol))) {                           \
      OH_TRACE_ONCE("symbol missing " #symbol);                     \
      return false;                                                 \
   }                                                                \
} while (0);
#define OH_LOAD_WINDOW(key, symbol) OH_RESOLVE(window, key, symbol)
#define OH_LOAD_BUFFER(key, symbol) OH_RESOLVE(buffer, key, symbol)
   OH_WINDOW_SYMBOLS(OH_LOAD_WINDOW)
   OH_BUFFER_SYMBOLS(OH_LOAD_BUFFER)
#undef OH_LOAD_WINDOW
#undef OH_LOAD_BUFFER
#undef OH_RESOLVE
   // Optional OHOS platform extension, absent from public SDK-only providers.
   api.defaults = dlsym(window, "NativeWindowGetDefaultWidthAndHeight");
   api.seq = dlsym(buffer, "OH_NativeBuffer_GetSeqNum");
   api.planes = dlsym(buffer, "OH_NativeBuffer_MapPlanes");
   api.colorspace = dlsym(buffer, "OH_NativeBuffer_GetColorSpace");
   api.ready = true;
   oh = api;
   return true;
}

static void
oh_load(void)
{
   const int flags = RTLD_NOW | RTLD_LOCAL;
   OH_TRACE_ONCE("load libnative_window.so begin");
   void *window = dlopen("libnative_window.so", flags);
   if (window) {
      OH_TRACE_ONCE("load libnative_buffer.so begin");
      void *buffer = dlopen("libnative_buffer.so", flags);
      if (buffer) {
         if (oh_resolve(window, buffer)) {
            OH_TRACE_ONCE("symbols ready sdk");
            return;
         }
         dlclose(buffer);
      } else {
         OH_TRACE_ONCE("load libnative_buffer.so failed");
      }
      dlclose(window);
   } else {
      OH_TRACE_ONCE("load libnative_window.so failed");
   }
   OH_TRACE_ONCE("load libsurface.z.so begin");
   void *surface = dlopen("libsurface.z.so", flags);
   if (!surface) {
      OH_TRACE_ONCE("load libsurface.z.so failed");
      return;
   }
   if (oh_resolve(surface, surface)) {
      OH_TRACE_ONCE("symbols ready surface");
      return;
   }
   dlclose(surface);
}

// Preserve numeric API failures and dimensions without logging handles,
// user addresses or payloads. Limit each call site independently.
#define OH_STEP(...) do {                                             \
   static unsigned reported_step;                                     \
   if (!__atomic_exchange_n(&reported_step, 1, __ATOMIC_RELAXED)) {   \
      char step[96];                                                  \
      snprintf(step, sizeof step, __VA_ARGS__);                       \
      oh_trace(step);                                                 \
   }                                                                  \
} while (0)

static bool
oh_dimensions(int32_t width, int32_t height)
{
   return width > 0 && height > 0 && width <= 16384 && height <= 16384;
}

static bool
oh_writable(OHNativeWindow *w)
{
   uint64_t usage = 0;
   int rc = oh.opt(w, GET_USAGE, &usage);
   OH_STEP("get usage rc=%d flags=%llx", rc, (unsigned long long)usage);
   if (rc)
      return false;
   if (!(usage & NATIVEBUFFER_USAGE_CPU_WRITE)) {
      rc = oh.opt(w, SET_USAGE, usage | NATIVEBUFFER_USAGE_CPU_WRITE);
      OH_STEP("set usage rc=%d", rc);
   }
   return !rc;
}

static pthread_once_t oh_once = PTHREAD_ONCE_INIT;
#ifdef FL_STANDALONE_ICD
void fl_oh_image_result(bool ok);
void fl_oh_image_result(bool ok)
{
   if (ok) {
      OH_TRACE_ONCE("native image imported");
   } else {
      OH_TRACE_ONCE("native image import failed");
   }
}
static bool
oh_new_image_layout(uint64_t sampled[16], const BufferHandle *b)
{
   uint64_t key = ((uint64_t)(uint16_t)b->width << 48) |
                  ((uint64_t)(uint16_t)b->height << 32) | (uint32_t)b->format;
   if (!key)
      key = 1;
   for (unsigned i = 0; i < 16; ++i) {
      uint64_t previous = 0;
      if (__atomic_compare_exchange_n(&sampled[i], &previous, key, false,
                                      __ATOMIC_RELAXED, __ATOMIC_RELAXED))
         return true;
      if (previous == key)
         break;
   }
   return false;
}

/* Layout numbers match formats[] in the EGL import. */
int fl_oh_image(void *, int *, int *, int *, int *, int *, int *, int *, bool *);
int
fl_oh_image(void *slot, int *w, int *h, int *fd, int *pitch, int *offset,
            int *layout, int *matrix, bool *full)
{
   if (pthread_once(&oh_once, oh_load) || !oh.ready)
      return 0;
   BufferHandle *b = oh.handle(slot);
   const char *failure = "handle";
   int plane_index = -1;
   if (!b || b->fd < 0 || !oh_dimensions(b->width, b->height) ||
       (b->usage & (1ULL << 11)) || b->size <= 0)
      goto invalid;
   *w = b->width;
   *h = b->height;
   *matrix = 0;
   *full = false;
   bool bgra, opaque;
   if (oh_pixel_layout(b->format, &bgra, &opaque)) {
      failure = "rgb-pitch";
      if (b->stride < b->width * 4 || b->stride % 4 ||
          (int64_t)b->stride * b->height > b->size)
         goto invalid;
      *layout = (bgra ? 2 : 0) + opaque;
      *pitch = b->stride;
      *offset = 0;
      *fd = b->fd;
      OH_STEP("native image %dx%d stride=%d format=%d", *w, *h, *pitch, b->format);
      return 1;
   }

   failure = "format";
   switch (b->format) {
   case NATIVEBUFFER_PIXEL_FMT_YCBCR_420_SP: *layout = 4; break;
   case NATIVEBUFFER_PIXEL_FMT_YCRCB_420_SP: *layout = 5; break;
   case NATIVEBUFFER_PIXEL_FMT_YCBCR_420_P: *layout = 6; break;
   case NATIVEBUFFER_PIXEL_FMT_YCRCB_420_P: *layout = 7; break;
   default: goto invalid;
   }
   /* Mesa's subsampled DRI plane dimensions use a right shift. */
   failure = "odd-dimensions";
   if ((*w | *h) & 1)
      goto invalid;
   const int n = *layout < 6 ? 2 : 3;
   OH_NativeBuffer *buffer = NULL;
   OH_NativeBuffer_Planes info = {0};
   void *mapped = NULL;
   int from_rc = oh.from(slot, &buffer);
   int map_rc = !from_rc && buffer && oh.planes ? oh.planes(buffer, &mapped, &info) : -1;
   static uint64_t sampled_planes[16];
   if (oh_new_image_layout(sampled_planes, b)) {
      char message[112];
      snprintf(message, sizeof message, "native planes %dx%d fmt=%d from=%d map=%d count=%u",
               *w, *h, b->format, from_rc, map_rc, info.planeCount);
      oh_trace(message);
      for (unsigned i = 0; i < info.planeCount && i < 4; ++i) {
         const OH_NativeBuffer_Plane *p = &info.planes[i];
         snprintf(message, sizeof message, "native plane %dx%d fmt=%d p=%u off=%llu row=%u step=%u",
                  *w, *h, b->format, i, (unsigned long long)p->offset, p->rowStride, p->columnStride);
         oh_trace(message);
      }
   }

   const uint64_t luma = (uint64_t)(uint32_t)b->stride * *h;
   const uint64_t tight = luma * 3 / 2;
   const long page = sysconf(_SC_PAGESIZE);
   const bool tight_size = b->stride >= *w && !(b->stride & 1) &&
      (tight == b->size ||
       (page > 0 && (tight + page - 1) / page * page == b->size));
   const OH_NativeBuffer_Plane linear[3] = {
      {0, b->stride, 1},
      {luma, n == 2 ? b->stride : b->stride / 2, n == 2 ? 2 : 1},
      {luma * 5 / 4, b->stride / 2, 1},
   };

   bool fallback = map_rc != 0;
   if (!fallback) {
      failure = "unmap";
      if (oh.unmap(buffer))
         goto invalid;
      /* Some HDI allocators return pixel step as hStride and byte
       * pitch as vStride. Recognize this only across the whole layout,
       * anchored to the independent byte pitch in the buffer handle. */
      const bool split = n == 2 && info.planeCount == 3;
      bool swapped = (info.planeCount == n || split) &&
                     info.planes[0].columnStride == b->stride;
      for (unsigned i = 0; swapped && i < info.planeCount; ++i) {
         const OH_NativeBuffer_Plane *p = &info.planes[i];
         const unsigned step = n == 2 && i > 0 ? 2 : 1;
         const unsigned row_bytes = n == 3 && i > 0 ? *w / 2 : *w;
         swapped = p->rowStride == step && p->columnStride >= row_bytes;
      }
      if (swapped) {
         for (unsigned i = 0; i < info.planeCount; ++i) {
            OH_NativeBuffer_Plane *p = &info.planes[i];
            uint32_t step = p->rowStride;
            p->rowStride = p->columnStride;
            p->columnStride = step;
         }
      }
      /* Some providers describe only the luma plane, or report a zero
       * column step for a linear plane. Use the canonical step/offset
       * only if the available metadata matches the linear layout. */
      if (info.planeCount == 1 && info.planes[0].offset == 0 &&
          info.planes[0].rowStride == b->stride &&
          (info.planes[0].columnStride <= 1 || info.planes[0].columnStride == *h)) {
         fallback = true;
      } else {
         failure = "plane-count";
         if (info.planeCount != n &&
             !(n == 2 && info.planeCount == 3 &&
               info.planes[2].offset == info.planes[1].offset + 1 &&
               info.planes[2].rowStride == info.planes[1].rowStride &&
               (info.planes[2].columnStride == 2 || info.planes[2].columnStride == *h / 2)))
            goto invalid;
         for (int i = 0; i < n; ++i) {
            OH_NativeBuffer_Plane *p = &info.planes[i];
            /* SurfaceBufferImpl also copies the HDI vertical stride
             * into columnStride. Accept an explicit visible plane height. */
            if (p->columnStride == (i ? *h / 2 : *h) ||
                (tight_size && p->offset == linear[i].offset &&
                 p->rowStride == linear[i].rowStride &&
                 (p->columnStride == 0 || (n == 2 && i == 1 && p->columnStride == 1))))
               p->columnStride = linear[i].columnStride;
         }
      }
   }
   if (fallback) {
      failure = "linear-size";
      if (!tight_size)
         goto invalid;
      memcpy(info.planes, linear, sizeof linear);
   }
   uint64_t ends[3];
   for (int i = 0; i < n; ++i) {
      const OH_NativeBuffer_Plane *p = &info.planes[i];
      const unsigned rows = i ? *h / 2 : *h;
      const unsigned row_bytes = i && n == 3 ? *w / 2 : *w;
      const unsigned step = i && n == 2 ? 2 : 1;
      plane_index = i;
      failure = "plane-step";
      if (p->columnStride != step)
         goto invalid;
      failure = "plane-pitch";
      if (p->rowStride < row_bytes || p->rowStride > INT_MAX)
         goto invalid;
      failure = "plane-range";
      if (p->offset >= b->size)
         goto invalid;
      ends[i] = p->offset + (uint64_t)(rows - 1) * p->rowStride + row_bytes;
      if (ends[i] > b->size)
         goto invalid;
      failure = "plane-overlap";
      for (int j = 0; j < i; ++j)
         if (p->offset < ends[j] && info.planes[j].offset < ends[i])
            goto invalid;
      fd[i] = b->fd;
      pitch[i] = p->rowStride;
      offset[i] = p->offset;
   }
   OH_NativeBuffer_ColorSpace color;
   if (buffer && oh.colorspace && !oh.colorspace(buffer, &color)) {
      switch (color) {
      case OH_COLORSPACE_BT709_FULL: *full = true; *matrix = 1; break;
      case OH_COLORSPACE_BT709_LIMIT: *matrix = 1; break;
      case OH_COLORSPACE_BT2020_HLG_FULL:
      case OH_COLORSPACE_BT2020_PQ_FULL: *full = true; *matrix = 2; break;
      case OH_COLORSPACE_BT2020_HLG_LIMIT:
      case OH_COLORSPACE_BT2020_PQ_LIMIT: *matrix = 2; break;
      case OH_COLORSPACE_BT601_EBU_FULL:
      case OH_COLORSPACE_BT601_SMPTE_C_FULL: *full = true; break;
      default: break;
      }
   }
   static uint64_t sampled_yuv[16];
   if (oh_new_image_layout(sampled_yuv, b)) {
      char message[112];
      snprintf(message, sizeof message, "native yuv %dx%d fmt=%d p=%d pitch=%d,%d,%d matrix=%d full=%d linear=%d",
               *w, *h, b->format, n, pitch[0], pitch[1], n == 3 ? pitch[2] : 0, *matrix, *full, fallback);
      oh_trace(message);
   }
   return n;

invalid:
   if (b) {
      static uint64_t sampled_invalid[16];
      if (oh_new_image_layout(sampled_invalid, b)) {
         char message[112];
         snprintf(message, sizeof message, "native image invalid layout %dx%d fmt=%d stride=%d size=%d reason=%s p=%d",
                  b->width, b->height, b->format, b->stride, b->size, failure, plane_index);
         oh_trace(message);
      }
   }
   return 0;
}
#endif

static bool
oh_attach(_EGLSurface *surf)
{
   OHNativeWindow *w = surf->NativeSurface;
   int32_t width = 0, height = 0;
   OH_TRACE_ONCE("attach begin");
   int rc = pthread_once(&oh_once, oh_load);
   OH_STEP("loader rc=%d ready=%d window=%d", rc, oh.ready, !!w);
   if (rc || !oh.ready || !w)
      return false;
   rc = oh.ref(w);
   OH_STEP("ref rc=%d", rc);
   if (rc)
      return false;
   rc = oh.opt(w, GET_BUFFER_GEOMETRY, &height, &width);
   OH_STEP("geometry rc=%d width=%d height=%d", rc, width, height);
   if (rc || width < 0 || height < 0 || width > 16384 || height > 16384)
      goto fail;
   // A newly created NativeWindow can be unconfigured. RequestFrame sets
   // both axes and usage after eglCreateWindowSurface, before eglMakeCurrent.
   if (!width || !height) {
      width = height = 0;
      OH_TRACE_ONCE("geometry pending");
   }
   surf->Width = width;
   surf->Height = height;
   OH_TRACE_ONCE("attach ready");
   return true;
fail:
   oh.unref(w);
   return false;
}

bool fl_oh_bind_window(_EGLSurface *surf);

bool
fl_oh_bind_window(_EGLSurface *surf)
{
   if (!surf || !surf->NativeSurface)
      return true;
   OHNativeWindow *w = surf->NativeSurface;
   int32_t width = 0, height = 0;
   int rc = oh.opt(w, GET_BUFFER_GEOMETRY, &height, &width);
   OH_STEP("bind geometry rc=%d width=%d height=%d", rc, width, height);
   if (rc || width < 0 || height < 0 || width > 16384 || height > 16384)
      return false;
   if (!width || !height) {
      int32_t dw = 0, dh = 0;
      if (!oh.defaults) {
         OH_TRACE_ONCE("geometry defaults unavailable");
         return false;
      }
      rc = oh.defaults(w, &dw, &dh);
      OH_STEP("geometry defaults rc=%d width=%d height=%d", rc, dw, dh);
      if (rc || !oh_dimensions(dw, dh) || (width && width != dw) || (height && height != dh))
         return false;
      rc = oh.opt(w, SET_BUFFER_GEOMETRY, dw, dh);
      OH_STEP("geometry set rc=%d", rc);
      if (rc)
         return false;
      rc = oh.opt(w, GET_BUFFER_GEOMETRY, &height, &width);
      OH_STEP("geometry readback rc=%d width=%d height=%d", rc, width, height);
      if (rc || width != dw || height != dh)
         return false;
   }
   if (!oh_writable(w))
      return false;
   if (surf->Width != width || surf->Height != height) {
      struct dri2_egl_surface *d = dri2_egl_surface(surf);
      free(d->swrast_device_buffer);
      d->swrast_device_buffer = NULL;
      d->oh_frame_ready = false;
      surf->Width = width;
      surf->Height = height;
      dri_invalidate_drawable(d->dri_drawable);
   }
   OH_STEP("bind ready width=%d height=%d", width, height);
   return true;
}
#undef OH_STEP

#ifdef FL_OH_SLOTS
extern void driSwapBeginOH(void *);
extern void driSwapResolveOH(bool);
#ifdef __OHOS__
extern unsigned driSwapResolveSlotOH(int);
#endif
extern void driSwapPublishOH(int, unsigned, unsigned, unsigned, bool);
#endif

static EGLBoolean
oh_swap_damage(_EGLDisplay *disp, _EGLSurface *surf, const EGLint *rects, EGLint count)
{
   struct dri2_egl_surface *d = dri2_egl_surface(surf);
   OHNativeWindow *w = surf->NativeSurface;
   if (!w)
      return EGL_TRUE;
   // A single "flush ok" cannot distinguish a stopped render loop from
   // repeated submissions. Keep the count local to this producer process.
#ifdef FL_EGL_BOOT_TRACE
   static unsigned swaps;
   const unsigned frame = __atomic_add_fetch(&swaps, 1, __ATOMIC_RELAXED);
   const bool sample = frame && frame <= 4096 && !(frame & (frame - 1));
   char trace[192];
   if (sample) {
      snprintf(trace, sizeof trace, "swap n=%u width=%d height=%d", frame,
               surf->Width, surf->Height);
      oh_trace(trace);
   }
#endif
   OH_TRACE_ONCE("swap begin");
   struct oh_damage_state *state = &d->oh_damage;
   struct oh_region changed = count == -1 ? state->pending :
      oh_from_egl(surf->Width, surf->Height, rects, count);
   state->pending.count = 0;
   state->detect = 0;
   if (!d->oh_frame_ready || !d->swrast_device_buffer ||
       driSWRastQueryBufferAge(d->dri_drawable) != 1) {
      state->valid = 0;
      changed.count = 0;
   } else if (!changed.count || (changed.count == 1 &&
              changed.boxes[0].w == surf->Width && changed.boxes[0].h == surf->Height)) {
      state->detect = 1;
   }
   state->staged = changed;
   d->oh_frame_ready = false;
#ifdef FL_EGL_BOOT_TRACE
   const bool measure = sample || frame <= 2048;
   int64_t draw_start = measure ? oh_monotonic_ns() : 0;
   int diff = state->detect;
   unsigned token = 0;
#endif
#ifdef FL_OH_SMALL_DAMAGE
#ifdef FL_OH_SLOTS
   driSwapBeginOH(d->dri_drawable);
#endif
   // Read a bounded union, but expose only the original damage to the
   // consumer. Holes in the union are never copied to the retained raster.
   struct oh_box b = oh_read_bounds(&changed);
   if (b.w && !state->detect && surf->Width % 16 == 0) {
      int rect[] = {b.x, surf->Height - b.y - b.h, b.w, b.h};
      driSwapBuffersWithDamage(d->dri_drawable, 1, rect);
   } else
#endif
      driSwapBuffers(d->dri_drawable);
#ifndef FL_OH_SLOTS
   changed = state->staged;
   state->detect = 0;
   state->staged.count = 0;
   if (!d->oh_frame_ready || !d->swrast_device_buffer) {
      OH_TRACE_ONCE("missing frame");
      return _eglError(EGL_BAD_SURFACE, "no software frame");
   }

   // No new buffer age is valid until this swap actually reaches the consumer.
   const bool retained = d->oh_frame_ready;
   d->oh_frame_ready = false;
#else
   const bool retained = true;
#endif
   OHNativeWindowBuffer *slot = NULL;
   OH_NativeBuffer *buffer = NULL;
   int fence = -1;
   // A producer may reset usage between frames without changing context.
   if (!oh_writable(w)) {
#ifdef FL_OH_SLOTS
      driSwapResolveOH(false);
      d->oh_frame_ready = false;
#endif
      return _eglError(EGL_BAD_NATIVE_WINDOW, "NativeWindow usage");
   }
   OH_TRACE_ONCE("request begin");
#ifdef FL_EGL_BOOT_TRACE
   int64_t start = measure ? oh_monotonic_ns() : 0;
   int64_t resolve_ns = 0;
#endif
   int rc = oh.request(w, &slot, &fence);
#ifdef FL_EGL_BOOT_TRACE
   int64_t requested = measure ? oh_monotonic_ns() : 0;
#endif
   if (rc || !slot) {
      char msg[80];
      snprintf(msg, sizeof msg, "EGL request failed %d", rc);
      OH_TRACE_ONCE(msg);
      if (fence >= 0)
         close(fence);
#ifdef FL_OH_SLOTS
      driSwapResolveOH(false);
      d->oh_frame_ready = false;
#endif
      return _eglError(EGL_BAD_ALLOC, "request NativeWindow buffer");
   }
   const char *stage = "EGL wait failed";
   if (!oh_wait(fence))
      goto abort;
#ifdef FL_EGL_BOOT_TRACE
   int64_t ready = measure ? oh_monotonic_ns() : 0;
#endif
   stage = "EGL handle failed";
   BufferHandle *h = oh.handle(slot);
   const int width = surf->Width, height = surf->Height;
   bool dst_bgra, opaque;
   if (!h || !oh_dimensions(width, height) ||
       h->width != width || h->height != height ||
       h->stride < width * 4 || h->size <= 0 ||
       (int64_t)h->stride * height > h->size ||
       !oh_pixel_layout(h->format, &dst_bgra, &opaque))
      goto abort;
   void *addr = NULL;
   stage = "EGL map failed";
   if ((rc = oh.from(slot, &buffer)) || !buffer || (rc = oh.map(buffer, &addr)))
      goto abort;
   if (!addr) {
      oh.unmap(buffer);
      goto abort;
   }
#ifdef FL_OH_SLOTS
#ifdef FL_EGL_BOOT_TRACE
   int64_t resolve_start = measure ? oh_monotonic_ns() : 0;
#endif
#ifdef __OHOS__
   if (width == 1920 && height == 1080 && h->stride == 7680 && !opaque && !dst_bgra &&
       !(h->usage & (1ULL << 11)))
#ifdef FL_EGL_BOOT_TRACE
      token =
#endif
      driSwapResolveSlotOH(h->fd);
   else
#endif
      driSwapResolveOH(true);
#ifdef FL_EGL_BOOT_TRACE
   resolve_ns = measure ? oh_monotonic_ns() - resolve_start : 0;
#endif
   changed = state->staged;
   state->detect = 0;
   state->staged.count = 0;
   if (!d->oh_frame_ready || !d->swrast_device_buffer) {
      oh.unmap(buffer);
      stage = "EGL resolve failed";
      goto abort;
   }
   d->oh_frame_ready = false;
#endif
   const bool src_bgra = util_format_linear(d->visual) == PIPE_FORMAT_B8G8R8A8_UNORM;
#ifdef FL_EGL_BOOT_TRACE
   // Bound the diagnostic window. A sparse grid can miss a small icon.
   static unsigned color_seen;
   if (sample || !__atomic_load_n(&color_seen, __ATOMIC_RELAXED)) {
      const uint8_t *p = (const uint8_t *)d->swrast_device_buffer;
      uint32_t colors = 0, visible = 0;
      for (int k = 0; k < width * height; ++k, p += 4) {
         unsigned lit = (p[0] | p[1] | p[2]) != 0;
         colors += lit;
         visible += lit && (opaque || p[3]);
      }
      if (visible)
         __atomic_store_n(&color_seen, 1, __ATOMIC_RELAXED);
      snprintf(trace, sizeof trace, "content n=%u tid=%d colors=%u visible=%u",
               frame, (int)gettid(), colors, visible);
      oh_trace(trace);
   }
   // Do not read the write-only NativeBuffer, record pixel values, or use
   // its borrowed handle after flush. Sample the software image only.
   if (sample) {
      unsigned rgb = 0, alpha = 0;
      for (int j = 0; j < 16; ++j) {
         int y = (2 * j + 1) * height / 32;
         for (int i = 0; i < 16; ++i) {
            int x = (2 * i + 1) * width / 32;
            const uint8_t *pixel = (const uint8_t *)d->swrast_device_buffer +
                                   (y * width + x) * 4;
            rgb += (pixel[0] | pixel[1] | pixel[2]) != 0;
            alpha += opaque || pixel[3] != 0;
         }
      }
      snprintf(trace, sizeof trace,
               "buffer n=%u fmt=%d stride=%d fence=%d acquire_ms=%lld rgb=%u alpha=%u",
               frame, h->format, h->stride, fence >= 0,
               start < 0 || ready < start ? -1LL : (long long)((ready - start) / 1000000),
               rgb, alpha);
      oh_trace(trace);
   }
#endif
   uint32_t seq = oh.seq ? oh.seq(buffer) : 0;
   int stride = h->stride, format = h->format;
   struct oh_region repair = oh_repair(state, changed, seq, stride, format);
   if (!repair.count)
      repair.boxes[repair.count++] = (struct oh_box){0, 0, width, height};
   for (int i = 0; i < repair.count; ++i) {
      struct oh_box b = repair.boxes[i];
      for (int y = b.y; y < b.y + b.h; ++y) {
         const uint8_t *src = (uint8_t *)d->swrast_device_buffer + (y * width + b.x) * 4;
         uint8_t *dst = (uint8_t *)addr + y * stride + b.x * 4;
         oh_copy_row(dst, src, b.w, src_bgra != dst_bgra, opaque);
      }
   }
#ifdef FL_EGL_BOOT_TRACE
   if (measure) {
      uint64_t pixels = 0;
      for (int i = 0; i < repair.count; ++i)
         pixels += (uint64_t)repair.boxes[i].w * repair.boxes[i].h;
      snprintf(trace, sizeof trace, "damage n=%u seq=%u rects=%d copy=%llu total=%d diff=%d draw_us=%lld tid=%d",
               frame, seq, changed.count > 0 ? changed.count : 0, (unsigned long long)pixels, width * height,
               diff, draw_start < 0 || start < draw_start ? -1LL :
               (long long)((start - draw_start + resolve_ns) / 1000), (int)gettid());
      oh_trace(trace);
   }
#endif
#ifdef FL_EGL_BOOT_TRACE
   int64_t copied = measure ? oh_monotonic_ns() : 0;
#endif
   stage = "EGL unmap failed";
   if ((rc = oh.unmap(buffer)))
      goto abort;
#ifdef FL_OH_SLOTS
   if (!opaque && !(h->usage & (1ULL << 11)))
      driSwapPublishOH(h->fd, width, height, stride, dst_bgra);
#endif
   stage = "EGL flush failed";
   // Consumers see only this frame's changes, not repairs to an older slot.
   struct Rect dirty[32];
   Region region = {0};
   for (int i = 0; i < changed.count; ++i) {
      struct oh_box b = changed.boxes[i];
      dirty[i] = (struct Rect){b.x, b.y, (uint32_t)b.w, (uint32_t)b.h};
   }
   if (changed.count > 0)
      region = (Region){dirty, changed.count};
   if ((rc = oh.flush(w, slot, -1, region)))
      goto abort;
   oh_presented(state, changed, seq, stride, format);
#ifdef FL_EGL_BOOT_TRACE
   if (measure) {
      int64_t done = oh_monotonic_ns();
      snprintf(trace, sizeof trace, "pipe n=%u end=%lld req=%lld fence=%lld copy=%lld flush=%lld token=%u resolve=%lld",
               frame, (long long)(done/1000), (long long)((requested-start)/1000),
               (long long)((ready-requested)/1000), (long long)((copied-ready-resolve_ns)/1000),
               (long long)((done-copied)/1000), token, (long long)(resolve_ns/1000));
      oh_trace(trace);
   }
   if (sample) {
      int64_t done = oh_monotonic_ns();
      snprintf(trace, sizeof trace, "submitted n=%u copy_flush_ms=%lld", frame,
               ready < 0 || done < ready ? -1LL : (long long)((done - ready) / 1000000));
      oh_trace(trace);
   }
#endif
   d->oh_frame_ready = retained;
   OH_TRACE_ONCE("flush ok");
   return EGL_TRUE;
abort:
#ifdef FL_OH_SLOTS
   driSwapResolveOH(false);
   d->oh_frame_ready = false;
#endif
   {
      int cancelled = oh.abort(w, slot);
      char failure[96];
      snprintf(failure, sizeof failure, "%s api_rc=%d abort_rc=%d", stage, rc, cancelled);
      OH_TRACE_ONCE(failure);
   }
   return _eglError(EGL_BAD_SURFACE, "NativeWindow transfer failed");
}
#undef OH_TRACE_ONCE

// The DRI software back buffer survives a swap, independently of the queue
// of OH native slots. Mesa resets its age on resource replacement.
static EGLint
oh_buffer_age(_EGLDisplay *disp, _EGLSurface *surf)
{
   (void)disp;
   struct dri2_egl_surface *d = dri2_egl_surface(surf);
   if (!surf->NativeSurface || !d->oh_frame_ready || !d->swrast_device_buffer)
      return 0;
   return driSWRastQueryBufferAge(d->dri_drawable);
}

static EGLBoolean
oh_swap(_EGLDisplay *disp, _EGLSurface *surf)
{
   return oh_swap_damage(disp, surf, NULL, -1);
}
