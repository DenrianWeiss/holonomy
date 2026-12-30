"""Install the optional OHOS virgl transports in the private Mesa tree."""
from pathlib import Path


def install_virgl(root, rs_only, zlib=False):
    def patch(relative, before, after):
        path = root / 'src' / relative
        s = path.read_text()
        if after in s:
            return
        if s.count(before) != 1:
            raise ValueError(f'changed Mesa {path}: {before}')
        path.write_text(s.replace(before, after))

    # Refresh old generated vtest patches as a unit when the wire ABI changes.
    vtest = Path('src/gallium/winsys/virgl/vtest')
    if 'oh_defer.h' not in (root/vtest/'virgl_vtest_winsys.c').read_text():
        for name in ('virgl_vtest_socket.c', 'virgl_vtest_winsys.h', 'virgl_vtest_winsys.c'):
            (root/vtest/name).write_bytes((Path('mesa3d')/vtest/name).read_bytes())

    policy = root / 'src/oh_virgl.h'
    content = f'#define FL_VTEST_LZ4 {int(zlib >= 3)}\n#define FL_VTEST_DELTA {int(zlib >= 4)}\n#define FL_VTEST_DUPLEX {int(zlib >= 5)}\n#define FL_VTEST_SPARSE {int(zlib == 6)}\n#define FL_VIRGL_RS_ZLIB {min(2, int(zlib))}\n#define FL_VIRGL_RS_ONLY {int(rs_only)}\n' + Path(__file__).with_name('oh_virgl.h').read_text()
    if not policy.exists() or policy.read_text() != content:
        policy.write_text(content)

    # Keep the OHOS NativeWindow loader in both cases. A KMS-only DRI
    # framebuffer cannot directly publish a buffer to the OHOS producer.
    platform = 'egl/drivers/dri2/platform_surfaceless.c'
    old = '''   driver_loaded = surfaceless_probe_device(disp, disp->Options.ForceSoftware,
                                            disp->Options.Zink);'''
    patch(platform, old, '''   if (disp->Platform != _EGL_PLATFORM_OHOS)
      driver_loaded = surfaceless_probe_device(disp, disp->Options.ForceSoftware,
                                               disp->Options.Zink);''')
    sw = 'gallium/auxiliary/target-helpers/sw_helper.h'
    patch(sw, '#include "virgl/vtest/virgl_vtest_public.h"', '''#include "virgl/vtest/virgl_vtest_public.h"
#include "virgl/drm/virgl_drm_public.h"
#include "oh_virgl.h"''')
    patch(sw, '      screen = virgl_create_screen(vws, NULL);', '''      if (vws)
         screen = virgl_create_screen(vws, NULL);
   }
   if (screen == NULL && strcmp(driver, "virtio_gpu") == 0) {
      // The DRM winsys duplicates this fd and verifies VIRTGPU_PARAM_3D_FEATURES.
      int fd = open("/dev/dri/renderD128", O_RDWR | O_CLOEXEC);
      if (fd >= 0) {
         screen = virgl_drm_screen_create(fd, NULL);
         close(fd);
      }
      fl_virgl_trace(screen ? "virtio_gpu ready" : "virtio_gpu unavailable");''')
    # The generated tree can already contain the r119 RS selection block.
    helpers = root/'src'/sw
    body = helpers.read_text()
    marker = '   const char *drivers[] = {'
    begin = body.find('   if (FL_VIRGL_RS_ONLY && !sw_vk) {')
    if begin < 0:
        begin = body.index(marker)
    body = body[:begin] + """   if (FL_VIRGL_RS_ONLY && !sw_vk) {
#if !defined(GALLIUM_SOFTPIPE)
      // The broker enforces the caller's actual label and owns each
      // renderer's dedicated connection. Do not silently switch drivers.
      struct pipe_screen *gpu = sw_screen_create_named(winsys, config, "virpipe");
      fl_virgl_trace(gpu ? "virgl-only ready" : "virgl-only unavailable");
      return gpu;
#else
      if (fl_is_first_rs_screen()) {
         struct pipe_screen *rs = sw_screen_create_named(winsys, config, "virpipe");
         fl_virgl_trace(rs ? "render_service virpipe ready" :
                            "render_service virpipe unavailable fallback=softpipe");
         if (rs)
            return rs;
      }
      return sw_screen_create_named(winsys, config, "softpipe");
#endif
   }
""" + body[body.index(marker):]
    if body != helpers.read_text():
        helpers.write_text(body)

    # The regular virgl DRM winsys has no flush_frontbuffer callback.
    # Keep the existing fence wait and use the pipe driver's texture transfer
    # to read back its resolved RGB resource into the OHOS window bridge.
    drisw = 'gallium/frontends/dri/drisw.c'
    marker = '   screen->base.screen->flush_frontbuffer(screen->base.screen, pipe, ptex, 0, 0, drawable, nrects, sub_box);'
    patch(drisw, marker, '''   struct pipe_screen *ps = screen->base.screen;
   if (ps->get_screen_fd && ps->get_screen_fd(ps) >= 0 &&
       !strcmp(debug_get_option("GALLIUM_DRIVER", ""), "virtio_gpu")) {
      struct pipe_transfer *transfer = NULL;
      if (util_format_get_blocksize(ptex->format) != 4)
         return;
      void *addr = pipe_texture_map(pipe, ptex, 0, 0, PIPE_MAP_READ,
                                    0, 0, ptex->width0, ptex->height0, &transfer);
      if (!addr)
         return;
      if (!(transfer->stride & 3) && transfer->stride / 4 >= ptex->width0)
         put_image(drawable, addr, transfer->stride / 4, ptex->height0);
      pipe_texture_unmap(pipe, transfer);
      return;
   }
''' + marker)

    sock = 'gallium/winsys/virgl/vtest/virgl_vtest_socket.c'
    patch(sock, '#include <sys/socket.h>', '#include <sys/socket.h>\n#include "oh_virgl.h"')
    patch(sock, '   const char* socket_name = os_get_option("VTEST_SOCKET_NAME");',
          '''   const char *socket_name = FL_VIRGL_RS_ONLY ? FL_VTEST_SOCKET :
                             os_get_option("VTEST_SOCKET_NAME");
   if (socket_name && strlen(socket_name) >= sizeof(un.sun_path))
      return -ENAMETOOLONG;''')
    patch(sock, '''   vws->sock_fd = sock;
   virgl_vtest_send_init(vws);''', '''   if (ret < 0) {
      close(sock);
      return ret;
   }
   vws->sock_fd = sock;
   if (virgl_vtest_send_init(vws)) {
      close(sock);
      return -EIO;
   }
   if (socket_name && !strcmp(socket_name, FL_VTEST_SOCKET)) {
      // virtio-serial transports bytes only. No fd passing or version ping.
      vws->protocol_version = 0;
      fl_virgl_trace("virpipe connected protocol=0");
      return 0;
   }''')
    caps = root / 'src' / sock
    bands_name = r'"fl-rs-sparse-v0\0targets1\0blocks1\0bands1"'
    if bands_name in caps.read_text():
        caps.write_text(caps.read_text().replace(bands_name, bands_name[:-1] + r'\0move1"'))
    prior_name = r'"fl-rs-sparse-v0\0targets1\0blocks1"'
    if prior_name in caps.read_text():
        caps.write_text(caps.read_text().replace(prior_name, r'"fl-rs-sparse-v0\0targets1\0blocks1\0bands1\0move1"'))
    old_name = r'"fl-rs-sparse-v0\0targets1"'
    if old_name in caps.read_text():
        caps.write_text(caps.read_text().replace(old_name, r'"fl-rs-sparse-v0\0targets1\0blocks1\0bands1\0move1"'))
    marker = '   buf[VTEST_CMD_LEN] = strlen(cmdline) + 1;'
    patch(sock, marker, marker + r'''
#if FL_VTEST_SPARSE
   if (!strcmp(cmdline, "fl-rs-sparse-v0")) {
      /* Keep the legacy client name intact for servers without slots. */
      static const char name[] = "fl-rs-sparse-v0\0targets1\0blocks1\0bands1\0move1";
      memcpy(cmdline, name, sizeof name);
      buf[VTEST_CMD_LEN] = sizeof name;
   }
#endif''')
    patch(sock, '''   virgl_block_write(vws->sock_fd, &buf, sizeof(buf));
   virgl_block_write(vws->sock_fd, (void *)cmdline, strlen(cmdline) + 1);''',
          '''   if (virgl_block_write(vws->sock_fd, &buf, sizeof(buf)) < 0 ||
       virgl_block_write(vws->sock_fd, (void *)cmdline, buf[VTEST_CMD_LEN]) < 0)
   {
      char msg[64];
      snprintf(msg, sizeof(msg), "send_init errno=%d", errno);
      fl_virgl_trace(msg);
      return -EIO;
   }''')
    patch(sock, '''      ret = write(fd, ptr, left);
      if (ret < 0)''', '''      ret = write(fd, ptr, left); /* serial transport */
      if (ret < 0 && errno == EINTR)
         continue;
      if (!ret)
         return -EPIPE;
      if (ret < 0)''')
    patch(sock, '      ret = read(fd, ptr, left);', '''      ret = read(fd, ptr, left);
      if (ret < 0 && errno == EINTR)
         continue;''')
    ws = 'gallium/winsys/virgl/vtest/virgl_vtest_winsys.c'
    patch(ws, '   virgl_vtest_connect(vtws);', '''   if (virgl_vtest_connect(vtws)) {
      FREE(vtws);
      return NULL;
   }''')
    patch(ws, '   mtx_destroy(&vtws->mutex);', '''   for (unsigned i = 0; i < 4; ++i)
      free(vtws->fl_uploads[i]);
   free(vtws->fl_temp[0]);
   free(vtws->fl_temp[1]);
   for (unsigned i = 0; i < 3; ++i)
      free(vtws->fl_saved[i]);
   free(vtws->fl_previous);
   close(vtws->sock_fd);
   mtx_destroy(&vtws->mutex);''')
    patch(sock, '   if (sock < 0)\n      return -1;', '''   if (sock < 0) {
      int saved = errno;
      char msg[64];
      snprintf(msg, sizeof(msg), "socket errno=%d", saved);
      fl_virgl_trace(msg);
      return -saved;
   }''')
    patch(sock, '   } while (ret == -EINTR);', '''   } while (ret == -EINTR);
   if (ret < 0) {
      char msg[64];
      snprintf(msg, sizeof(msg), "connect errno=%d", -ret);
      fl_virgl_trace(msg);
   }''')
    patch(ws, '   if (flush_front_buffer || vtws->protocol_version >= 2)',
          '''   // Protocol 0 returns pixels inline before any busy-wait response.
   if (vtws->protocol_version >= 2)''')
    patch(ws, '   vtws->base.supports_coherent = 1;',
          '   vtws->base.supports_coherent = vtws->protocol_version >= 2;')
    patch(ws[:-1]+'h', '   void *mapped;', '''   void *mapped;
   void *oh_base;
   uint32_t oh_bytes, oh_offset, oh_stride;
   bool oh_uploaded;''')
    for name in ('oh_slots.h','oh_publish.h','oh_defer.h'):
        (root/'src'/name).write_bytes(Path(__file__).with_name(name).read_bytes())
    patch(ws[:-1]+'h', 'struct virgl_vtest_winsys {', '''#include "oh_slots.h"
struct virgl_vtest_winsys {''')
    patch(ws[:-1]+'h', '   struct virgl_winsys base;', '''   struct virgl_winsys base;
   struct fl_slots slots;''')
    patch(ws[:-1]+'h', '   uint32_t bind;', '''   unsigned oh_published;
   uint32_t bind;''')
    header = Path(__file__).with_name('oh_vtest_import.h')
    (root/'src'/header.name).write_bytes(header.read_bytes())
    marker = 'static int virgl_vtest_winsys_submit_cmd(struct virgl_winsys *vws,'
    patch(ws, marker, '#include "oh_vtest_import.h"\n\n'+marker)
    marker = '   ret = virgl_vtest_submit_cmd(vtws, cbuf->base.buf, cbuf->base.cdw);'
    patch(ws, marker, '''   // nres is allocated capacity. Only the first cres entries hold references.
   for (unsigned i = 0; i < cbuf->cres; ++i)
      fl_vtest_refresh(vws, cbuf->res_bo[i]);
''' + marker)
    patch(ws, '   vtws->base.resource_map = virgl_vtest_resource_map;', '''   vtws->base.resource_map = virgl_vtest_resource_map;
   vtws->base.resource_create_from_handle = fl_vtest_import;
   vtws->base.resource_get_storage_size = fl_vtest_storage;''')
    patch(ws, '   virgl_vtest_send_resource_unref(vtws, res->res_handle);',
          '''   if (res->oh_base)
      os_munmap(res->oh_base, res->oh_bytes);
   virgl_vtest_send_resource_unref(vtws, res->res_handle);''')
    marker = '   return vs->vws->resource_get_handle(vs->vws, res->hw_res,'
    patch('gallium/drivers/virgl/virgl_resource.c', marker,
          '   if (!vs->vws->resource_get_handle)\n      return false;\n'+marker)
    marker = '   if (MAX2(1, sample_count) != MAX2(1, storage_sample_count))'
    patch('gallium/drivers/virgl/virgl_screen.c', marker, '''   if (!vscreen->vws->get_fd && util_format_get_num_planes(format) > 1)
      return false;
''' + marker)

    patch(sock, '   line = malloc(stride);', """   if (stride == util_format_get_stride(format, box->width) && data_size <= INT32_MAX)
      return virgl_block_read(vws->sock_fd, data, data_size) == (int)data_size ? 0 : -EIO;
   line = malloc(stride);""")

    wire = Path(__file__).with_name('oh_vtest_wire.h')
    (root/'src'/wire.name).write_bytes(wire.read_bytes())
    patch(ws[:-1]+'h', '#include <stdint.h>', '#include <stdint.h>\n#include "oh_vtest_wire.h"')
    patch(ws[:-1]+'h', '   int sock_fd;', '   int sock_fd;\n   pthread_mutex_t wire;\n   uint8_t *fl_previous;\n   uint32_t fl_previous_size;')
    patch(ws, '   vtws->sws = sws;', '''   if (fl_wire_init(&vtws->wire)) {
      close(vtws->sock_fd);
      FREE(vtws);
      return NULL;
   }
   vtws->sws = sws;''')
    patch(ws, '   virgl_resource_cache_flush(&vtws->cache);',
          '''   virgl_resource_cache_flush(&vtws->cache);
   pthread_mutex_destroy(&vtws->wire);''')
    # Allocate guest resource IDs before creating the resource. The protocol
    # v3 host can override the ID but must not overwrite the shared counter.
    patch(ws, '   static int handle = 1;', '''   static uint32_t next_handle = 1;
   uint32_t handle = __atomic_fetch_add(&next_handle, 1, __ATOMIC_RELAXED);''')
    patch(ws, '   handle++;', '   /* handle already reserved */')
    # The cache lock may call into vtest on eviction. Never hold the wire
    # while releasing command references, which acquires the cache lock.
    for label in ('int virgl_vtest_send_get_caps(', 'int virgl_vtest_send_resource_create(',
                  'int virgl_vtest_submit_cmd(', 'int virgl_vtest_send_resource_unref(',
                  'int virgl_vtest_busy_wait(', 'virgl_vtest_send_create_blob('):
        source = (root/'src'/sock).read_text()
        begin = source.index(label)
        declaration = source[begin:source.index('\n{', begin)+2]
        patch(sock, declaration, declaration+'\n   FL_VTEST_GUARD(vws);')
    for label in ('virgl_vtest_transfer_put(', 'virgl_vtest_transfer_get_internal('):
        source = (root/'src'/ws).read_text()
        begin = source.index(label)
        declaration = source[begin:source.index('\n{', begin)+2]
        patch(ws, declaration, declaration+'\n   FL_VTEST_GUARD(virgl_vtest_winsys(vws));')
    patch(ws, '   // nres is allocated capacity.', '''   pthread_mutex_lock(&vtws->wire);
   // nres is allocated capacity.''')
    patch(ws, '   if (fence && ret == 0)', '''   pthread_mutex_unlock(&vtws->wire);
   if (fence && ret == 0)''')

    codec = Path(__file__).with_name('oh_vtest_lz4.h')
    (root/'src'/codec.name).write_bytes(codec.read_bytes())
    marker = 'static int virgl_vtest_send_init(struct virgl_vtest_winsys *vws)'
    patch(sock, marker, '#if FL_VTEST_LZ4\n#include "oh_vtest_lz4.h"\n#endif\n' + marker)
    marker = '   if (proc_name)'
    patch(sock, marker, '#if FL_VTEST_LZ4\n   pthread_once(&fl_codec_once, fl_load_codec);\n   if (fl_compress) proc_name = FL_VTEST_SPARSE ? "fl-rs-sparse-v0" : FL_VTEST_DUPLEX ? "fl-rs-duplex-v0" : FL_VTEST_DELTA ? "fl-rs-delta-v0" : "fl-rs-lz4-v0";\n#endif\n' + marker)
    blocks = Path(__file__).with_name('oh_vtest_blocks.h')
    (root/'src'/blocks.name).write_bytes(blocks.read_bytes())
    codec = Path(__file__).with_name('oh_vtest_zlib.h')
    (root/'src'/codec.name).write_bytes(codec.read_bytes())
    patch(sock, '   const char *proc_name = util_get_process_name();',
          '''   const char *proc_name = FL_VIRGL_RS_ZLIB == 2 ? "fl-rs-zlib2-v0" :
                           FL_VIRGL_RS_ZLIB ? "fl-rs-zlib-v0" :
                           util_get_process_name();''')
    marker = 'int virgl_vtest_send_transfer_put_data(struct virgl_vtest_winsys *vws,'
    patch(sock, marker, '''#if FL_VIRGL_RS_ZLIB
#include "oh_vtest_zlib.h"
#endif
''' + marker)
    marker = '   int hblocks = util_format_get_nblocksy(format, box->height);'
    patch(sock, marker, marker + '''
#if FL_VIRGL_RS_ZLIB
   if (vws->protocol_version == 0 && data_size) {
      unsigned row = util_format_get_stride(format, box->width);
      if (!row || row > stride || hblocks <= 0 ||
          (uint64_t)stride * hblocks > data_size)
         return -EPROTO;
      // A cropped transfer may start in the middle of the destination row.
      // Do not overwrite its trailing pixels or unrelated row padding.
      uint8_t *raw = row == stride ? data : malloc(data_size);
      if (!raw)
         return -ENOMEM;
      uint32_t wire_size;
      int rc = fl_vtest_read_frame(vws, raw, data_size, &wire_size);
      if (raw != data) {
         if (!rc) {
            for (uint64_t pos = 0; pos + row <= data_size; pos += stride)
               memcpy((uint8_t *)data + pos, raw + pos, row);
         }
         free(raw);
      }
      static unsigned total;
      unsigned n = __atomic_add_fetch(&total, 1, __ATOMIC_RELAXED);
      if (rc || !(n & (n - 1))) {
         char msg[112];
         snprintf(msg, sizeof(msg), "get n=%u raw=%u wire=%u rc=%d",
                  n, data_size, wire_size, rc);
         fl_virgl_trace(msg);
      }
      return rc;
   }
#endif''')
    patch(ws, '''      virgl_vtest_recv_transfer_get_data(vtws, ptr + buf_offset, size,
                                         valid_stride, box, res->format);
      virgl_vtest_resource_unmap(vws, res);''', '''      int rc = virgl_vtest_recv_transfer_get_data(vtws, ptr + buf_offset, size,
                                                    valid_stride, box, res->format);
      virgl_vtest_resource_unmap(vws, res);
      if (FL_VTEST_SPARSE && !vtws->protocol_version &&
          (size == 8294400 || size == 14745600)) {
         vtws->fl_copy_source = 0;
         unsigned id = ++vtws->fl_reads;
         if (!rc && flush_front_buffer && !level && !buf_offset &&
             !box->x && !box->y && !box->z && box->depth == 1 &&
             box->width == res->width && box->height == res->height &&
             valid_stride == res->width*4 && vtws->fl_previous_size == size) {
            vtws->fl_copy_source = res->res_handle;
            vtws->fl_copy_format = res->format;
            vtws->fl_copy_width = res->width;
            vtws->fl_copy_height = res->height;
         }
         if (id <= 2048) {
            char msg[96];
            snprintf(msg, sizeof msg, "target n=%u id=%u fmt=%u tid=%d", id,
                     vtws->fl_copy_source, res->format, (int)gettid());
            fl_virgl_trace(msg);
         }
      }
      return rc;''')
    patch(ws, '''   virgl_vtest_transfer_get_internal(vws, res, &box, res->stride, 0, offset,
                                     level, true);''', '''   if (virgl_vtest_transfer_get_internal(vws, res, &box, res->stride, 0,
                                         offset, level, true))
      return;''')

    marker = '   return virgl_block_write(vws->sock_fd, data, data_size);'
    patch(sock, marker, '''#if FL_VIRGL_RS_ZLIB == 2
   if (vws->protocol_version == 0 && data_size) {
      uint32_t wire_size;
      int rc = fl_vtest_write_frame(vws, data, data_size, &wire_size);
      static unsigned total;
      unsigned n = __atomic_add_fetch(&total, 1, __ATOMIC_RELAXED);
      if (rc < 0 || !(n & (n - 1))) {
         char msg[112];
         snprintf(msg, sizeof(msg), "put n=%u raw=%u wire=%u rc=%d",
                  n, data_size, wire_size, rc < 0 ? rc : 0);
         fl_virgl_trace(msg);
      }
      return rc;
   }
#endif
''' + marker)

    # The private v0 server fences SUBMIT_CMD, not CPU transfers. Its idle
    # response covers the whole stream up through that submit, under wire.
    patch(ws[:-1]+'h', '   uint32_t fl_previous_size;',
          '   uint32_t fl_previous_size;\n   uint8_t *fl_saved[3]; uint32_t fl_lengths[3]; unsigned fl_copy_source, fl_copy_format, fl_copy_width, fl_copy_height, fl_reads; unsigned fl_idle, fl_waits, fl_hits; uint8_t *fl_uploads[4]; unsigned fl_sizes[4], fl_next, fl_repeats, fl_sparse; uint8_t *fl_temp[2]; unsigned fl_capacity[2];')
    marker = '   vtest_hdr[VTEST_CMD_ID] = VCMD_SUBMIT_CMD;'
    patch(sock, marker, marker+'\n   vws->fl_idle = 0;')
    # Use the original function body as an anchor, leaving the wire guard.
    pristine = (Path('mesa3d/src')/sock).read_text()
    begin = pristine.index('   uint32_t vtest_hdr', pristine.index('int virgl_vtest_busy_wait('))
    patch(sock, pristine[begin:pristine.index('\n}',begin)], '''   if (FL_VTEST_DELTA && !vws->protocol_version && vws->fl_idle) {
      ++vws->fl_hits;
      return 0;
   }
   uint32_t request[VTEST_HDR_SIZE + VCMD_BUSY_WAIT_SIZE] = {0};
   request[VTEST_CMD_LEN] = VCMD_BUSY_WAIT_SIZE;
   request[VTEST_CMD_ID] = VCMD_RESOURCE_BUSY_WAIT;
   request[VTEST_HDR_SIZE + VCMD_BUSY_WAIT_HANDLE] = handle;
   request[VTEST_HDR_SIZE + VCMD_BUSY_WAIT_FLAGS] = flags;
   uint32_t reply[VTEST_HDR_SIZE + 1];
#if FL_VTEST_SPARSE
   uint64_t begin = fl_wire_us();
#endif
   if (virgl_block_write(vws->sock_fd, request, sizeof request) != sizeof request ||
       virgl_block_read(vws->sock_fd, reply, sizeof reply) != sizeof reply)
      return -EIO;
   if (reply[VTEST_CMD_ID] != VCMD_RESOURCE_BUSY_WAIT ||
       reply[VTEST_CMD_LEN] != 1 || reply[VTEST_HDR_SIZE] > 1)
      return -EPROTO;
   vws->fl_idle = !reply[VTEST_HDR_SIZE];
   unsigned n = ++vws->fl_waits;
#if FL_VTEST_SPARSE
   if (n <= 2048) {
      uint64_t end = fl_wire_us();
      char timing[96];
      snprintf(timing, sizeof timing, "sync n=%u end=%llu wait=%llu", n,
               (unsigned long long)end, (unsigned long long)(end-begin));
      fl_virgl_trace(timing);
   }
#endif
   if (FL_VTEST_DELTA && !(n & (n-1))) {
      char msg[96];
      snprintf(msg, sizeof msg, "wait n=%u reused=%u busy=%u", n, vws->fl_hits, reply[VTEST_HDR_SIZE]);
      fl_virgl_trace(msg);
   }
   return reply[VTEST_HDR_SIZE];''')

    # A full v0 GET is synchronous and serialized with all previous submits.
    # Only use it as the completion barrier for an actual display target.
    # Keep the usual explicit fence for softpipe, DRM, MSAA and sub-boxes.
    marker = 'static void\nvirgl_vtest_winsys_destroy('
    patch(ws, marker, '''bool fl_inline_get(struct virgl_winsys *ws, struct virgl_hw_res *res);
bool fl_inline_get(struct virgl_winsys *ws, struct virgl_hw_res *res)
{
   return FL_VTEST_SPARSE && res && ws->flush_frontbuffer == virgl_vtest_flush_frontbuffer &&
          !virgl_vtest_winsys(ws)->protocol_version && res->dt;
}

''' + marker)
    marker = 'static void virgl_fence_reference('
    patch('gallium/drivers/virgl/virgl_screen.c', marker, '''extern bool fl_inline_get(struct virgl_winsys *, struct virgl_hw_res *);
bool fl_inline_present(struct pipe_screen *ps, struct pipe_resource *tex);
bool fl_inline_present(struct pipe_screen *ps, struct pipe_resource *tex)
{
   return ps->flush_frontbuffer == virgl_flush_frontbuffer && tex->screen == ps &&
          fl_inline_get(virgl_screen(ps)->vws, virgl_resource(tex)->hw_res);
}

''' + marker)
    marker = '      st_context_flush(ctx->st, ST_FLUSH_FRONT, &fence, NULL, NULL);\n\n      if (drawable->stvis.samples > 1)'
    patch(drisw, marker, '''      extern bool fl_inline_present(struct pipe_screen *, struct pipe_resource *);
      bool synchronous_get = !screen->swrast_no_present && !nrects &&
         drawable->stvis.samples <= 1 && fl_inline_present(screen->base.screen, ptex);
      st_context_flush(ctx->st, ST_FLUSH_FRONT, synchronous_get ? NULL : &fence, NULL, NULL);

      if (drawable->stvis.samples > 1)''')
    marker = '''      screen->base.screen->fence_finish(screen->base.screen, ctx->st->pipe,
                                        fence, OS_TIMEOUT_INFINITE);
      screen->base.screen->fence_reference(screen->base.screen, &fence, NULL);
      drisw_copy_to_front(ctx->st->pipe, drawable, ptex, nrects,'''
    patch(drisw, marker, '''      if (!synchronous_get) {
         screen->base.screen->fence_finish(screen->base.screen, ctx->st->pipe,
                                          fence, OS_TIMEOUT_INFINITE);
         screen->base.screen->fence_reference(screen->base.screen, &fence, NULL);
      }
      drisw_copy_to_front(ctx->st->pipe, drawable, ptex, nrects,''')
    patch(ws, '#include "virgl_vtest_winsys.h"', '#include "virgl_vtest_winsys.h"\n#include "oh_virgl.h"')

    patch(ws, 'static void virgl_vtest_flush_frontbuffer(', '''#include "oh_publish.h"
#include "oh_defer.h"

static void virgl_vtest_flush_frontbuffer(''')
    patch(ws, '   if (!res->dt)\n      return;', '''   if (!res->dt)
      return;
   if (FL_VTEST_SPARSE && winsys_drawable_handle &&
       fl_deferred.drawable == winsys_drawable_handle && !fl_deferred.res &&
       !vtws->protocol_version && !layer && !level) {
      virgl_vtest_resource_reference(vws, &fl_deferred.res, res);
      fl_deferred.vws = vws;
      fl_deferred.crop = sub_box != NULL;
      if (sub_box)
         fl_deferred.box = *sub_box;
      return;
   }''')
    patch(ws, '   if (virgl_vtest_transfer_get_internal(vws, res, &box, res->stride, 0,', '''   FL_VTEST_GUARD(vtws);
   if (virgl_vtest_transfer_get_internal(vws, res, &box, res->stride, 0,''')
    patch(ws, '                                    !!sub_box, sub_box);', '''                                    !!sub_box, sub_box);
   if (FL_VTEST_SPARSE && vtws->fl_copy_source == res->res_handle) {
      fl_pending.stream = vtws;
      fl_pending.serial = vtws->fl_reads;
   }''')
    patch(ws, '   virgl_resource_cache_flush(&vtws->cache);', '''   for (unsigned i = 0; i < 4; ++i)
      if (vtws->slots.entries[i].texture)
         virgl_vtest_resource_reference(vws, &vtws->slots.entries[i].texture, NULL);
   virgl_resource_cache_flush(&vtws->cache);''')

    # Any draw can write a bound framebuffer, even if its handle does not
    # occur in this batch. Serialize lifetime and mutation with the wire.
    patch(sock, '   vws->fl_idle = 0;', '''   vws->fl_idle = 0;
   vws->fl_copy_source = 0;''')
    marker = '   vtest_hdr[VTEST_CMD_ID] = VCMD_RESOURCE_UNREF;'
    patch(sock, marker, marker + '''
   if (vws->fl_copy_source == handle)
      vws->fl_copy_source = 0;''')
    marker = '   if (vws->protocol_version < 2)\n      return virgl_vtest_send_transfer_cmd(vws, VCMD_TRANSFER_PUT, handle,'
    patch(sock, marker, '''   if (vws->fl_copy_source == handle)
      vws->fl_copy_source = 0;
''' + marker)
    patch(sock, '''   virgl_block_write(vws->sock_fd, &vtest_hdr, sizeof(vtest_hdr));
   virgl_block_write(vws->sock_fd, buf, 4 * buf_len);''', '''   if (virgl_block_write(vws->sock_fd, &vtest_hdr, sizeof(vtest_hdr)) != sizeof(vtest_hdr) ||
       virgl_block_write(vws->sock_fd, buf, 4 * buf_len) != (int)(4 * buf_len))
      return -EIO;''')

    patch(ws[:-1]+'h', '   struct fl_slots slots;', '''   struct fl_slots slots;
   uint64_t fl_io_key;
   uint32_t fl_io_resource, fl_io_mode, fl_io_token;''')
    # Keep command 39 and the matching GET adjacent even on short writes.
    # The server responds with a token (possibly zero), then the GET payload.
    patch(sock, '''   cmd[10] = data_size;
   virgl_block_write(vws->sock_fd, &vtest_hdr, sizeof(vtest_hdr));
   virgl_block_write(vws->sock_fd, &cmd, sizeof(cmd));''', '''   cmd[10] = data_size;
   uint32_t packet[6 + VTEST_HDR_SIZE + VCMD_TRANSFER_HDR_SIZE];
   unsigned prefix = 0;
#if FL_VTEST_SPARSE
   if (vcmd == VCMD_TRANSFER_GET && !vws->protocol_version &&
       vws->fl_io_key && vws->fl_io_resource == handle) {
      packet[0] = 4;
      packet[1] = 39;
      packet[2] = handle;
      packet[3] = (uint32_t)vws->fl_io_key;
      packet[4] = vws->fl_io_key >> 32;
      packet[5] = vws->fl_io_mode;
      vws->fl_io_key = 0;
      prefix = 6;
   }
#endif
   memcpy(packet + prefix, vtest_hdr, sizeof vtest_hdr);
   memcpy(packet + prefix + VTEST_HDR_SIZE, cmd, sizeof cmd);
   int bytes = (prefix + VTEST_HDR_SIZE + VCMD_TRANSFER_HDR_SIZE) * 4;
   if (virgl_block_write(vws->sock_fd, packet, bytes) != bytes)
      return -EIO;
#if FL_VTEST_SPARSE
   if (prefix && virgl_block_read(vws->sock_fd, &vws->fl_io_token, 4) != 4)
      return -EIO;
#endif''')

    # Inline v0 GET has no backing-store offset. A packed read avoids
    # transferring pitch padding and crossing the last destination row.
    marker = '   virgl_vtest_send_transfer_get(vtws, res->res_handle,'
    patch(ws, marker, '''   if (FL_VTEST_SPARSE && !vtws->protocol_version && flush_front_buffer &&
       !level && !box->z && box->depth == 1 && box->width > 0 && box->height > 0 &&
       box->x >= 0 && box->y >= 0 && (uint64_t)box->x + box->width <= res->width &&
       (uint64_t)box->y + box->height <= res->height &&
       (uint64_t)box->width * box->height <= 131072 &&
       (res->format == PIPE_FORMAT_B8G8R8A8_UNORM || res->format == PIPE_FORMAT_R8G8B8A8_UNORM) &&
       stride == 4 * res->width && (box->width != res->width || box->height != res->height)) {
      unsigned pitch = 4 * box->width, bytes = pitch * box->height;
      uint8_t *tmp = malloc(bytes);
      if (tmp) {
         vtws->fl_copy_source = 0;
         int rc = virgl_vtest_send_transfer_get(vtws, res->res_handle, 0, pitch, 0,
                                                 box, bytes, 0);
         if (!rc)
            rc = virgl_vtest_recv_transfer_get_data(vtws, tmp, bytes, pitch, box, res->format);
         if (!rc) {
            uint8_t *dst = virgl_vtest_resource_map(vws, res);
            if (!dst) {
               free(tmp);
               return -ENOMEM;
            }
            for (int y=0; y<box->height; ++y)
               memcpy(dst + buf_offset + y*stride, tmp + y*pitch, pitch);
            virgl_vtest_resource_unmap(vws, res);
            static unsigned crops;
            unsigned n = __atomic_add_fetch(&crops, 1, __ATOMIC_RELAXED);
            if (n <= 2048) {
               char note[96];
               snprintf(note, sizeof note, "crop n=%u id=%u bytes=%u tid=%d", n,
                        res->res_handle, bytes, (int)gettid());
               fl_virgl_trace(note);
            }
         }
         free(tmp);
         return rc;
      }
   }
''' + marker)

    # A vtest renderer owns all resources on one Unix stream. EOF or an
    # invalid descriptor permanently loses every context on that screen.
    # This is reset notification, independent of robust buffer access.
    drv = 'gallium/drivers/virgl/'
    patch(drv+'virgl_winsys.h', '   int (*get_fd)(struct virgl_winsys *vws);',
          '''   bool (*context_lost)(struct virgl_winsys *vws);
   int (*get_fd)(struct virgl_winsys *vws);''')
    patch(drv+'virgl_screen.c', '   caps->npot_textures = true;', '''   caps->device_reset_status_query = vscreen->vws->context_lost != NULL;
   caps->npot_textures = true;''')
    marker = 'struct pipe_context *virgl_context_create(struct pipe_screen *pscreen,'
    patch(drv+'virgl_context.c', marker, '''static enum pipe_reset_status
fl_virgl_reset_status(struct pipe_context *ctx)
{
   struct virgl_winsys *ws = virgl_screen(ctx->screen)->vws;
   return ws->context_lost(ws) ? PIPE_UNKNOWN_CONTEXT_RESET : PIPE_NO_RESET;
}

''' + marker)
    patch(drv+'virgl_context.c', '   vctx->base.destroy = virgl_context_destroy;', '''   if (rs->vws->context_lost)
      vctx->base.get_device_reset_status = fl_virgl_reset_status;
   vctx->base.destroy = virgl_context_destroy;''')
    win = 'gallium/winsys/virgl/vtest/virgl_vtest_winsys.c'
    marker = 'static int virgl_vtest_get_caps(struct virgl_winsys *vws,'
    patch(win, marker, '''#include <poll.h>
static bool
fl_vtest_context_lost(struct virgl_winsys *ws)
{
   int fd = virgl_vtest_winsys(ws)->sock_fd;
   struct pollfd f = { .fd = fd, .events = POLLIN };
   return fd < 0 || (poll(&f, 1, 0) > 0 &&
                     (f.revents & (POLLHUP | POLLERR | POLLNVAL)));
}

''' + marker)
    patch(win, '   vtws->base.get_caps = virgl_vtest_get_caps;', '''   vtws->base.context_lost = fl_vtest_context_lost;
   vtws->base.get_caps = virgl_vtest_get_caps;''')
    from glyph import install_glyph
    install_glyph(patch, root)
