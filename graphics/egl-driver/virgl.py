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

    policy = root / 'src/oh_virgl.h'
    content = f'#define FL_VTEST_LZ4 {int(zlib == 3)}\n#define FL_VIRGL_RS_ZLIB {min(2, int(zlib))}\n#define FL_VIRGL_RS_ONLY {int(rs_only)}\n' + Path(__file__).with_name('oh_virgl.h').read_text()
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
    patch(sw, '   const char *drivers[] = {', '''   if (FL_VIRGL_RS_ONLY && !sw_vk) {
      if (fl_is_first_rs_screen()) {
         struct pipe_screen *rs = sw_screen_create_named(winsys, config, "virpipe");
         fl_virgl_trace(rs ? "render_service virpipe ready" :
                            "render_service virpipe unavailable fallback=softpipe");
         if (rs)
            return rs;
      }
      return sw_screen_create_named(winsys, config, "softpipe");
   }
   const char *drivers[] = {''')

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
    patch(sock, '''   virgl_block_write(vws->sock_fd, &buf, sizeof(buf));
   virgl_block_write(vws->sock_fd, (void *)cmdline, strlen(cmdline) + 1);''',
          '''   if (virgl_block_write(vws->sock_fd, &buf, sizeof(buf)) < 0 ||
       virgl_block_write(vws->sock_fd, (void *)cmdline, strlen(cmdline) + 1) < 0)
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
    patch(ws, '   mtx_destroy(&vtws->mutex);', '''   close(vtws->sock_fd);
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
    patch(ws[:-1]+'h', '   int sock_fd;', '   int sock_fd;\n   pthread_mutex_t wire;')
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
    patch(sock, marker, '#if FL_VTEST_LZ4\n   pthread_once(&fl_codec_once, fl_load_codec);\n   if (fl_compress) proc_name = "fl-rs-lz4-v0";\n#endif\n' + marker)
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
      int rc = fl_vtest_read_frame(vws->sock_fd, raw, data_size, &wire_size);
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
      return rc;''')
    patch(ws, '''   virgl_vtest_transfer_get_internal(vws, res, &box, res->stride, 0, offset,
                                     level, true);''', '''   if (virgl_vtest_transfer_get_internal(vws, res, &box, res->stride, 0,
                                         offset, level, true))
      return;''')

    marker = '   return virgl_block_write(vws->sock_fd, data, data_size);'
    patch(sock, marker, '''#if FL_VIRGL_RS_ZLIB == 2
   if (vws->protocol_version == 0 && data_size) {
      uint32_t wire_size;
      int rc = fl_vtest_write_frame(vws->sock_fd, data, data_size, &wire_size);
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
