"""Bounded softpipe tracing for the diagnostic image only."""
units = ['drivers/softpipe/sp_draw_arrays.c', 'drivers/softpipe/sp_clear.c', 'drivers/softpipe/sp_fs_exec.c',
         'drivers/softpipe/sp_texture.c', 'drivers/softpipe/sp_quad_blend.c',
         'drivers/softpipe/sp_tex_sample.c']

common = r'''
#include "sp_texture.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <time.h>

extern _Thread_local unsigned fl_frag[6], fl_tex[6];

static void
fl_raster(struct softpipe_context *sp, const char *op, unsigned count,
          unsigned mask, unsigned rgb, unsigned alpha_bits)
{
   static unsigned seq;
   unsigned n = __atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED);
   if (n > 1024 && (n & (n - 1)))
      return;
   int saved = errno;
   int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
   if (fd >= 0) {
      char msg[448];
      struct timespec now = {0};
      clock_gettime(CLOCK_MONOTONIC, &now);
      const struct pipe_framebuffer_state *fb = &sp->framebuffer;
      const struct pipe_scissor_state *r = &sp->cliprect[0];
      const struct pipe_viewport_state *v = &sp->viewports[0];
      const struct pipe_surface *dst = fb->nr_cbufs ? fb->cbufs[0] : NULL;
      unsigned bind = dst ? dst->texture->bind : 0;
      unsigned target = dst ? fl_id(dst->texture) : 0;
      const struct pipe_sampler_view *src = sp->num_sampler_views[PIPE_SHADER_FRAGMENT]
         ? sp->sampler_views[PIPE_SHADER_FRAGMENT][0] : NULL;
      const struct pipe_rt_blend_state *rt = sp->blend ? &sp->blend->rt[0] : NULL;
      int len = snprintf(msg, sizeof msg,
         "FL_RASTER pid=%d tid=%d ms=%lld %s=%u fb=%ux%u b=%x count=%u mask=%x rgb=%u a=%u clip=%u,%u,%u,%u vp=%.0f,%.0f,%.0f,%.0f fragments=%u lit=%u opaque=%u target=%u tex0=%u blend=%u,%u,%u,%u writes=%u post=%u fmt=%u viewfmt=%u post_opaque=%u clear_a_bits=%08x",
         getpid(), gettid(), (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000,
         op, n, fb->width, fb->height, bind, count, mask, rgb, (alpha_bits & 0x7fffffffU) != 0,
         r->minx, r->miny, r->maxx, r->maxy,
         v->translate[0], v->translate[1], v->scale[0], v->scale[1],
         count ? fl_frag[0] : 0, count ? fl_frag[1] : 0, count ? fl_frag[2] : 0,
         target, count && src ? fl_id(src->texture) : 0,
         count && rt ? rt->blend_enable : 0, count && rt ? rt->rgb_func : 0,
         count && rt ? rt->rgb_src_factor : 0, count && rt ? rt->rgb_dst_factor : 0,
         count ? fl_frag[3] : 0, count ? fl_frag[4] : 0,
         dst ? dst->format : 0, src ? src->format : 0,
         count ? fl_frag[5] : 0, alpha_bits);
      if (len > 0 && (size_t)len < sizeof msg)
         (void)write(fd, msg, len);
      if (count) {
         len = snprintf(msg, sizeof msg,
            "FL_RASTER_TEX pid=%d tid=%d draw=%u reads=%u rgb=%u opaque=%u src=%u mixed=%u slots=%x",
            getpid(), gettid(), n, fl_tex[0], fl_tex[1], fl_tex[2],
            fl_tex[3], fl_tex[4], fl_tex[5]);
         if (len > 0 && (size_t)len < sizeof msg)
            (void)write(fd, msg, len);
      }
      close(fd);
   }
   errno = saved;
}
'''


def install_raster(root):
    for unit, marker, call in zip(units, ['   /* Note: leave drawing surfaces mapped */',
                                          '   if (buffers & PIPE_CLEAR_COLOR) {'], [
        '''   fl_raster(sp, "draw", indirect ? 0 : draws[0].count,
             sp->blend ? sp->blend->rt[0].colormask : 0, 0, 0);
''',
        '''   if (color && (buffers & PIPE_CLEAR_COLOR))
      fl_raster(softpipe, "clear", 0, buffers,
                !!(color->ui[0] | color->ui[1] | color->ui[2]), color->ui[3]);
''']):
        path = root / 'src/gallium' / unit
        text = path.read_text()
        if text.count(marker) != 1 or text.count('#include "sp_context.h"') != 1:
            raise ValueError('unexpected softpipe implementation ' + unit)
        path.write_text(text.replace('#include "sp_context.h"', '#include "sp_context.h"\n' + common)
                        .replace(marker, call + marker))

    # Only count active color lanes written by the fragment shader, before blending.
    draw = root / 'src/gallium' / units[0]
    text = draw.read_text()
    marker = '   /* draw! */'
    if text.count(marker) != 1:
        raise ValueError('unexpected draw call')
    draw.write_text(text.replace(marker, '   memset(fl_frag, 0, sizeof fl_frag);\n   memset(fl_tex, 0, sizeof fl_tex);\n' + marker))
    fs = root / 'src/gallium' / units[2]
    text = fs.read_text()
    marker = '                      sizeof(quad->output.color[0]) );'
    if text.count(marker) != 1:
        raise ValueError('unexpected shader output')
    execute = '   quad->inout.mask &= tgsi_exec_machine_run( machine, 0 );'
    if text.count(execute) != 1:
        raise ValueError('unexpected fragment execution')
    text = text.replace(execute, '   fl_sampling_lanes = quad->inout.mask;\n' + execute +
                        '\n   fl_sampling_lanes = 0;')
    fs.write_text('_Thread_local unsigned fl_frag[6], fl_tex[6], fl_sampling_lanes;\n' +
                  text.replace(marker, marker + '''
               if (cbuf == 0) {
                  float (*out)[4] = quad->output.color[0];
                  for (unsigned j = 0; j < 4; j++) {
                     if (!(quad->inout.mask & (1u << j)))
                        continue;
                     fl_frag[0]++;
                     fl_frag[1] += out[0][j] > 0 || out[1][j] > 0 || out[2][j] > 0;
                     fl_frag[2] += out[3][j] >= 1;
                  }
               }'''))

    # Preserve the layout of softpipe_resource used by the other thin archive
    # objects. All three allocation paths construct the same extended object.
    tex = root / 'src/gallium' / units[3]
    header = tex.with_suffix('.h')
    text = header.read_text()
    marker = 'struct softpipe_transfer\n{'
    if text.count(marker) != 1:
        raise ValueError('unexpected texture header')
    header.write_text(text.replace(marker, '''
struct fl_resource {
   struct softpipe_resource resource;
   unsigned id;
};

static inline unsigned fl_id(const struct pipe_resource *tex)
{
   return tex ? ((const struct fl_resource *)tex)->id : 0;
}

''' + marker))
    text = tex.read_text()
    alloc = 'CALLOC_STRUCT(softpipe_resource)'
    init = '   spr->base.screen = screen;'
    if text.count(alloc) != 3 or text.count(init) != 3:
        raise ValueError('unexpected softpipe resource allocation')
    tex.write_text('static unsigned fl_next_id;\n' + text.replace(
        alloc, '(struct softpipe_resource *)CALLOC_STRUCT(fl_resource)').replace(
        init, init + '\n   ((struct fl_resource *)spr)->id = __atomic_add_fetch(&fl_next_id, 1, __ATOMIC_RELAXED);'))

    # Count the writes to render target zero after masking, blending and
    # rebasing in all four quad paths. This is still before format packing.
    blend = root / 'src/gallium' / units[4]
    text = blend.read_text()
    marker = 'for (i = 0; i < 4; i++) { /* loop over color chans */'
    if text.count(marker) != 4 or text.count('tile->data.color[y][x][i] = quadColor[i][j];') != 4:
        raise ValueError('unexpected quad blend implementation')
    blocks = text.split(marker)
    code = 'extern _Thread_local unsigned fl_frag[6];\n' + blocks[0]
    for index, block in enumerate(blocks[1:]):
        guard = 'if (!cbuf) ' if index == 0 else ''
        code += guard + '''{
               fl_frag[3]++;
               fl_frag[4] += quadColor[0][j] > 0 || quadColor[1][j] > 0 || quadColor[2][j] > 0;
               fl_frag[5] += quadColor[3][j] >= 1;
            }
            ''' + marker + block
    blend.write_text(code)

    # Track only source resources actually sampled by the fragment interpreter.
    # Count returned lanes present on entry to fragment execution. Shader
    # divergence may further reduce which lanes participate in the operation.
    sample = root / 'src/gallium' / units[5]
    text = sample.read_text()
    marker = 'static void\nsp_tgsi_get_samples('
    if text.count(marker) != 1:
        raise ValueError('unexpected filtered sampler')
    sampler = r'''
extern _Thread_local unsigned fl_tex[6], fl_sampling_lanes;

static void
fl_record_sample(const struct pipe_resource *texture, unsigned slot,
                 float rgba[TGSI_NUM_CHANNELS][TGSI_QUAD_SIZE])
{
   if (!fl_sampling_lanes)
      return;

   const unsigned id = fl_id(texture);
   if (!fl_tex[0])
      fl_tex[3] = id;
   else if (fl_tex[3] != id)
      fl_tex[4] = 1;
   if (slot < 32)
      fl_tex[5] |= 1u << slot;
   for (unsigned lane = 0; lane < TGSI_QUAD_SIZE; ++lane) {
      if (!(fl_sampling_lanes & (1u << lane)))
         continue;
      fl_tex[0]++;
      fl_tex[1] += rgba[0][lane] > 0 || rgba[1][lane] > 0 || rgba[2][lane] > 0;
      fl_tex[2] += rgba[3][lane] >= 1;
   }
}

'''
    if '#include "sp_texture.h"' not in text:
        text = '#include "sp_texture.h"\n' + text
    text = text.replace(marker, sampler + marker)
    for method, next_method, source in [
            ('sp_tgsi_get_samples', 'sp_tgsi_query_lod', 'sp_sview.base.texture'),
            ('sp_tgsi_get_texel', 'sp_create_tgsi_sampler',
             'sp_samp->sp_sview[sview_index].base.texture')]:
        start = text.index('\n' + method + '(')
        end = text.index('\n' + next_method + '(', start)
        block = text[start:end]
        finish = block.rindex('\n}')
        early = '      return;'
        if block.count(early) != 1:
            raise ValueError(f'unexpected null texture path in {method}')
        block = (block[:finish] + f'\n   fl_record_sample({source}, sview_index, rgba);' +
                 block[finish:])
        block = block.replace(early, '      fl_record_sample(NULL, sview_index, rgba);\n' + early)
        text = text[:start] + block + text[end:]
    sample.write_text(text)
