# SPDX-License-Identifier: MIT
"""Bounded diagnostics for virgl coverage shaders. Never record texture contents."""

from pathlib import Path


def install_glyph(patch, root):
    header = 'oh_glyph_blend.h'
    data = Path(__file__).with_name(header).read_bytes()
    output = root / 'src/compiler/glsl' / header
    if not output.exists() or output.read_bytes() != data:
        output.write_bytes(data)
    install_correction(patch)
    context = 'gallium/drivers/virgl/virgl_context.c'
    marker = 'static void *virgl_create_blend_state(struct pipe_context *ctx,'
    patch(context, marker, '#include "oh_virgl.h"\n' + marker)
    marker = '   virgl_encode_blend_state(vctx, handle, blend_state);'
    patch(context, marker, r'''   static unsigned fl_blends;
   if (blend_state->rt[0].blend_enable &&
       __atomic_fetch_add(&fl_blends, 1, __ATOMIC_RELAXED) < 32) {
      char msg[128];
      snprintf(msg, sizeof(msg), "blend handle=%u rgb=%u/%u alpha=%u/%u mask=%u",
               handle, (unsigned)blend_state->rt[0].rgb_src_factor,
               (unsigned)blend_state->rt[0].rgb_dst_factor,
               (unsigned)blend_state->rt[0].alpha_src_factor,
               (unsigned)blend_state->rt[0].alpha_dst_factor,
               (unsigned)blend_state->rt[0].colormask);
      fl_virgl_trace(msg);
   }
''' + marker)
    marker = '   virgl_encode_sampler_view(vctx, handle, res, state);'
    patch(context, marker, r'''   static unsigned fl_views;
   if (texture->width0 >= 512 && texture->width0 == texture->height0 &&
       __atomic_fetch_add(&fl_views, 1, __ATOMIC_RELAXED) < 8) {
      char msg[128];
      snprintf(msg, sizeof(msg), "atlas size=%u storage=%u view=%u swizzle=%u%u%u%u",
               (unsigned)texture->width0, (unsigned)texture->format,
               (unsigned)state->format, (unsigned)state->swizzle_r,
               (unsigned)state->swizzle_g, (unsigned)state->swizzle_b,
               (unsigned)state->swizzle_a);
      fl_virgl_trace(msg);
   }
''' + marker)


def install_correction(patch):
    # The state tracker already dirties affected_states for both shaders
    # when switching programs. Thus a corrected blend never leaks into a
    # conventional program reusing the same application blend factors.
    marker = '                ST_NEW_FS_CONSTANTS;\n\n      set_affected_state_flags(states, prog,'
    patch('mesa/state_tracker/st_program.c', marker, '''                ST_NEW_FS_CONSTANTS;
      if (prog->info.fs.color_is_dual_source)
         *states |= ST_NEW_BLEND;

      set_affected_state_flags(states, prog,''')
    src = 'mesa/state_tracker/st_atom_blend.c'
    marker = '#include "main/macros.h"'
    patch(src, marker, marker + '\n#include "compiler/glsl/oh_glyph_blend.h"')
    marker = '         const struct gl_renderbuffer *rb ='
    patch(src, marker, '''         if (i == 0 && num_cb == 1 && ctx->Extensions.ARB_blend_func_extended)
            oh_glyph_blend(ctx->FragmentProgram._Current, &blend->rt[i]);

''' + marker)
