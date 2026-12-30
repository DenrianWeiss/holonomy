// SPDX-License-Identifier: MIT
#pragma once
#include "oh_shader_compat.h"

// This ESSL program puts the foreground color in output 0 and coverage
// in output 1. Its client selects SRC_COLOR instead of SRC1_COLOR for
// the glyph pass. Never change the background (ONE, ZERO) pass, normal
// SRC_COLOR users, or the multi-pass shader used without dual outputs.
static inline bool
oh_dual_glyph_program(const struct gl_program *fp)
{
   if (!fp || fp->info.stage != MESA_SHADER_FRAGMENT ||
       !fp->info.fs.color_is_dual_source || !fp->shader_program)
      return false;
   const struct gl_shader_program *p = fp->shader_program;
   // A cache hit skips the GLSL parser, so the attached shader's IsES
   // stays unset. Mesa serializes IsES on the linked program itself.
   if (!p->IsES || p->NumShaders != 2)
      return false;
   for (unsigned i = 0; i < p->NumShaders; ++i) {
      const struct gl_shader *sh = p->Shaders[i];
      if (sh->Stage == MESA_SHADER_FRAGMENT)
         return oh_dual_text_digest(sh->source_blake3);
   }
   return false;
}

static inline bool
oh_glyph_blend(const struct gl_program *fp, struct pipe_rt_blend_state *rt)
{
   if (!rt->blend_enable || rt->rgb_func != PIPE_BLEND_ADD ||
       rt->alpha_func != PIPE_BLEND_ADD ||
       rt->rgb_src_factor != PIPE_BLENDFACTOR_SRC_COLOR ||
       rt->rgb_dst_factor != PIPE_BLENDFACTOR_INV_SRC_COLOR ||
       rt->alpha_src_factor != PIPE_BLENDFACTOR_SRC_COLOR ||
       rt->alpha_dst_factor != PIPE_BLENDFACTOR_INV_SRC_COLOR ||
       !oh_dual_glyph_program(fp))
      return false;
   rt->rgb_src_factor = PIPE_BLENDFACTOR_SRC1_COLOR;
   rt->rgb_dst_factor = PIPE_BLENDFACTOR_INV_SRC1_COLOR;
   rt->alpha_src_factor = PIPE_BLENDFACTOR_SRC1_ALPHA;
   rt->alpha_dst_factor = PIPE_BLENDFACTOR_INV_SRC1_ALPHA;
   return true;
}
