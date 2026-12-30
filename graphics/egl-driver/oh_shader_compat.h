// SPDX-License-Identifier: MIT
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

static inline bool
oh_dual_text_digest(const uint8_t hash[32])
{
   static const uint8_t dual[] = {
      0xff,0xeb,0x2e,0x57,0xfe,0x88,0x17,0xd2,0x41,0x2f,0xa3,0x0d,0x9c,0xbb,0x8b,0x70,
      0xd0,0xee,0xe6,0x7f,0x1c,0xf3,0x09,0x93,0xc9,0x19,0x64,0xaf,0x88,0x7c,0x4f,0x9c};
   return !memcmp(hash, dual, sizeof dual);
}

// HiShell's text renderer requests ESSL 320 even for its GLES2_RENDERER
// branch. These three programs only use ESSL 300 operations, plus indexed
// outputs in the optional dual-source path. Match whole Mesa source digests,
// never a shader name, an application identifier, or a common prefix alone.
static inline bool
oh_text_shader(const char *src, const uint8_t hash[32], bool frag,
               bool dual_supported, char *out, size_t capacity)
{
   static const uint8_t vertex[] = {
      0x64,0x39,0x77,0x3c,0xc0,0x42,0xf4,0x9c,0x32,0x04,0x52,0x66,0x2b,0x57,0x43,0xa5,
      0x85,0x57,0x7d,0xcb,0x8d,0xb8,0x05,0xbb,0x58,0x8a,0x98,0x9f,0xc7,0x93,0x9f,0x2c};
   static const uint8_t single[] = {
      0x6b,0x0d,0x9f,0x02,0xd0,0x58,0xe9,0x2e,0x90,0x70,0x6b,0x03,0xb9,0x07,0xbe,0x39,
      0x57,0xb8,0x8c,0xb4,0x50,0x8c,0xd6,0x5e,0xda,0x3c,0x6a,0xfd,0x39,0x44,0x3e,0x0f};
   bool indexed = frag && dual_supported && oh_dual_text_digest(hash);
   if (!indexed && memcmp(hash, frag ? single : vertex, sizeof vertex))
      return false;
   if (strlen(src) != (indexed ? 1814u : frag ? 1322u : 1268u))
      return false;
   static const struct { const char *before, *after; } edits[] = {
      {"#version 320 es", "#version 300 es"},
      {"#define texture texture2D", ""},
      {"varying ", "in "}, {"varying ", "in "}, {"varying ", "in "}, {"varying ", "in "},
      {"#define FRAG_COLOR gl_FragColor", "layout(location=0,index=0) out mediump vec4 FRAG_COLOR;"},
      {"#define ALPHA_MASK gl_SecondaryFragColorEXT",
       "layout(location=0,index=1) out mediump vec4 ALPHA_MASK;"},
   };
   size_t count = indexed ? sizeof edits / sizeof edits[0] : 1;
   for (size_t i = 0; i < count; ++i) {
      const char *start = strstr(src, edits[i].before);
      if (!start) return false;
      size_t left = start-src, n = strlen(edits[i].after);
      if (left+n > capacity) return false;
      memcpy(out, src, left);
      memcpy(out+left, edits[i].after, n);
      capacity -= left+n;
      out += left+n;
      src = start + strlen(edits[i].before);
   }
   size_t tail = strlen(src)+2;
   if (tail > capacity) return false;
   memcpy(out, src, tail-1);
   out[tail-1] = 0;
   return true;
}
