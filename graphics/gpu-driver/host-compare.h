// SPDX-License-Identifier: MIT
// Private GLES state for a serialized Metal vtest connection.
#include <epoxy/gl.h>
#include <epoxy/egl.h>

struct fl_compare {
   EGLDisplay display;
   EGLContext context;
   GLuint fb, tex[3], program;
   unsigned format, flags;
   unsigned x, y, w, h;
   bool valid, disabled;
};

static GLuint fl_shader(GLenum type, const char *source)
{
   GLuint shader = glCreateShader(type);
   glShaderSource(shader, 1, &source, NULL);
   glCompileShader(shader);
   return shader;
}

static bool fl_setup(struct fl_compare *p)
{
   GLuint vs = fl_shader(GL_VERTEX_SHADER,
      "#version 300 es\n"
      "void main(){vec2 v=vec2((gl_VertexID<<1)&2,gl_VertexID&2);"
      "gl_Position=vec4(v*2.-1.,0.,1.);}");
   GLuint fs = fl_shader(GL_FRAGMENT_SHADER,
      "#version 300 es\nprecision highp float; precision highp int;"
      "uniform highp sampler2D a,b;out vec4 mask;"
      "void main(){ivec2 pos=ivec2(gl_FragCoord.xy)*8;"
      "mask=vec4(0.);"
      "for(int j=0;j<8;j++)for(int i=0;i<8;i++){ivec2 q=pos+ivec2(i,j);"
      "if(any(notEqual(texelFetch(a,q,0),texelFetch(b,q,0)))){mask=vec4(1.);return;}}}");
   p->program = glCreateProgram();
   glAttachShader(p->program, vs);
   glAttachShader(p->program, fs);
   glLinkProgram(p->program);
   glDeleteShader(vs);
   glDeleteShader(fs);
   GLint ok = 0;
   glGetProgramiv(p->program, GL_LINK_STATUS, &ok);
   if (!ok)
      return false;
   glUseProgram(p->program);
   glUniform1i(glGetUniformLocation(p->program, "a"), 0);
   glUniform1i(glGetUniformLocation(p->program, "b"), 1);
   glDisable(GL_DITHER);
   glGenFramebuffers(1, &p->fb);
   glGenTextures(3, p->tex);
   for (unsigned i = 0; i < 3; i++) {
      glBindTexture(GL_TEXTURE_2D, p->tex[i]);
      glTexStorage2D(GL_TEXTURE_2D, 1, GL_RGBA8, i == 2 ? 240 : 1920, i == 2 ? 135 : 1080);
      glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
      glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
   }
   return glGetError() == GL_NO_ERROR;
}

static bool fl_attach(GLuint id)
{
   glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, id, 0);
   return glCheckFramebufferStatus(GL_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE;
}

static void fl_compare_close(struct fl_compare *p)
{
   if (!p->context)
      return;
   EGLContext old = eglGetCurrentContext();
   EGLSurface draw = eglGetCurrentSurface(EGL_DRAW), read = eglGetCurrentSurface(EGL_READ);
   if (eglMakeCurrent(p->display, EGL_NO_SURFACE, EGL_NO_SURFACE, p->context)) {
      glDeleteFramebuffers(1, &p->fb);
      glDeleteTextures(3, p->tex);
      glUseProgram(0);
      glDeleteProgram(p->program);
      eglMakeCurrent(p->display, draw, read, old);
   }
   eglDestroyContext(p->display, p->context);
   memset(p, 0, sizeof(*p));
}

// Snapshot via a framebuffer, not a sampled client texture. Sampler state,
// swizzle, and texture completeness must not affect pixel equality.
static int fl_compare_frame(struct fl_compare *p, struct virgl_renderer_resource_info *r)
{
   EGLDisplay d = eglGetCurrentDisplay();
   EGLContext old = eglGetCurrentContext();
   EGLSurface draw = eglGetCurrentSurface(EGL_DRAW), read = eglGetCurrentSurface(EGL_READ);
   if (!d || !old || (p->context && p->display != d))
      return -1;
   if (!p->context) {
      EGLint id, n;
      EGLConfig cfg;
      if (!eglQueryContext(d, old, EGL_CONFIG_ID, &id))
         return -1;
      const EGLint match[] = { EGL_CONFIG_ID, id, EGL_NONE };
      const EGLint attrs[] = { EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE };
      if (!eglChooseConfig(d, match, &cfg, 1, &n) || !n)
         return -1;
      p->display = d;
      p->context = eglCreateContext(d, cfg, old, attrs);
      if (!p->context)
         return -1;
   }
   GLsync fence = glFenceSync(GL_SYNC_GPU_COMMANDS_COMPLETE, 0);
   glFlush();
   if (!fence)
      return -1;
   if (!eglMakeCurrent(d, EGL_NO_SURFACE, EGL_NO_SURFACE, p->context)) {
      glDeleteSync(fence);
      return -1;
   }
   glWaitSync(fence, 0, GL_TIMEOUT_IGNORED);
   glDeleteSync(fence);
   int result = -1;
   if (!p->program && !fl_setup(p))
      goto done;
   glBindFramebuffer(GL_FRAMEBUFFER, p->fb);
   if (!fl_attach(r->tex_id))
      goto done;
   glActiveTexture(GL_TEXTURE0);
   glBindTexture(GL_TEXTURE_2D, p->tex[0]);
   glCopyTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 0, 0, 1920, 1080);
   if (!fl_attach(p->tex[2]))
      goto done;
   if (p->valid && r->virgl_format == p->format && r->flags == p->flags) {
      glActiveTexture(GL_TEXTURE1);
      glBindTexture(GL_TEXTURE_2D, p->tex[1]);
      glViewport(0, 0, 240, 135);
      glClearColor(1, 1, 1, 1);
      glClear(GL_COLOR_BUFFER_BIT);
      glDrawArrays(GL_TRIANGLES, 0, 3);
      uint32_t mask[240 * 135];
      memset(mask, 0xff, sizeof(mask));
      glReadPixels(0, 0, 240, 135, GL_RGBA, GL_UNSIGNED_BYTE, mask);
      unsigned left = 240, top = 135, right = 0, bottom = 0;
      for (unsigned y = 0; y < 135; y++) {
         for (unsigned x = 0; x < 240; x++) {
            if (!mask[y * 240 + x])
               continue;
            if (x < left) left = x;
            if (y < top) top = y;
            if (x >= right) right = x + 1;
            bottom = y + 1;
         }
      }
      result = right ? 0 : 1;
      if (right && (right - left) * (bottom - top) < 240 * 135 / 2) {
         p->x = left * 8;
         p->y = (r->flags & VIRGL_RESOURCE_Y_0_TOP) ? 1080 - bottom * 8 : top * 8;
         p->w = (right - left) * 8;
         p->h = (bottom - top) * 8;
         result = 2;
      }
   } else {
      glFinish();
      result = 0;
   }
   GLuint tmp = p->tex[0];
   p->tex[0] = p->tex[1];
   p->tex[1] = tmp;
   p->format = r->virgl_format;
   p->flags = r->flags;
done:
   glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, 0, 0);
   if (glGetError() != GL_NO_ERROR)
      result = -1;
   if (!eglMakeCurrent(d, draw, read, old))
      return -2;
   return result;
}
