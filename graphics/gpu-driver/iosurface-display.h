// SPDX-License-Identifier: MIT
#pragma once
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurface.h>
#include <epoxy/gl.h>
#include <epoxy/egl.h>

// One display slot. Caller retains the IOSurface until its consumer releases
// the slot. Use a dedicated context sharing the producer's texture objects.
struct fl_ioslot {
    EGLDisplay display;
    EGLSurface draw;
    IOSurfaceRef pixels;
    EGLint width, height;
};
static void fl_ioslot_close(struct fl_ioslot *s) {
    if (s->draw) eglDestroySurface(s->display, s->draw);
    if (s->pixels) CFRelease(s->pixels);
    *s = (struct fl_ioslot){0};
}
static bool fl_ioslot_open(struct fl_ioslot *s, EGLDisplay d, EGLConfig cfg, int w, int h) {
    if (w <= 0 || h <= 0 || !epoxy_has_egl_extension(d, "EGL_ANGLE_iosurface_client_buffer"))
        return false;
    NSDictionary *attrs = @{
        (id)kIOSurfaceWidth: @(w), (id)kIOSurfaceHeight: @(h),
        (id)kIOSurfaceBytesPerElement: @4, (id)kIOSurfacePixelFormat: @((uint32_t)'BGRA')
    };
    IOSurfaceRef pixels = IOSurfaceCreate((CFDictionaryRef)attrs);
    if (!pixels) return false;
    EGLint options[] = {EGL_WIDTH,w, EGL_HEIGHT,h, EGL_IOSURFACE_PLANE_ANGLE,0,
        EGL_TEXTURE_TARGET,EGL_TEXTURE_2D, EGL_TEXTURE_FORMAT,EGL_TEXTURE_RGBA,
        EGL_TEXTURE_INTERNAL_FORMAT_ANGLE,GL_BGRA_EXT, EGL_TEXTURE_TYPE_ANGLE,GL_UNSIGNED_BYTE,
        EGL_NONE};
    EGLSurface draw = eglCreatePbufferFromClientBuffer(d, EGL_IOSURFACE_ANGLE,
                                                       pixels, cfg, options);
    if (!draw) {
        CFRelease(pixels);
        return false;
    }
    *s = (struct fl_ioslot){d,draw,pixels,w,h};
    return true;
}
// Linear RGBA8 only. Fence before switching contexts and finish the copy
// before allowing reuse of either texture. Never issue a pixel transfer GET.
static bool fl_ioslot_present(struct fl_ioslot *s, EGLContext consumer, GLuint source,
                              bool flip_y) {
    EGLDisplay d = eglGetCurrentDisplay();
    EGLContext old = eglGetCurrentContext();
    EGLSurface read = eglGetCurrentSurface(EGL_READ), draw = eglGetCurrentSurface(EGL_DRAW);
    if (!old || d != s->display || !consumer || old == consumer || !glIsTexture(source))
        return false;
    GLsync ready = glFenceSync(GL_SYNC_GPU_COMMANDS_COMPLETE, 0);
    if (!ready) return false;
    glFlush();
    if (!eglMakeCurrent(d, s->draw, s->draw, consumer)) {
        glDeleteSync(ready);
        return false;
    }
    glWaitSync(ready, 0, GL_TIMEOUT_IGNORED);
    glDeleteSync(ready);
    GLuint fb = 0;
    glGenFramebuffers(1, &fb);
    glBindFramebuffer(GL_READ_FRAMEBUFFER, fb);
    glFramebufferTexture2D(GL_READ_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, source, 0);
    bool ok = fb && glCheckFramebufferStatus(GL_READ_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE;
    if (ok) {
        glBindFramebuffer(GL_DRAW_FRAMEBUFFER, 0);
        glDisable(GL_SCISSOR_TEST);
        glBlitFramebuffer(0,0,s->width,s->height,0,flip_y?s->height:0,
                          s->width,flip_y?0:s->height,GL_COLOR_BUFFER_BIT,GL_NEAREST);
        glFinish();
    }
    glDeleteFramebuffers(1, &fb);
    GLenum err = glGetError();
    return eglMakeCurrent(d, draw, read, old) && ok && err == GL_NO_ERROR;
}
