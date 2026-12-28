// SPDX-License-Identifier: MIT
#include <native_window/external_window.h>
#include <native_buffer/native_buffer.h>
#include <native_image/native_image.h>
#include <dlfcn.h>
#include <poll.h>
#ifdef NATIVE_IMAGE_TEST
#include "external_test.h"
#endif

#define API(lib, fn) __typeof__(&fn) fn##_ptr = dlsym(lib, #fn); CHECK(fn##_ptr)
static int window_test(EGLDisplay d) {
    CHECK(!setenv("FL_EGL_TRACE", "1", 1));
    EGLConfig cfg;
    EGLint n;
    const EGLint attrs[] = {
        EGL_SURFACE_TYPE, EGL_WINDOW_BIT, EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8, EGL_NONE
    };
    CHECK(eglChooseConfig(d, attrs, &cfg, 1, &n) && n == 1);
    report("EGL window config ready\n");
#ifdef LOOPBACK
    void *mock = dlopen("libnative_window.so", RTLD_NOW);
    CHECK(mock);
    OHNativeWindow *(*open_slot)(void) = dlsym(mock, "loop_open");
    int (*close_slot)(void) = dlsym(mock, "loop_close");
    CHECK(open_slot && close_slot);
    OHNativeWindow *win = open_slot();
    CHECK(win);
#else
    void *i = dlopen("libnative_image.so", RTLD_NOW);
    if (!i) report("NativeImage loading failed %s\n", dlerror());
    CHECK(i);
    void *w = dlopen("libnative_window.so", RTLD_NOW);
    void *b = dlopen("libnative_buffer.so", RTLD_NOW);
    CHECK(w && b);
    API(i, OH_ConsumerSurface_Create);
    API(i, OH_ConsumerSurface_SetDefaultSize);
    API(i, OH_ConsumerSurface_SetDefaultUsage);
    API(i, OH_NativeImage_AcquireNativeWindow);
    API(i, OH_NativeImage_AcquireNativeWindowBuffer);
    API(i, OH_NativeImage_ReleaseNativeWindowBuffer);
    API(i, OH_NativeImage_Destroy);
    API(w, OH_NativeWindow_DestroyNativeWindow);
    API(w, OH_NativeWindow_NativeWindowHandleOpt);
    API(w, OH_NativeWindow_GetBufferHandleFromNative);
    API(b, OH_NativeBuffer_FromNativeWindowBuffer);
    API(b, OH_NativeBuffer_Map);
    API(b, OH_NativeBuffer_Unmap);
    OH_NativeImage *image = OH_ConsumerSurface_Create_ptr();
    CHECK(image);
    CHECK(!OH_ConsumerSurface_SetDefaultSize_ptr(image, 17, 13));
    CHECK(!OH_ConsumerSurface_SetDefaultUsage_ptr(image, NATIVEBUFFER_USAGE_CPU_READ));
    OHNativeWindow *win = OH_NativeImage_AcquireNativeWindow_ptr(image);
    CHECK(win);
    CHECK(!OH_NativeWindow_NativeWindowHandleOpt_ptr(win, SET_BUFFER_GEOMETRY, 17, 13));
    CHECK(!OH_NativeWindow_NativeWindowHandleOpt_ptr(win, SET_FORMAT, NATIVEBUFFER_PIXEL_FMT_RGBA_8888));
    CHECK(!OH_NativeWindow_NativeWindowHandleOpt_ptr(win, SET_USAGE, (uint64_t)NATIVEBUFFER_USAGE_CPU_READ));
#endif
    EGLSurface surface = eglCreateWindowSurface(d, cfg, (EGLNativeWindowType)win, NULL);
    CHECK(surface != EGL_NO_SURFACE);
    const EGLint api[] = { EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE };
    EGLContext ctx = eglCreateContext(d, cfg, EGL_NO_CONTEXT, api);
    CHECK(ctx != EGL_NO_CONTEXT && eglMakeCurrent(d, surface, surface, ctx));
    report("EGL NativeWindow current\n");
#ifdef LOOPBACK
    glClear(GL_COLOR_BUFFER_BIT);
    CHECK(!eglSwapBuffers(d, surface) && eglGetError() == EGL_BAD_SURFACE);
#endif
    for (int frame = 0; frame < 2; ++frame) {
        glDisable(GL_SCISSOR_TEST);
        glClearColor(1, 0, 0, 1);
        glClear(GL_COLOR_BUFFER_BIT);
        glEnable(GL_SCISSOR_TEST);
        glScissor(0, 0, 8 + frame, 5);
        glClearColor(0, 1, 0, 1);
        glClear(GL_COLOR_BUFFER_BIT);
        CHECK(glGetError() == GL_NO_ERROR);
#ifdef FL_EGL_SERVICE
        report("swap frame=%d\n", frame);
#endif
        CHECK(eglSwapBuffers(d, surface));
#ifdef NATIVE_IMAGE_TEST
        void *(*get_slot)(int) = dlsym(mock, "loop_slot");
        PFNEGLCREATEIMAGEKHRPROC create = (void *)eglGetProcAddress("eglCreateImageKHR");
        PFNEGLDESTROYIMAGEKHRPROC destroy = (void *)eglGetProcAddress("eglDestroyImageKHR");
        void (*bind_image)(GLenum, void *) = (void *)eglGetProcAddress("glEGLImageTargetTexture2DOES");
        CHECK(get_slot && create && destroy && bind_image);
        const EGLint keep[] = {EGL_IMAGE_PRESERVED_KHR, EGL_TRUE, EGL_NONE};
        EGLImageKHR img = create(d, EGL_NO_CONTEXT, 0x34e1, get_slot(0), keep);
        CHECK(img != EGL_NO_IMAGE_KHR);
        CHECK(create(d, EGL_NO_CONTEXT, 0x34e1, get_slot(1), keep) == EGL_NO_IMAGE_KHR);
        CHECK(eglGetError() == EGL_BAD_PARAMETER);
        get_slot(0);
        GLuint tex[2], fbo;
        glGenTextures(2, tex);
        glBindTexture(0x8d65, tex[0]); // GL_TEXTURE_EXTERNAL_OES as used by RS
        bind_image(0x8d65, img);
        CHECK(glGetError() == GL_NO_ERROR);
        glBindTexture(GL_TEXTURE_2D, tex[1]);
        bind_image(GL_TEXTURE_2D, img);
        CHECK(glGetError() == GL_NO_ERROR && destroy(d, img));
        glGenFramebuffers(1, &fbo);
        glBindFramebuffer(GL_FRAMEBUFFER, fbo);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex[1], 0);
        CHECK(glCheckFramebufferStatus(GL_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE);
        unsigned char pixels[13][17][4];
        glReadPixels(0, 0, 17, 13, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
        CHECK(glGetError() == GL_NO_ERROR);
        for (int y=0; y<13; ++y) for (int x=0; x<17; ++x) {
            int green = x < 8 + frame && y >= 8;
            unsigned char *v = pixels[y][x];
            CHECK(v[0] == 255*!green && v[1] == 255*green && !v[2] && v[3] == 255);
        }
        glBindFramebuffer(GL_FRAMEBUFFER, 0);
        glDeleteFramebuffers(1, &fbo);
        CHECK(!check_external(d, mock, frame));
        glDeleteTextures(2, tex);
        report("PASS native image frame=%d pixels=221\n", frame);
#endif
#ifndef LOOPBACK
#ifdef FL_EGL_SERVICE
        report("submitted frame=%d\n", frame);
#endif
        OHNativeWindowBuffer *slot = NULL;
        int fence = -1;
        int acquire = OH_NativeImage_AcquireNativeWindowBuffer_ptr(image, &slot, &fence);
        if (acquire) report("acquire failed rc=%d\n", acquire);
        CHECK(!acquire && slot);
        if (fence >= 0) {
            struct pollfd pfd = { .fd = fence, .events = POLLIN };
            int rc = poll(&pfd, 1, 3000);
            close(fence);
            CHECK(rc == 1 && pfd.revents == POLLIN);
        }
        BufferHandle *h = OH_NativeWindow_GetBufferHandleFromNative_ptr(slot);
#ifdef FL_EGL_SERVICE
        if (h) report("acquired frame=%d width=%d height=%d stride=%d size=%d format=%d\n",
                      frame, h->width, h->height, h->stride, h->size, h->format);
#endif
        CHECK(h && h->width == 17 && h->height == 13 && h->stride >= 68 &&
              h->size >= 13LL * h->stride && h->format == NATIVEBUFFER_PIXEL_FMT_RGBA_8888);
        OH_NativeBuffer *buf = NULL;
        void *addr = NULL;
        CHECK(!OH_NativeBuffer_FromNativeWindowBuffer_ptr(slot, &buf) && buf);
        CHECK(!OH_NativeBuffer_Map_ptr(buf, &addr) && addr);
        int valid = 1;
        for (int y = 0; y < 13; ++y)
            for (int x = 0; x < 17; ++x) {
                unsigned char *p = (unsigned char *)addr + h->stride*y + x*4;
                int green = x < 8 + frame && y >= 8;
                valid &= p[0] == (green ? 0 : 255) && p[1] == (green ? 255 : 0) && !p[2] && p[3] == 255;
            }
        CHECK(!OH_NativeBuffer_Unmap_ptr(buf));
        CHECK(!OH_NativeImage_ReleaseNativeWindowBuffer_ptr(image, slot, -1));
        CHECK(valid);
#ifdef FL_EGL_SERVICE
        report("verified frame=%d pixels=221\n", frame);
#endif
#endif
    }
    CHECK(eglMakeCurrent(d, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT));
    CHECK(eglDestroyContext(d, ctx) && eglDestroySurface(d, surface));
#ifdef LOOPBACK
    CHECK(close_slot());
    report("PASS loopback two frames 442 pixels RGBA BGRA and invalid stride rejection\n");
#else
    OH_NativeWindow_DestroyNativeWindow_ptr(win);
    OH_NativeImage_Destroy_ptr(&image);
    report("PASS NativeWindow two frames 442 RGBA pixels\n");
#endif
    return 0;
}
