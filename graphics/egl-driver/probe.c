// SPDX-License-Identifier: MIT
// Exercise the driver directly, in its own process without the OHOS GL wrapper.
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl3.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

static void report(const char *format, ...) {
    char msg[512];
    int prefix = 0;
#ifdef FL_EGL_SERVICE
#ifdef LOOPBACK
#error A commercial init service must never include loopback
#endif
    prefix = snprintf(msg, sizeof msg, "FL_EGL_REAL pid=%d ", (int)getpid());
    if (prefix <= 0 || (size_t)prefix >= sizeof msg) return;
#endif
    va_list args;
    va_start(args, format);
    int len = vsnprintf(msg + prefix, sizeof msg - prefix, format, args);
    va_end(args);
    if (len <= 0 || (size_t)len >= sizeof msg - prefix) return;
    len += prefix;
    int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        (void)write(fd, msg, len);
        close(fd);
    } else {
        (void)write(STDERR_FILENO, msg, len);
    }
}

#define CHECK(c) do { if (!(c)) { report("EGL probe failed %s line %d, EGL 0x%x\n", #c, __LINE__, eglGetError()); return 1; } } while (0)
#ifdef WINDOW_TEST
#include "window_test.h"
#endif
int main(void) {
#ifdef FL_EGL_SERVICE
    if (getpid() <= 1 || getuid() != 2000 || geteuid() != 2000) {
        report("unexpected probe identity uid=%d euid=%d\n", (int)getuid(), (int)geteuid());
        return 1;
    }
#endif
    report("EGL probe starting\n");
#ifdef FL_VIRGL_PROBE
    const char *request = getenv("GALLIUM_DRIVER");
    if (!request || !*request) request = "softpipe";
    CHECK(!strcmp(request, "softpipe") || !strcmp(request, "virpipe") ||
          !strcmp(request, "virtio_gpu"));
#else
    const char *request = "softpipe";
    CHECK(setenv("LIBGL_ALWAYS_SOFTWARE", "1", 1) == 0);
    CHECK(setenv("GALLIUM_DRIVER", "softpipe", 1) == 0);
#endif
    EGLDisplay d = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    EGLint major, minor;
    CHECK(d != EGL_NO_DISPLAY && eglInitialize(d, &major, &minor));
    CHECK(eglBindAPI(EGL_OPENGL_ES_API));
    const EGLint attrs[] = {
        EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT,
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8, EGL_NONE
    };
    EGLConfig cfg;
    EGLint n;
    CHECK(eglChooseConfig(d, attrs, &cfg, 1, &n) && n == 1);
    const EGLint dims[] = { EGL_WIDTH, 16, EGL_HEIGHT, 16, EGL_NONE };
    EGLSurface fb = eglCreatePbufferSurface(d, cfg, dims);
    CHECK(fb != EGL_NO_SURFACE);
    const EGLint api[] = { EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE };
    EGLContext ctx = eglCreateContext(d, cfg, EGL_NO_CONTEXT, api);
    CHECK(ctx != EGL_NO_CONTEXT && eglMakeCurrent(d, fb, fb, ctx));
    const char *renderer = (const char *)glGetString(GL_RENDERER);
    CHECK(renderer && *renderer);
    report("driver request=%s renderer=%s\n", request, renderer);
    CHECK((strstr(renderer, "softpipe") != NULL) == !strcmp(request, "softpipe"));
    GLint version = 0;
    glGetIntegerv(GL_MAJOR_VERSION, &version);
    CHECK(version >= 3);
    report("EGL_DEFAULT_DISPLAY GLES %d %s\n", version, request);
    glClearColor(1, 0, 0, 1);
    glClear(GL_COLOR_BUFFER_BIT);
    glEnable(GL_SCISSOR_TEST);
    glScissor(0, 0, 8, 16);
    glClearColor(0, 1, 0, 1);
    glClear(GL_COLOR_BUFFER_BIT);
    unsigned char pixels[16][16][4] = {0};
    glReadPixels(0, 0, 16, 16, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
    CHECK(glGetError() == GL_NO_ERROR);
    for (int y = 0; y < 16; ++y)
        for (int x = 0; x < 16; ++x) {
            unsigned char *p = pixels[y][x];
            CHECK(p[0] == (x < 8 ? 0 : 255) && p[1] == (x < 8 ? 255 : 0) && p[2] == 0 && p[3] == 255);
        }
    CHECK(eglMakeCurrent(d, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT));
    CHECK(eglDestroyContext(d, ctx) && eglDestroySurface(d, fb));
#ifdef WINDOW_TEST
    CHECK(!window_test(d));
#endif
    CHECK(eglTerminate(d));
    report("PASS EGL %d.%d %s 256 RGBA pixels\n", major, minor, request);
    return 0;
}
