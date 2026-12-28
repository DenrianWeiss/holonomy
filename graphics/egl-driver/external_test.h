// SPDX-License-Identifier: MIT
// Exercise the consumer path used by RSEglImageManager, with the same EGLImage
// sibling reused across producer writes. No new texture bind on the second draw.
static int check_scene_replay(EGLDisplay d, void *mock, GLuint video_program, GLuint vertex) {
    void *(*video)(int, int) = dlsym(mock, "loop_video");
    void (*paint)(int) = dlsym(mock, "loop_video_paint");
    PFNEGLCREATEIMAGEKHRPROC create = (void *)eglGetProcAddress("eglCreateImageKHR");
    PFNEGLDESTROYIMAGEKHRPROC destroy = (void *)eglGetProcAddress("eglDestroyImageKHR");
    void (*bind_image)(GLenum, void *) = (void *)eglGetProcAddress("glEGLImageTargetTexture2DOES");
    CHECK(video && paint && create && destroy && bind_image);

    GLuint textures[3], fbo;
    glGenTextures(3, textures);
    glBindTexture(0x8d65, textures[0]);
    EGLImageKHR image = create(d, EGL_NO_CONTEXT, 0x34e1, video(0, 5), NULL);
    CHECK(image != EGL_NO_IMAGE_KHR);
    bind_image(0x8d65, image);
    CHECK(glGetError() == GL_NO_ERROR && destroy(d, image));
    paint(0);

    glBindTexture(GL_TEXTURE_2D, textures[1]);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, 17, 13, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glGenFramebuffers(1, &fbo);
    glBindFramebuffer(GL_FRAMEBUFFER, fbo);
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, textures[1], 0);
    CHECK(glCheckFramebufferStatus(GL_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE);

    glBindTexture(GL_TEXTURE_2D, textures[2]);
    const unsigned char transparent[] = {0, 0, 0, 0};
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, 1, 1, 0, GL_RGBA, GL_UNSIGNED_BYTE, transparent);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    static const char *fs = "precision mediump float; uniform sampler2D s;"
        "void main(){ gl_FragColor=texture2D(s, gl_FragCoord.xy/vec2(17.,13.)); }";
    GLuint fragment = glCreateShader(GL_FRAGMENT_SHADER), rgba = glCreateProgram();
    glShaderSource(fragment, 1, &fs, NULL);
    glCompileShader(fragment);
    glAttachShader(rgba, vertex);
    glAttachShader(rgba, fragment);
    glBindAttribLocation(rgba, 0, "p");
    glLinkProgram(rgba);
    GLint linked = 0;
    glGetProgramiv(rgba, GL_LINK_STATUS, &linked);
    CHECK(linked);
    glUseProgram(rgba);
    glUniform1i(glGetUniformLocation(rgba, "s"), 0);

    glClearColor(0, 0, 0, 1);
    glClear(GL_COLOR_BUFFER_BIT);
    glEnable(GL_BLEND);
    glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
    glEnable(GL_SCISSOR_TEST);
    glScissor(3, 2, 8, 8);
    glDrawArrays(GL_TRIANGLES, 0, 3);
    glDisable(GL_SCISSOR_TEST);
    glBindFramebuffer(GL_FRAMEBUFFER, 0);
    for (int pass = 0; pass < 4; ++pass) {
        glClear(GL_COLOR_BUFFER_BIT);
        glUseProgram(video_program);
        glDrawArrays(GL_TRIANGLES, 0, 3);
        if (pass == 2)
            glClear(GL_COLOR_BUFFER_BIT);
        if (pass != 3) {
            glUseProgram(rgba);
            glBindTexture(GL_TEXTURE_2D, textures[pass == 1 ? 1 : 2]);
            if (pass != 1) {
                glEnable(GL_SCISSOR_TEST);
                glScissor(3, 2, 8, 8);
            }
            glDrawArrays(GL_TRIANGLES, 0, 3);
            glDisable(GL_SCISSOR_TEST);
        }
        unsigned char pixels[13][17][4];
        glReadPixels(0, 0, 17, 13, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
        CHECK(glGetError() == GL_NO_ERROR);
        for (int y = 0; y < 13; ++y) for (int x = 0; x < 17; ++x) {
            unsigned char *v = pixels[y][x];
            CHECK((pass == 0 || pass == 3 ? v[0] >= 248 : v[0] == 0) &&
                  v[1] <= 7 && v[2] <= 7 && v[3] == 255);
        }
        report("PASS scene composition %s pixels=221\n",
               ((const char *[]){"transparent-icon", "opaque-cache", "direct-clear", "node-removed"})[pass]);
    }
    glDisable(GL_BLEND);
    glDeleteFramebuffers(1, &fbo);
    glDeleteTextures(3, textures);
    glUseProgram(video_program);
    glDeleteProgram(rgba);
    glDeleteShader(fragment);
    video(-1, 0);
    return 0;
}

static int check_external(EGLDisplay d, void *mock, int frame) {
    void (*repaint)(void) = dlsym(mock, "loop_repaint");
    CHECK(repaint);
    static const char *vs = "attribute vec2 p; void main() { gl_Position=vec4(p,0.,1.); }";
    static const char *fs =
        "#extension GL_OES_EGL_image_external : require\n"
        "precision mediump float; uniform samplerExternalOES s;"
        "void main(){ gl_FragColor=texture2D(s,gl_FragCoord.xy/vec2(17.,13.)); }";
    GLuint v = glCreateShader(GL_VERTEX_SHADER), f = glCreateShader(GL_FRAGMENT_SHADER);
    glShaderSource(v, 1, &vs, NULL);
    glShaderSource(f, 1, &fs, NULL);
    glCompileShader(v);
    glCompileShader(f);
    GLuint program = glCreateProgram();
    glAttachShader(program, v);
    glAttachShader(program, f);
    glBindAttribLocation(program, 0, "p");
    glLinkProgram(program);
    GLint linked = 0;
    glGetProgramiv(program, GL_LINK_STATUS, &linked);
    CHECK(linked);
    glUseProgram(program);
    glUniform1i(glGetUniformLocation(program, "s"), 0);
    const float triangle[] = {-1,-1, 3,-1, -1,3};
    GLuint vbo;
    glGenBuffers(1, &vbo);
    glBindBuffer(GL_ARRAY_BUFFER, vbo);
    glBufferData(GL_ARRAY_BUFFER, sizeof triangle, triangle, GL_STATIC_DRAW);
    glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, 0, NULL);
    glEnableVertexAttribArray(0);
    glDisable(GL_SCISSOR_TEST);
    glViewport(0, 0, 17, 13);
    for (int pass=0; pass<2; ++pass) {
        if (pass) repaint();
        glDrawArrays(GL_TRIANGLES, 0, 3);
        glFinish();
        unsigned char pixels[13][17][4];
        glReadPixels(0, 0, 17, 13, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
        CHECK(glGetError() == GL_NO_ERROR);
        for (int y=0; y<13; ++y) for (int x=0; x<17; ++x) {
            int green = x < 8 + frame && y >= 8;
            unsigned char *v = pixels[y][x];
            int valid = pass ? !v[0] && !v[1] && v[2]==255 :
                v[0]==255*!green && v[1]==255*green && !v[2];
            CHECK(valid && v[3]==255);
        }
        report("PASS external frame=%d pass=%d pixels=221\n", frame, pass);
    }
    if (!frame)
        CHECK(!check_scene_replay(d, mock, program, v));
    if (!frame) {
        void *(*video)(int, int) = dlsym(mock, "loop_video");
        void (*paint)(int) = dlsym(mock, "loop_video_paint");
        PFNEGLCREATEIMAGEKHRPROC create = (void *)eglGetProcAddress("eglCreateImageKHR");
        PFNEGLDESTROYIMAGEKHRPROC destroy = (void *)eglGetProcAddress("eglDestroyImageKHR");
        void (*bind_image)(GLenum, void *) = (void *)eglGetProcAddress("glEGLImageTargetTexture2DOES");
        CHECK(video && paint && create && destroy && bind_image);
        CHECK(create(d, EGL_NO_CONTEXT, 0x34e1, video(0, 1), NULL) == EGL_NO_IMAGE_KHR);
        CHECK(eglGetError() == EGL_BAD_PARAMETER);
        const struct { int layout, mode; } video_cases[] = {
            {0, 0}, {1, 0}, {2, 2}, {3, 0}, {0, 5}, {0, 3}, {0, 4},
        };
        for (unsigned i = 0; i < sizeof video_cases / sizeof *video_cases; ++i) {
            int layout = video_cases[i].layout;
            int mode = video_cases[i].mode;
            GLuint texture;
            glGenTextures(1, &texture);
            glBindTexture(0x8d65, texture);
            EGLImageKHR image = create(d, EGL_NO_CONTEXT, 0x34e1,
                                       video(layout, mode), NULL);
            CHECK(image != EGL_NO_IMAGE_KHR);
            bind_image(0x8d65, image);
            CHECK(glGetError() == GL_NO_ERROR && destroy(d, image));
            glEnable(GL_SCISSOR_TEST);
            for (int pass = 0; pass < 2; ++pass) {
                glScissor(pass ? 8 : 0, 0, pass ? 9 : 8, 13);
                paint(pass);
                glDrawArrays(GL_TRIANGLES, 0, 3);
            }
            glDisable(GL_SCISSOR_TEST);
            unsigned char pixels[13][17][4];
            glReadPixels(0, 0, 17, 13, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
            CHECK(glGetError() == GL_NO_ERROR);
            for (int y = 0; y < 13; ++y) for (int x = 0; x < 17; ++x) {
                int pass = x >= 8;
                unsigned char *v = pixels[y][x];
                if (!(v[pass ? 2 : 0] >= 248 && v[1] <= 7 && v[pass ? 0 : 2] <= 7 && v[3] == 255)) {
                    report("YCbCr layout=%d pass=%d xy=%d,%d rgba=%u,%u,%u,%u\n",
                           layout, pass, x, y, v[0], v[1], v[2], v[3]);
                    CHECK(0);
                }
            }
            report("PASS external YUV layout=%d mode=%d reused pixels=221\n", layout, mode);
            glDeleteTextures(1, &texture);
        }
        CHECK(create(d, EGL_NO_CONTEXT, 0x34e1, video(0, 6), NULL) == EGL_NO_IMAGE_KHR);
        CHECK(eglGetError() == EGL_BAD_PARAMETER);
        video(-1, 0);
    }
    glDisableVertexAttribArray(0);
    glDeleteBuffers(1, &vbo);
    glUseProgram(0);
    glDeleteProgram(program);
    glDeleteShader(v);
    glDeleteShader(f);
    return 0;
}
