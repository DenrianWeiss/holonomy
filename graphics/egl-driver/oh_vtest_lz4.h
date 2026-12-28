// SPDX-License-Identifier: MIT
#pragma once
#include <dlfcn.h>
#include <pthread.h>

typedef int (*fl_lz4_op)(const char *, char *, int, int);
static fl_lz4_op fl_compress, fl_decompress;
static pthread_once_t fl_codec_once = PTHREAD_ONCE_INIT;

static void fl_load_codec(void)
{
#ifdef __APPLE__
   void *lib = dlopen("/opt/homebrew/opt/lz4/lib/liblz4.dylib", RTLD_NOW | RTLD_LOCAL);
#else
   void *lib = dlopen("liblz4_shared.z.so", RTLD_NOW | RTLD_LOCAL);
   if (!lib)
      lib = dlopen("/system/lib64/platformsdk/liblz4_shared.z.so", RTLD_NOW | RTLD_LOCAL);
#endif
   if (lib) {
      fl_compress = (fl_lz4_op)dlsym(lib, "LZ4_compress_default");
      fl_decompress = (fl_lz4_op)dlsym(lib, "LZ4_decompress_safe");
      if (!fl_compress || !fl_decompress) {
         fl_compress = fl_decompress = NULL;
         dlclose(lib);
      }
   }
}
