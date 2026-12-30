// SPDX-License-Identifier: MIT
#include "iosurface-display.h"
#import <AppKit/AppKit.h>
#import <QuartzCore/QuartzCore.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/un.h>
#include <pthread.h>
#include <unistd.h>
#include <time.h>
#include "vtest_server.h"

void fl_io_destroy(void *);
int fl_io_submit(void **, unsigned, int, uint64_t, uint32_t *);
int fl_io_read(void *, unsigned, unsigned, unsigned char *);
int fl_io_main(int, char **);

// A vtest client owns the EGL objects. The independent scanout/VMO stream
// never calls EGL or blocks the producer on a socket. Six BufferQueue slots,
// plus spare surfaces for the compositor and concurrent page requests.
enum { IO_KEYS = 6, IO_POOL = IO_KEYS + 4 };
struct fl_io_display {
    struct fl_ioslot legacy;
    struct fl_ioslot pool[IO_POOL];
    EGLContext consumer;
    EGLDisplay display;
    EGLConfig config;
};
struct fl_record {
    uint64_t key, age;
    uint32_t token;
    struct fl_io_display *client;
    IOSurfaceRef surface;
};
static pthread_mutex_t io_lock = PTHREAD_MUTEX_INITIALIZER;
static struct fl_record records[IO_KEYS];
static uint64_t io_clock;
static int control_fd = -1;
static bool show_window;
static NSPanel *panel;
static CALayer *layer;
static IOSurfaceRef displayed;
static NSString *snapshot;
static uint32_t visible_token;

// Port 3 alone inherits this file. The router owns it for the whole VM
// lifetime. One global, never-recycled generation and six active token
// hints per renderer. The renderer still verifies the exact key and token.
static uint32_t *io_sequence, *io_hints;
static bool map_tokens(void) {
    const char *file = getenv("FL_IO_TOKEN_FD");
    const char *index = getenv("FL_IO_TOKEN_INDEX");
    if (!file && !index) return true;
    if (!file || !index) return false;
    char *end;
    long fd = strtol(file, &end, 10);
    if (end == file || *end || fd < 3 || fd > INT_MAX) return false;
    unsigned long slot = strtoul(index, &end, 10);
    struct stat st;
    if (end == index || *end || fstat((int)fd, &st) || !S_ISREG(st.st_mode) ||
        st.st_size < 4 || st.st_size > 65536 ||
        slot >= ((unsigned long)st.st_size/4-1)/IO_KEYS)
        return false;
    void *p = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, (int)fd, 0);
    close((int)fd);
    if (p == MAP_FAILED) return false;
    io_sequence = p;
    io_hints = io_sequence + 1 + slot*IO_KEYS;
    return true;
}

static uint32_t next_token(uint32_t current) {
    if (!io_sequence) return current + 1;
    uint32_t prior = __atomic_load_n(io_sequence, __ATOMIC_RELAXED);
    while (prior != UINT32_MAX) {
        if (__atomic_compare_exchange_n(io_sequence, &prior, prior + 1, true,
                                        __ATOMIC_RELAXED, __ATOMIC_RELAXED))
            return prior + 1;
    }
    return 0;
}

void fl_io_destroy(void *ptr) {
    struct fl_io_display *p = ptr;
    if (!p) return;
    pthread_mutex_lock(&io_lock);
    for (unsigned i=0; i<IO_KEYS; ++i)
        if (records[i].client == p) records[i] = (struct fl_record){0};
    pthread_mutex_unlock(&io_lock);
    eglDestroyContext(p->display, p->consumer);
    fl_ioslot_close(&p->legacy);
    for (unsigned i=0; i<IO_POOL; ++i) fl_ioslot_close(&p->pool[i]);
    free(p);
}

static struct fl_ioslot *spare(struct fl_io_display *p) {
    // Single producer, no record can be created here by the control thread.
    for (unsigned i=0; i<IO_POOL; ++i) {
        struct fl_ioslot *s = &p->pool[i];
        if (!s->pixels) return s;
        bool busy = false;
        for (unsigned j=0; j<IO_KEYS; ++j)
            if (records[j].surface == s->pixels) busy = true;
        if (!busy && !IOSurfaceIsInUse(s->pixels)) return s;
    }
    return NULL;
}

static void publish(struct fl_io_display *p, IOSurfaceRef surface, uint64_t key, uint32_t token) {
    pthread_mutex_lock(&io_lock);
    unsigned j = 0;
    for (unsigned i=0; i<IO_KEYS; ++i) {
        if (records[i].key == key) { j = i; break; }
        if (records[i].age < records[j].age) j = i;
    }
    records[j] = (struct fl_record){ key, ++io_clock, token, p, surface };
    if (io_hints) __atomic_store_n(io_hints+j, token, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&io_lock);
}

// Caller has checked the resource table, geometry and format.
int fl_io_submit(void **ptr, unsigned tex, int flip, uint64_t key, uint32_t *serial) {
    @autoreleasepool {
        struct fl_io_display *p = *ptr;
        EGLDisplay d = eglGetCurrentDisplay();
        EGLContext old = eglGetCurrentContext();
        if (!old || !d || (key && control_fd < 0)) return -1;
        if (!p) {
            EGLint id, count;
            EGLConfig cfg;
            if (!eglQueryContext(d, old, EGL_CONFIG_ID, &id)) return -1;
            EGLint match[] = {EGL_CONFIG_ID,id,EGL_NONE};
            EGLint attrs[] = {EGL_CONTEXT_CLIENT_VERSION,3,EGL_NONE};
            if (!eglChooseConfig(d,match,&cfg,1,&count) || !count) return -1;
            p = calloc(1,sizeof *p);
            if (!p) return -1;
            p->consumer = eglCreateContext(d,cfg,old,attrs);
            if (!p->consumer) { free(p); return -1; }
            p->config = cfg;
            p->display = d;
            *ptr = p;
        }
        if (p->display != d) return -1;
        struct fl_ioslot *slot = &p->legacy;
        if (key) {
            pthread_mutex_lock(&io_lock);
            slot = spare(p);
            pthread_mutex_unlock(&io_lock);
        }
        if (!slot || (!slot->pixels && !fl_ioslot_open(slot,d,p->config,1920,1080)) ||
            !fl_ioslot_present(slot,p->consumer,tex,flip)) return -1;
        uint32_t token = next_token(*serial);
        if (!token) return -1;
        *serial = token;
        if (key) publish(p,slot->pixels,key,token);
        return 0;
    }
}

static int read_surface(IOSurfaceRef surface, unsigned off, unsigned size, unsigned char *dst) {
    if (!surface || !size || size > 65536 || ((off|size)&4095) || off > 8294400-size)
        return -1;
    if (IOSurfaceLock(surface,kIOSurfaceLockReadOnly,NULL)) return -1;
    const unsigned char *src = IOSurfaceGetBaseAddress(surface);
    size_t stride = IOSurfaceGetBytesPerRow(surface);
    if (src && stride >= 7680) {
        while (size) {
            unsigned x = off%7680, n = size < 7680-x ? size : 7680-x;
            memcpy(dst,src+(off/7680)*stride+x,n);
            off += n;
            dst += n;
            size -= n;
        }
    }
    return IOSurfaceUnlock(surface,kIOSurfaceLockReadOnly,NULL) || size ? -1 : 0;
}

int fl_io_read(void *ptr, unsigned off, unsigned size, unsigned char *dst) {
    struct fl_io_display *p = ptr;
    return p ? read_surface(p->legacy.pixels, off, size, dst) : -1;
}

static IOSurfaceRef acquire(uint64_t key, uint32_t token) {
    IOSurfaceRef surface = NULL;
    pthread_mutex_lock(&io_lock);
    for (unsigned i=0; i<IO_KEYS; ++i) {
        if (records[i].token == token && (!key || records[i].key == key)) {
            records[i].age = ++io_clock;
            surface = records[i].surface;
            CFRetain(surface);
            IOSurfaceIncrementUseCount(surface);
            break;
        }
    }
    pthread_mutex_unlock(&io_lock);
    return surface;
}

static void drop_surface(IOSurfaceRef surface) {
    if (!surface) return;
    IOSurfaceDecrementUseCount(surface);
    CFRelease(surface);
}

// Main thread only. An opaque, non-activating panel leaves keyboard and
// pointer input with the QEMU window. Never move it above other applications.
static void set_frame(IOSurfaceRef surface, uint32_t token) {
    if (show_window && surface && !panel) {
        NSRect avail = NSScreen.mainScreen.visibleFrame;
        CGFloat w = avail.size.width/2, h = w*9/16;
        NSRect frame = NSMakeRect(NSMaxX(avail)-w,NSMinY(avail),w,h);
        const char *rect = getenv("FL_IO_RECT");
        double x,y,width,height;
        if (rect && sscanf(rect,"%lf,%lf,%lf,%lf",&x,&y,&width,&height)==4 &&
            width>0 && height>0 && width<=8192 && height<=8192 && isfinite(x) && isfinite(y))
            frame = NSMakeRect(x,y,width,height);
        panel = [[NSPanel alloc] initWithContentRect:frame
            styleMask:NSWindowStyleMaskBorderless|NSWindowStyleMaskNonactivatingPanel
            backing:NSBackingStoreBuffered defer:NO];
        panel.ignoresMouseEvents = YES;
        panel.hidesOnDeactivate = NO;
        panel.hasShadow = NO;
        panel.level = NSNormalWindowLevel;
        panel.title = @"Zircon Metal scanout";
        panel.backgroundColor = NSColor.blackColor;
        layer = [CALayer layer];
        layer.opaque = YES;
        layer.contentsGravity = kCAGravityResizeAspect;
        panel.contentView.layer = layer;
        panel.contentView.wantsLayer = YES;
    }
    if (show_window) {
        [CATransaction begin];
        [CATransaction setDisableActions:YES];
        layer.contents = (id)surface;
        [CATransaction commit];
        [CATransaction flush];
        if (!surface) [panel orderOut:nil];
        else if (!panel.visible) [panel orderFrontRegardless];
    }
    drop_surface(displayed);
    displayed = surface;
    visible_token = token;
}

static void save_frame(void) {
    if (!snapshot || !displayed) return;
    NSString *request = [snapshot stringByAppendingString:@".request"];
    if (![[NSFileManager defaultManager] fileExistsAtPath:request]) return;
    if (IOSurfaceLock(displayed,kIOSurfaceLockReadOnly,NULL)) return;
    const void *src = IOSurfaceGetBaseAddress(displayed);
    size_t stride = IOSurfaceGetBytesPerRow(displayed);
    NSData *png = nil;
    if (src && stride>=7680) {
        CGColorSpaceRef color = CGColorSpaceCreateDeviceRGB();
        CGDataProviderRef provider = CGDataProviderCreateWithData(NULL,src,stride*1080,NULL);
        CGImageRef image = CGImageCreate(1920,1080,8,32,stride,color,
            (CGBitmapInfo)kCGImageAlphaNoneSkipFirst | kCGBitmapByteOrder32Little,provider,NULL,false,
            kCGRenderingIntentDefault);
        if (image) {
            NSBitmapImageRep *bitmap = [[NSBitmapImageRep alloc] initWithCGImage:image];
            png = [bitmap representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
            [bitmap release];
            CGImageRelease(image);
        }
        CGDataProviderRelease(provider);
        CGColorSpaceRelease(color);
    }
    IOSurfaceUnlock(displayed,kIOSurfaceLockReadOnly,NULL);
    if ([png writeToFile:snapshot atomically:YES]) {
        [[NSFileManager defaultManager] removeItemAtPath:request error:NULL];
        fprintf(stderr,"FL_IO_SNAPSHOT token=%u\n",visible_token);
    }
}

static bool transfer(int fd, void *buf, size_t n, bool send_data) {
    unsigned char *pos = buf;
    while (n) {
        ssize_t k = send_data ? write(fd,pos,n) : read(fd,pos,n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        pos += k;
        n -= k;
    }
    return true;
}

static void controls(int listener) {
    int fd;
    do { fd = accept(listener,NULL,NULL); } while (fd<0 && errno==EINTR);
    close(listener);
    if (fd < 0) return;
    int on = 1;
    setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&on,sizeof on);
    uint32_t req[4];
    unsigned char pixels[65536];
    while (transfer(fd,req,sizeof req,false)) {
        uint32_t result = 0;
        if (!req[3]) {
            uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
            uint64_t key = req[0] | ((uint64_t)req[1]<<32);
            IOSurfaceRef surface = key && req[2] ? acquire(key,req[2]) : NULL;
            if (surface || (!key && !req[2])) {
                result = surface ? req[2] : 0;
                dispatch_sync(dispatch_get_main_queue(), ^{
                    @autoreleasepool { set_frame(surface,result); }
                });
            }
            uint64_t end = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
            fprintf(stderr,"FL_IO_DISPLAY token=%u requested=%u window=%u us=%llu end_us=%llu\n",
                    result,req[2],show_window,(unsigned long long)((end-start)/1000),
                    (unsigned long long)(end/1000));
        } else if (req[0] && !req[1]) {
            IOSurfaceRef surface = acquire(0,req[0]);
            if (surface && !read_surface(surface,req[2],req[3],pixels)) result = req[3];
            drop_surface(surface);
        }
        if (!transfer(fd,&result,4,true) ||
            (result && req[3] && !transfer(fd,pixels,result,true))) break;
    }
    close(fd);
    dispatch_async(dispatch_get_main_queue(), ^{ set_frame(NULL,0); });
}

static int listen_control(const char *path) {
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    struct stat st;
    if (path[0]!='/' || strlen(path)>=sizeof addr.sun_path) return -1;
    strcpy(addr.sun_path,path);
    *strrchr(addr.sun_path,'/') = 0;
    if (lstat(addr.sun_path,&st) || !S_ISDIR(st.st_mode) || st.st_uid!=getuid() || (st.st_mode&077))
        return -1;
    strcpy(addr.sun_path,path);
    int fd = socket(AF_UNIX,SOCK_STREAM,0);
    if (fd<0) return -1;
    if (bind(fd,(struct sockaddr *)&addr,sizeof addr) || listen(fd,1)) { close(fd); return -1; }
    return fd;
}

int fl_io_main(int argc, char **argv) {
    const char *path = getenv("FL_IO_CONTROL");
    if (!path) return vtest_main(argc,argv);
    bool isolated = false;
    for (int i=1; i<argc; ++i)
        if (!strcmp(argv[i],"--no-loop-or-fork")) isolated = true;
    if (!isolated || !map_tokens() || (control_fd=listen_control(path))<0) {
        fprintf(stderr,"FL_IO_CONTROL requires one private socket and --no-loop-or-fork\n");
        return 1;
    }
    @autoreleasepool {
        const char *window = getenv("FL_IO_WINDOW");
        show_window = window && !strcmp(window,"1");
        const char *file = getenv("FL_IO_SNAPSHOT");
        if (file && file[0]=='/') snapshot = [[NSString alloc] initWithUTF8String:file];
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        [app finishLaunching];
        if (snapshot) {
            [NSTimer scheduledTimerWithTimeInterval:0.1 repeats:YES block:^(NSTimer *timer) {
                (void)timer;
                @autoreleasepool { save_frame(); }
            }];
        }
        dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0);
        dispatch_async(q, ^{ controls(control_fd); });
        __block int status = 1;
        dispatch_async(q, ^{
            @autoreleasepool {
                int ret = vtest_main(argc,argv);
                dispatch_async(dispatch_get_main_queue(), ^{
                    status = ret;
                    [app stop:nil];
                    [app postEvent:[NSEvent otherEventWithType:NSEventTypeApplicationDefined
                        location:NSZeroPoint modifierFlags:0 timestamp:0 windowNumber:0 context:nil
                        subtype:0 data1:0 data2:0] atStart:NO];
                });
            }
        });
        [app run];
        set_frame(NULL,0);
        [snapshot release];
        unlink(path);
        return status;
    }
}

// Virgl exposes linear RGBA or BGRA. The display copy already accounts for
// Y_0_TOP, so only the red/blue order differs for RGBA resources.
int fl_io_download(uint32_t, int, void *);
int fl_io_download(uint32_t token, int rgba, void *dst) {
    IOSurfaceRef surface = acquire(0,token);
    if (!surface) return -1;
    int rc = -1;
    if (!IOSurfaceLock(surface,kIOSurfaceLockReadOnly,NULL)) {
        const unsigned char *base = IOSurfaceGetBaseAddress(surface);
        size_t stride = IOSurfaceGetBytesPerRow(surface);
        if (base && stride >= 7680) {
            if (!rgba && stride == 7680) {
                memcpy(dst,base,8294400);
            } else {
                for (unsigned y=0; y<1080; ++y) {
                    const uint32_t *in = (const uint32_t *)(base+y*stride);
                    uint32_t *out = (uint32_t *)dst+y*1920;
                    if (rgba) {
                        for (unsigned x=0; x<1920; ++x) {
                            uint32_t c = in[x];
                            out[x] = (c&0xff00ff00u) | ((c&255u)<<16) | ((c>>16)&255u);
                        }
                    } else {
                        memcpy(out,in,7680);
                    }
                }
            }
            rc = 0;
        }
        if (IOSurfaceUnlock(surface,kIOSurfaceLockReadOnly,NULL)) rc = -1;
    }
    drop_surface(surface);
    return rc;
}
