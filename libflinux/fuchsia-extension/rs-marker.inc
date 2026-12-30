// SPDX-License-Identifier: GPL-2.0-only
// Passive HiTrace observer. Keep a per-thread begin/end stack that is never
// altered by log sampling, and never serialize surface names or arguments.
#define RS_MARKER_TIDS 128
#define RS_MARKER_DEPTH 64

struct rs_marker_frame {
    const char *kind;
    unsigned long long id;
};

struct rs_marker_thread {
    unsigned tid;
    unsigned depth, overflow;
    struct rs_marker_frame frames[RS_MARKER_DEPTH];
};

static _Atomic unsigned rs_marker_stack_overflows, rs_marker_stack_underflows;

static const char *rs_marker_classify(const char *text, unsigned *group) {
    *group = 4;
    if (strstr(text, "RequestNextVSync")) {
        *group = 6;
        return "request";
    }
    if (strstr(text, "OnVSync") || strstr(text, "OnVsync") ||
        strstr(text, "VSyncCallback") || strstr(text, "ReceiveVSync")) {
        *group = 6;
        return "callback";
    }
    if (strstr(text, "RSSurfaceRenderNodeDrawable::OnDraw")) {
        *group = 0;
        return strstr(text, "occlusion skip") ? "occluded" :
               strstr(text, "skip") || strstr(text, "SkipDraw") ? "skip" : "surface";
    }
    // Separate first-frame callbacks from high-volume cache events.
    if (strstr(text, "NotifyUIBufferAvailable")) {
        *group = 5;
        if (strstr(text, "NotifyUIBufferAvailable done."))
            return "ui-notify-done";
        if (strstr(text, "TryNotifyUIBufferAvailable: rebuild"))
            return "ui-notify-rebuild";
        if (strstr(text, "waitUifirst:1"))
            return "ui-notify-wait";
        if (strstr(text, "bufferAvailable:1"))
            return "ui-notify-sent";
        return "ui-notify";
    }
    if (strstr(text, "SubDraw["))
        return "subdraw";
    if (strstr(text, "DrawUIFirstCacheWithStarting hasCache:1"))
        return "starting-hit";
    if (strstr(text, "DrawUIFirstCacheWithStarting hasCache:0"))
        return "starting-miss";
    if (strstr(text, "DrawUIFirstCache"))
        return "cached";
    if (strstr(text, "UIFirst_switch"))
        return "switch";
    if (strstr(text, "UpdateCompletedCacheSurface"))
        return "publish";
    if (strstr(text, "DrawableCacheWithSkImage") || strstr(text, "ScheduleRenderNodeDrawable") ||
        strstr(text, "DrawAndCacheWindow") || strstr(text, "InitCacheSurface"))
        return "cache";
    if (strstr(text, "DrawCachedImage"))
        return "draw-image";
    if (strstr(text, "ClearCachedSurface"))
        return "clear-cache";
    if (strstr(text, "DrawCurtainScreen")) {
        *group = 1;
        return "curtain";
    }
    if (strstr(text, "clear extra area")) {
        *group = 2;
        return "outside";
    }
    if (strstr(text, "RSScreenRenderNodeDrawable::OnDraw")) {
        *group = 3;
        return "screen";
    }
    if (strstr(text, "RSLogicalDisplayRenderNodeDrawable")) {
        *group = 3;
        return "logical";
    }
    return NULL;
}

static unsigned long long rs_marker_id(const char *text, const char *kind) {
    static const struct { const char *key; unsigned skip; } keys[] = {
        {"nodeId:", 7}, {"NodeId:", 7}, {"id:", 3}, {"Id:", 3}, {"node:", 5}, {"node[", 5}
    };
    for (unsigned i = 0; i < sizeof keys / sizeof *keys; ++i) {
        const char *p = strstr(text, keys[i].key);
        if (!p)
            continue;
        p += keys[i].skip;
        while (*p == ' ')
            ++p;
        if (*p >= '0' && *p <= '9') {
            unsigned long long id = 0;
            while (*p >= '0' && *p <= '9')
                id = id * 10 + (unsigned)(*p++ - '0');
            return id;
        }
    }
    const char *p = NULL;
    if (kind && (!strcmp(kind, "subdraw") || !strcmp(kind, "cached")))
        p = strrchr(text, ']');
    else if (kind && !strcmp(kind, "switch"))
        p = strrchr(text, ' ');
    if (!p)
        return 0;
    ++p;
    while (*p == ' ')
        ++p;
    if (*p < '0' || *p > '9')
        return 0;
    unsigned long long id = 0;
    while (*p >= '0' && *p <= '9')
        id = id * 10 + (unsigned)(*p++ - '0');
    return id;
}

static void rs_marker(const char *bytes, size_t len) {
    if (len < 5 || len > 1023 || (bytes[0] != 'B' && bytes[0] != 'E') || bytes[1] != '|' ||
        strcmp(guest_domain(), "u:r:render_service:s0"))
        return;
    char text[1024];
    memcpy(text, bytes, len);
    text[len] = 0;
    const char *p = text + 2;
    while (*p >= '0' && *p <= '9')
        ++p;
    if (*p == '|')
        ++p;
    else if (bytes[0] == 'B')
        return;
    // HiTrace B|<pid>| carries process id; stack identity and log tid use the
    // actual writing thread so interleaved threads never share or merge stacks.
    unsigned tid = fl_signal_reader();
    if (!tid)
        return;

    unsigned group = 4;
    const char *kind = NULL;
    unsigned long long id = 0;
    if (bytes[0] == 'B') {
        kind = rs_marker_classify(p, &group);
        if (kind)
            id = rs_marker_id(p, kind);
    }

    static struct rs_marker_thread threads[RS_MARKER_TIDS];
    static atomic_flag lock = ATOMIC_FLAG_INIT;
    const char *emit_kind = kind;
    unsigned long long emit_id = id;
    unsigned depth = 0;
    int emit_e = 0;
    while (atomic_flag_test_and_set_explicit(&lock, memory_order_acquire)) {}
    struct rs_marker_thread *slot = NULL, *free_slot = NULL;
    for (unsigned i = 0; i < RS_MARKER_TIDS; ++i) {
        if (threads[i].tid == tid) {
            slot = &threads[i];
            break;
        }
        if (!threads[i].tid && !free_slot)
            free_slot = &threads[i];
    }
    if (!slot)
        slot = free_slot;
    if (bytes[0] == 'B') {
        if (slot) {
            if (!slot->tid)
                slot->tid = tid;
            if (slot->depth < RS_MARKER_DEPTH) {
                slot->frames[slot->depth] = (struct rs_marker_frame){kind, id};
                slot->depth++;
            } else {
                ++slot->overflow;
                ++rs_marker_stack_overflows;
            }
            depth = slot->depth;
        }
    } else if (slot && slot->depth) {
        --slot->depth;
        depth = slot->depth;
        struct rs_marker_frame popped = slot->frames[slot->depth];
        if (popped.kind) {
            emit_kind = popped.kind;
            emit_id = popped.id;
            emit_e = 1;
        }
    } else if (!slot || !slot->depth) {
        ++rs_marker_stack_underflows;
    }
    atomic_flag_clear_explicit(&lock, memory_order_release);

    if (bytes[0] == 'E' && !emit_e)
        return;
    if (!emit_kind)
        return;

    static _Atomic unsigned counts[7], end_counts[7];
    unsigned n = atomic_fetch_add(bytes[0] == 'B' ? &counts[group] : &end_counts[group], 1) + 1;
    if (bytes[0] == 'B') {
        if (n > (group == 6 ? 32768u : group && group < 3 ? 512u : 4096u) && (n & (n - 1)))
            return;
    } else if (n > 128u && (n & (n - 1))) {
        return;
    }
    const char *app = strstr(p, "StartupGuide") || strstr(p, "startupguide") ? "guide" :
                      strstr(p, "SceneBoard") || strstr(p, "sceneboard") ? "scene" :
                      strstr(p, "Launcher") || strstr(p, "launcher") ? "launcher" :
                      strstr(p, "LockScreen") || strstr(p, "lockscreen") ? "lock" :
                      strstr(p, "Wallpaper") || strstr(p, "wallpaper") ? "wallpaper" :
                      strstr(p, "BootAnimation") ? "boot" : "other";
    char msg[224];
    int size = snprintf(msg, sizeof msg,
        "FL_RS_MARK ms=%lld tid=%u kind=%s id=%llu owner=%u app=%s n=%u phase=%c depth=%u us=%lld\n",
        (long long)(zx_clock_get_monotonic() / 1000000), tid, emit_kind, emit_id,
        (unsigned)(emit_id >> 32), app, n, bytes[0], depth, (long long)(zx_clock_get_monotonic()/1000));
    if (size > 0 && (size_t)size < sizeof msg)
        zx_debug_write(msg, (size_t)size);
}
