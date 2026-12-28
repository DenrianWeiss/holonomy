// Commercial libsystemparam.z.so: SystemSetParameter builds a 112-byte
// header (0x8d04), appends the type-1 NUL-terminated value (0x8b74), and
// reads the status word at 0x70 (0x976c). Keep no parameter strings.
enum bms_param_state { BMS_OFF, BMS_IDLE, BMS_TRUE, BMS_FALSE };
struct bms_param_watch {
    unsigned id;
    enum bms_param_state state;
    enum { BOOT_NONE, BOOT_SAMGR, BOOT_SPAWN, BOOT_SAMGR_CACHE, BOOT_XLOGCAT, BOOT_LAUNCHER, BOOT_LOCKSCREEN } boot;
    unsigned sent_ms;
    unsigned timeouts;
};
static void bms_param_observe(struct bms_param_watch *watch, unsigned pid, int reading,
                              const char *bytes, size_t n) {
    if (watch->state == BMS_OFF)
        return;
    enum bms_param_state previous = watch->state;
    watch->state = BMS_IDLE;
    // Restrict to a single complete request or reply. A truncated record
    // invalidates a pending match. Never inspect unrelated parameter values.
    if (n != (reading ? 116u : 124u))
        return;
    unsigned hdr[3];
    memcpy(hdr, bytes, sizeof hdr);
    if (hdr[0] || hdr[1] != n || !hdr[2])
        return;
    if (!reading) {
        static const char key[] = "bootevent.bms.main.bundles.ready";
        if (memcmp(bytes + 12, key, sizeof key) || bytes[112] != 1)
            return;
        unsigned short len;
        memcpy(&len, bytes + 114, sizeof len);
        if (len == sizeof "true" && !memcmp(bytes + 116, "true", len))
            watch->state = BMS_TRUE;
        else if (len == sizeof "false" && !memcmp(bytes + 116, "false", len))
            watch->state = BMS_FALSE;
        watch->id = hdr[2];
        return;
    }
    if (previous == BMS_IDLE || hdr[2] != watch->id)
        return;
    int status;
    memcpy(&status, bytes + 112, sizeof status);
    char line[112];
    snprintf(line, sizeof line, "FL_BMS_PARAM pid=%u id=%u ready=%u acknowledged=%u\n",
             pid, hdr[2], previous == BMS_TRUE, status == 0);
    zx_debug_write(line, strlen(line));
}

// OpenHarmony services/param/linux/param_{request,service}.c. A timeout is
// a receive deadline, not an acknowledgment. The server may still process
// that request after its caller has retried. Log only fixed event names,
// transaction IDs and timing. No unrelated key or value may leave the guest.
static void boot_param_event(struct bms_param_watch *w, unsigned pid, const char *phase,
                             int rc, unsigned now_ms) {
    char line[144];
    snprintf(line, sizeof line, "FL_BOOT_PARAM pid=%u service=%s id=%u phase=%s rc=%d elapsed_ms=%u\n",
             pid, w->boot == BOOT_SAMGR ? "samgr" :
                  w->boot == BOOT_LAUNCHER ? "launcher" : w->boot == BOOT_LOCKSCREEN ? "lockscreen" :
                  w->boot == BOOT_SAMGR_CACHE ? "samgr_cache" : "appspawn",
             w->id, phase, rc, now_ms - w->sent_ms);
    zx_debug_write(line, strlen(line));
}
static void boot_param_timeout(struct bms_param_watch *w, unsigned pid, unsigned now_ms) {
    if (w->boot && w->boot != BOOT_XLOGCAT && w->id && !w->timeouts) {
        w->timeouts = 1;
        boot_param_event(w, pid, "timeout", -11, now_ms);
    }
}
static void boot_param_observe(struct bms_param_watch *w, unsigned pid, int reading,
                               const char *bytes, size_t n, unsigned now_ms) {
    unsigned pending = w->id;
    if (!w->boot || (reading ? n != 116 : n < 120))
        return;
    unsigned hdr[3];
    memcpy(hdr, bytes, sizeof hdr);
    // A production xlogcat policy can remove INFO markers before
    // AppSpawn starts. Only retain the fixed log-level enum and status.
    if (w->boot == BOOT_XLOGCAT) {
        static const char key[] = "hilog.loggable.global";
        if (hdr[0] || hdr[1] != n || !hdr[2] || memcmp(bytes + 12, key, sizeof key))
            return;
        char line[96];
        if (reading) {
            int status;
            if (hdr[2] != pending)
                return;
            memcpy(&status, bytes + 112, sizeof status);
            snprintf(line, sizeof line, "FL_HILOG_LEVEL pid=%u id=%u reply=%d\n", pid, pending, status);
            w->id = 0;
        } else {
            unsigned short content[2];
            memcpy(content, bytes + 112, sizeof content);
            if (n != 120 || content[0] != 1 || content[1] != 2 || bytes[117] ||
                !bytes[116] || !strchr("VDIWEFX", bytes[116]))
                return;
            w->id = hdr[2];
            w->sent_ms = now_ms;
            w->timeouts = 0;
            snprintf(line, sizeof line, "FL_HILOG_LEVEL pid=%u id=%u requested=%c\n",
                     pid, hdr[2], bytes[116]);
        }
        zx_debug_write(line, strlen(line));
        return;
    }
    // g_clientMutex serializes early samgr.cache.sa and samgr.ready
    // writes in param_request.c. Observe the initial pair only. A cache
    // acknowledgment cannot complete a boot event, even on the same fd.
    static const char cache[] = "samgr.cache.sa";
    unsigned nboot = w->boot;
    static const char launcher[] = "bootevent.launcher.ready", lock[] = "bootevent.lockscreen.ready";
    if (!reading && (w->boot == BOOT_LAUNCHER || w->boot == BOOT_LOCKSCREEN))
        nboot = !memcmp(bytes + 12, lock, sizeof lock) ? BOOT_LOCKSCREEN : BOOT_LAUNCHER;
    else if (!reading && w->boot != BOOT_SPAWN)
        nboot = hdr[2] <= 3 && !memcmp(bytes + 12, cache, sizeof cache) ?
                BOOT_SAMGR_CACHE : BOOT_SAMGR;
    const char *key = nboot == BOOT_LAUNCHER ? launcher : nboot == BOOT_LOCKSCREEN ? lock :
                      nboot == BOOT_SAMGR_CACHE ? cache :
                      nboot == BOOT_SAMGR ? "bootevent.samgr.ready" : "bootevent.appspawn.started";
    if (reading) {
        // SystemSetParameter reply: 116B frame, type 0/5 at [0], msgId at [8],
        // status word at [112] (libsystemparam 0x96e4/0x9754). Unrelated reads
        // must not clear the pending transaction ID.
        if ((hdr[0] != 0 && hdr[0] != 5) || !pending || hdr[2] != pending)
            return;
        int status;
        memcpy(&status, bytes + 112, sizeof status);
        boot_param_event(w, pid, "reply", status, now_ms);
        w->id = 0;
        w->timeouts = 0;
        return;
    }
    if (hdr[0] || hdr[1] != n || !hdr[2] || memcmp(bytes + 12, key, strlen(key) + 1))
        return;
    unsigned short content[2];
    memcpy(content, bytes + 112, sizeof content);
    if (content[0] != 1 || !content[1] || 116u + ((content[1] + 3u) & ~3u) != n ||
        bytes[115u + content[1]])
        return;
    if (nboot != BOOT_SAMGR_CACHE &&
        (content[1] != sizeof "true" || memcmp(bytes + 116, "true", sizeof "true")))
        return;
    w->boot = nboot;
    w->id = hdr[2];
    w->sent_ms = now_ms;
    w->timeouts = 0;
    boot_param_event(w, pid, "request", 0, now_ms);
}
