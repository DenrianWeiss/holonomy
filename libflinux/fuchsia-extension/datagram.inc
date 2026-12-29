#include "unix-message.h"
#include "hub.h"
#include "datagram-wire.inc"
static void drop_datagram(struct datagram **packet) {
    free(*packet);
}
struct vector {
    uintptr_t ptr;
    size_t len;
};
struct message {
    uintptr_t name, namelen, vec, nvec, control, controllen, flags;
};
#include "hilog-bridge.inc"
// Commercial HiLog mixes binary arguments with strings. Report only fixed
// vocabulary matches, never payload, account names, paths or packet headers.
// These observations describe log text; they cannot establish boot readiness.
static void boot_log_hints(unsigned pid, const char *domain, const char *line) {
    static const char *const domains[] = {
        "u:r:foundation:s0", "u:r:accountmgr:s0", "u:r:bootanimation:s0", "u:r:appspawn:s0",
        "u:r:storage_daemon:s0", "u:r:storage_manager:s0", "u:r:installs:s0"
    };
    enum { domain_count = sizeof domains / sizeof *domains };
    unsigned d = 0;
    while (d < domain_count && strcmp(domain, domains[d]))
        ++d;
    if (d == domain_count || strstr(line, "write socket failed") || strstr(line, "HISYSEVENT_TRANSPORT") ||
        strstr(line, "Failed to set readonly to relro"))
        return;
    static const char *const topics[] = {
        "CheckCriticalAppAreInstalled failed", "GetCriticalAppList failed", "no critical app",
        "IsBundleInstalled failed", "not in preInfos", "the bundle is not installed",
        "com.ohos.sceneboard", "com.ohos.launcher", "InstallByBundleName", "InstallExistedApp",
        "GetAllPreInstallBundleInfos failed", "CreateAppInstallDir", "CreateBundleDir",
        "InstallSystemBundle", "InstallBundleFailed", "install failed", "CreateUserDir",
        "Bms initial user created successfully", "Bms initial user do not created successfully",
        "OnCreateNewUser wait complete", "OnCreateNewUser failed", "CreateBundleUserData failed",
        "CreateNewUser user(", "CreateNewUser end userId", "no bundle to install",
        "failed to get bundleUserMgrProxy", "bundleUserMgr is nullptr",
        "failed to get bundle mgr service remote object", "Failed to get BundleUserMgr",
        "fail to CreateNewUser from server", "BundleManager failed to create new user",
        "fail to CreateNewUser due to write", "SendToBMSAccountCreate",
        "BundleManageService CreateNewUser", "Failed to connect BundleManager service",
        "MockSessionManagerService initialized", "RegisterMockSessionManagerService",
        "register WindowManagerService SA", "publish WindowManagerService SA",
        "published WindowManagerService SA", "create sceneboard", "get launcher ability info failed",
        "startUser fail", "SceneBoard not Enabled", "SMS setSessionManagerService return false",
        "GenerateUserKeys", "RestoreUserKey", "PrepareUserDirs", "DestroyUserDirs",
        "PrepareDir", "StartUser", "MountManager", "StorageDaemon", "UserManager",
        "StorageManager", "CreateUser", "MountUser", "PrepareStartUser",
        "wait for account started", "Wait for all tasks execute",
        "ProcessMainBundleStatus main bundle not ready",
        "Start to create base os accounts", "End to create base os accounts",
        "Failed to prepare start user",
        "Set parameter bootevent.account.ready failed",
        "BundleMgrService", "BundleDataMgr", "BundleInstaller", "BundleScanner", "MainBundle",
        "ScanAndInstall", "InstallSystem", "PreInstall", "BundleParser", "BundleVerify",
        "BundleMgr", "Bundle", "BMS", "WindowManager", "SceneSession", "ScreenSession",
        "WindowScene", "SceneBoard", "DisplayManager", "WMS", "Launcher", "launcher",
        "StartAbility", "AbilityManager", "AbilityMgr", "AppMgr", "AppSpawn", "SpawnProcess",
        "LockScreen", "ScreenLock", "OsAccount", "AccountMgr", "Account", "Huks", "HUKS",
        "BootAnimation", "BootCompleted", "bootanimation", "RenderService", "RdbStore",
        "SQLite", "RdbManager", "GetSystemAbility", "Publish", "Sandbox", "ArkEtsVm"
    };
    static const char *const hints[] = {
        "com.ohos.sceneboard", "com.ohos.launcher", "EXIT FAILED", "EXIT SUCCESS", "ENTER", "permission denied", "Permission denied", "No such file", "Read-only", "not found",
        "timeout", "Timeout", "fail", "Fail", "error", "Error", "wait", "Wait", "ready",
        "success", "Success", "Init", "Start", "Open", "Load", "Create", "Connect", "Check"
    };
    static unsigned counts[domain_count][sizeof topics / sizeof *topics][1 + sizeof hints / sizeof *hints];
    for (unsigned i = 0; i < sizeof topics / sizeof *topics; ++i) {
        if (!strstr(line, topics[i]))
            continue;
        unsigned j = 0;
        while (j < sizeof hints / sizeof *hints && !strstr(line, hints[j]))
            ++j;
        // Called under the guest gate. Sample repeats at increasing intervals.
        unsigned n = ++counts[d][i][j];
        if (n == 1 || n == 16 || n == 256) {
            char msg[192];
            snprintf(msg, sizeof msg, "FL_BOOT_HINT pid=%u domain=%s topic=%s hint=%s count=%u\n",
                     pid, domains[d], topics[i], j < sizeof hints / sizeof *hints ? hints[j] : "-", n);
            zx_debug_write(msg, strlen(msg));
        }
        break;
    }
}
// The commercial BMS places the GNU build-id note before its _hilog_ section.
// ROM libraries backed by FLROM extents have file->data == NULL until paged,
// so reading lib->data here previously returned 0 and filtered every record.
// Values are the first uint32 of each immutable ROM library's build-id note.
static unsigned bms_module_id(unsigned service) {
    return service ? 0x6df7cc3dU : 0xd54486abU;
}
#include "bms-hints.inc"
#include "softbus-hints.inc"

static void remember_hilog(const struct datagram *packet, const struct vector *v) {
    size_t offset = v[0].len;
    size_t n = v[1].len + v[2].len;
    char line[192];
    const char *domain = guest_domain();
    bundle_log_hints(domain, (const unsigned char *)packet->data + offset, n);
    int hints_only = !strcmp(domain, "u:r:installs:s0") || !strcmp(domain, "u:r:storage_daemon:s0") ||
                     !strcmp(domain, "u:r:storage_manager:s0") ||
                     !strcmp(domain, "u:r:foundation:s0") || !strcmp(domain, "u:r:accountmgr:s0") ||
                     !strcmp(domain, "u:r:bootanimation:s0") || !strcmp(domain, "u:r:appspawn:s0");
    if (!hints_only && strcmp(domain, "u:r:render_service:s0"))
        return;
    if (n >= sizeof line)
        n = sizeof line - 1;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = packet->data[offset + i];
        line[i] = c >= 32 && c < 127 ? c : ' ';
    }
    line[n] = 0;
    if (!strcmp(domain, "u:r:render_service:s0")) {
        // Log only fixed failure categories, never app-provided messages.
        static const char *const hints[] = {
            "eglCreateImageKHR failed", "glEGLImageTargetTexture2DOES", "invalid texture ID",
            "BuildFromTexture failed", "GrContext is null", "shader", "Shader",
            "EGL_BAD", "GL_INVALID", "DrawLayers", "AcquireBuffer failed",
            "no buffer", "buffer is null", "surface is null", "SkipFrame", "black frame",
            "COMMIT_TRANSACTION failed", "invalid token type", "Unmarshalling",
            "skip commands", "MergeToEffectiveTransactionDataMap", "AddChild",
            "CalcOcclusion", "ClipRegion", "RequestFrame failed", "not on tree"
        };
        static unsigned counts[sizeof hints / sizeof *hints];
        for (unsigned i = 0; i < sizeof hints / sizeof *hints; ++i) {
            if (!strstr(line, hints[i]))
                continue;
            unsigned sample = ++counts[i];
            if (!(sample & (sample - 1))) {
                char msg[112];
                snprintf(msg, sizeof msg, "FL_RS_HINT pid=%u n=%u kind=%s\n",
                         packet->pid, sample, hints[i]);
                zx_debug_write(msg, strlen(msg));
            }
        }
    }
    // Watchdog failures may follow hundreds of loader messages. Give
    // timeout diagnostics a separate budget, without copying log payloads.
    if ((!strcmp(domain, "u:r:render_service:s0") || !strcmp(domain, "u:r:foundation:s0")) &&
        (strstr(line, "HiCollie") || strstr(line, "HICOLLIE") || strstr(line, "Watchdog"))) {
        static unsigned watchdog_samples;
        if (watchdog_samples++ < 12) {
            char msg[128];
            snprintf(msg, sizeof msg, "FL_WATCHDOG pid=%u timeout=%d blocked=%d exit=%d\n",
                     packet->pid, !!strstr(line, "timeout"), !!strstr(line, "block"), !!strstr(line, "exit"));
            zx_debug_write(msg, strlen(msg));
        }
    }
    if (hints_only)
        boot_log_hints(packet->pid, domain, line);
}
// These init-configured endpoints allow guest writes (0222 or 0662).
// Never interpret a guest pathname as an arbitrary hub key: Binder and
// parameter endpoints also reside in that registry.
static int datagram_service(const char *name) {
    if (!strcmp(name, "/dev/unix/socket/hilogInput"))
        return 1;
    if (!strcmp(name, "/dev/unix/socket/hisysevent") ||
        !strcmp(name, "/dev/unix/socket/hisysevent_fast"))
        return 2;
    return 0;
}

static size_t unix_bounded_strlen(const char *s, size_t max) {
    size_t n = 0;
    while (n < max && s[n])
        ++n;
    return n;
}

// Lexically collapse duplicate slashes and . / .. components of an absolute
// path without touching the filesystem. Never climbs above the leading slash.
static int unix_normalize_abs_path(const char *in, char out[512]) {
    if (!in || in[0] != '/')
        return -22;
    size_t w = 1, i = 0;
    out[0] = '/';
    out[1] = 0;
    while (in[i]) {
        while (in[i] == '/')
            ++i;
        if (!in[i])
            break;
        size_t start = i;
        while (in[i] && in[i] != '/')
            ++i;
        size_t len = i - start;
        if (len == 1 && in[start] == '.')
            continue;
        if (len == 2 && in[start] == '.' && in[start + 1] == '.') {
            if (w > 1) {
                while (w > 1 && out[w - 1] != '/')
                    --w;
                if (w > 1)
                    --w;
                out[w] = 0;
            }
            continue;
        }
        if (w > 1) {
            if (w + 1 >= 512)
                return -36;
            out[w++] = '/';
        }
        if (w + len >= 512)
            return -36;
        memcpy(out + w, in + start, len);
        w += len;
        out[w] = 0;
    }
    return 0;
}

// Hub endpoint keys are NUL-terminated C strings (name[110]) while abstract
// AF_UNIX names may contain NULs and arbitrary bytes. Keys start with '@' so
// they can never collide with pathname keys, which all start with '/'. The
// guest-visible getsockname/recvfrom bytes come from handles[].address, never
// from this internal key.
static void unix_abstract_key(unsigned netns, const unsigned char *sun_path, size_t sun_path_len,
                              char key[110]) {
    uint64_t h1 = 14695981039346656037ULL;
    uint64_t h2 = 1099511628211ULL ^ 0x9e3779b97f4a7c15ULL;
    for (size_t i = 1; i < sun_path_len; ++i) {
        h1 ^= sun_path[i];
        h1 *= 1099511628211ULL;
        h2 ^= (uint64_t)sun_path[i] + (uint64_t)i;
        h2 *= 14029467366897019727ULL;
    }
    h1 ^= (uint64_t)sun_path_len;
    h1 *= 1099511628211ULL;
    h2 ^= (uint64_t)sun_path_len * 0x517cc1b727220a95ULL;
    h2 *= 0x5bd1e9955bd1e995ULL;
    unsigned prefix = netns ? (unsigned)snprintf(key, 110, "@net/%08x/", netns) : 0;
    snprintf(key + prefix, 110 - prefix, "@abs/%016llx%016llx/%lu", (unsigned long long)h1,
             (unsigned long long)h2, (unsigned long)sun_path_len);
}

// Resolve a datagram sun_path (raw_len = addrlen - offsetof(sun_path)) into a
// hub lookup key plus the printable path/identifier used for policy and logs.
static int unix_datagram_addr_key(unsigned netns, const unsigned char *sun_path, size_t raw_len,
                                  char key[110], char path_out[512]) {
    if (raw_len < 1 || raw_len > 108)
        return -22;
    if (!sun_path[0]) {
        unix_abstract_key(netns, sun_path, raw_len, key);
        size_t n = raw_len - 1;
        if (n > 12)
            n = 12;
        size_t w = (size_t)snprintf(path_out, 512, "@");
        static const char hex[] = "0123456789abcdef";
        for (size_t i = 0; i < n && w + 2 < 512; ++i) {
            unsigned char c = sun_path[i + 1];
            path_out[w++] = hex[c >> 4];
            path_out[w++] = hex[c & 15];
        }
        path_out[w] = 0;
        return 0;
    }
    size_t plen = unix_bounded_strlen((const char *)sun_path, raw_len);
    if (!plen)
        return -22;
    char raw[512];
    if (plen >= sizeof raw)
        return -36;
    memcpy(raw, sun_path, plen);
    raw[plen] = 0;
    char joined[1024], norm[512];
    const char *use = raw;
    if (raw[0] != '/') {
        const char *root = fs_view->root;
        const char *cwd = fs_view->cwd[0] ? fs_view->cwd : "/";
        int n = snprintf(joined, sizeof joined, "%s%s/%s", root, cwd, raw);
        if (n < 0 || (size_t)n >= sizeof joined)
            return -36;
        use = joined;
    }
    int nrc = unix_normalize_abs_path(use, norm);
    if (nrc)
        return nrc;
    if (strlen(norm) >= 110)
        return -36; // hub endpoint name[110] cannot address longer keys
    strcpy(key, norm);
    strcpy(path_out, norm);
    return 0;
}

// Linux unix_autobind: sun_path[0]=0 followed by five lowercase hex digits.
// Binding into the hub datagram table gives peers a real endpoint to which
// replies can be sent with sendto/recvfrom.
static int unix_dgram_autobind(unsigned fd) {
    unsigned d = description(fd);
    if (handles[d].datagram || handles[d].length)
        return 0;
    static const char hex[] = "0123456789abcdef";
    for (unsigned attempt = 0; attempt < 16; ++attempt) {
        uint32_t rnd = 0;
        zx_cprng_draw(&rnd, sizeof rnd);
        unsigned char path[6] = {0};
        uint32_t v = rnd & 0xfffffu;
        path[1] = hex[(v >> 16) & 15];
        path[2] = hex[(v >> 12) & 15];
        path[3] = hex[(v >> 8) & 15];
        path[4] = hex[(v >> 4) & 15];
        path[5] = hex[v & 15];
        char key[110];
        unix_abstract_key(handles[d].unix_netns, path, sizeof path, key);
        zx_handle_t h = hub_endpoint(key, 1);
        if (!h)
            continue;
        memcpy(handles[d].address, path, sizeof path);
        handles[d].length = sizeof path;
        handles[d].datagram = h;
        return 0;
    }
    return -98;
}
// Linux UIO_MAXIOV, MAX_RW_COUNT. Import descriptors before blocking and
// retain the same snapshot across all segments of a single transfer.
struct io_vectors {
    struct vector small[8], *v;
    size_t bytes;
};
static void drop_io_vectors(struct io_vectors *list) {
    if (list->v != list->small)
        free(list->v);
}
static int import_io_vectors(struct io_vectors *list, uintptr_t addr, size_t count) {
    if (count > 1024)
        return -22;
    size_t bytes = count * sizeof *list->v;
    if (bytes && (!addr || addr > UINTPTR_MAX - bytes))
        return -14;
    list->v = count <= 8 ? list->small : malloc(bytes);
    if (!list->v)
        return -12;
    if (bytes && __arch_copy_from_user(list->v, (const void *)addr, bytes))
        return -14;
    for (size_t i = 0; i < count; ++i) {
        struct vector *v = &list->v[i];
        if (v->len > INT64_MAX)
            return -22;
        if (v->len && (!v->ptr || v->ptr > UINTPTR_MAX - v->len))
            return -14;
        if (v->len > 0x7ffff000UL - list->bytes)
            v->len = 0x7ffff000UL - list->bytes;
        list->bytes += v->len;
    }
    return 0;
}
static long scatter_io(const struct vector *vec, size_t count, const void *data, size_t bytes) {
    size_t done = 0;
    for (size_t i = 0; i < count && done < bytes; ++i) {
        size_t n = vec[i].len < bytes - done ? vec[i].len : bytes - done;
        if (n && copyout(vec[i].ptr, (const char *)data + done, n) < 0)
            return done ? (long)done : -14;
        done += n;
    }
    return (long)done;
}

// Only sendto/sendmsg supply per-call flags. write/writev have a byte
// count or vector count in x[2], which can itself contain MSG_DONTWAIT.
static long datagram_send_creds_ok(const struct message *m) {
    if (m->controllen > 65536)
        return -EINVAL;
    size_t off = 0;
    while (off + 16 <= m->controllen) {
        struct { uint64_t len; int level, type; } c;
        if (m->control > UINTPTR_MAX - off ||
            __arch_copy_from_user(&c, (void *)(m->control + off), sizeof c))
            return -EFAULT;
        if (c.len < 16 || c.len > m->controllen - off)
            return -EINVAL;
        if (c.level != 1 || c.type != 2)
            return -EOPNOTSUPP;
        int uc[3];
        if (c.len < 28 || __arch_copy_from_user(uc, (void *)(m->control + off + 16), sizeof uc))
            return c.len < 28 ? -EINVAL : -EFAULT;
        unsigned spid = 0, suid = 0, sgid = 0, cuid = 0, cgid = 0;
        guest_ids(&spid, &suid, &sgid);
        uint64_t caps = guest_access_ids(1, &cuid, &cgid);
        int root = !suid || (caps & (1ULL << 7));
        if ((uc[0] && (unsigned)uc[0] != spid) ||
            (!root && ((unsigned)uc[1] != suid || (unsigned)uc[2] != sgid)))
            return -EPERM;
        off = (off + c.len + 7) & ~7UL;
    }
    return off >= m->controllen || m->controllen - off < 16 ? 0 : -EINVAL;
}

static int datagram_nonblocking(long nr, uint64_t *x, unsigned open_flags) {
    unsigned flags = nr == FL_sendto ? x[3] : nr == FL_sendmsg ? x[2] : 0;
    return (flags & 64) || (open_flags & 0x800);
}

// Only allocate signal state when a blocking I/O operation actually has to
// wait. The positive result is local and cannot alias a Zircon error code.
enum { FL_DGRAM_INTERRUPTED = 1 };
struct socket_wait_times { zx_time_t kernel, reentry; };
static int socket_wait_io(zx_handle_t h, zx_signals_t wanted, zx_time_t deadline,
                          int short_gap, struct socket_wait_times *times) {
    zx_handle_t interrupt;
    if (fl_poll_begin(0, 0, 0, &interrupt))
        return ZX_ERR_NO_MEMORY;
    zx_signals_t disabled = wanted == ZX_SOCKET_WRITABLE ? ZX_SOCKET_WRITE_DISABLED :
                                                           ZX_SOCKET_PEER_WRITE_DISABLED;
    zx_wait_item_t items[] = {{h, wanted | ZX_SOCKET_PEER_CLOSED | disabled, 0},
                              {interrupt, ZX_USER_SIGNAL_0, 0}};
    guest_wait_unlock();
    // WRITABLE can mean a single free byte. Never alter a shared threshold.
    if (short_gap) {
        zx_time_t next = zx_deadline_after(1000000);
        (void)zx_object_wait_one(interrupt, ZX_USER_SIGNAL_0, next < deadline ? next : deadline, NULL);
    }
    zx_time_t before = times ? zx_clock_get_monotonic() : 0;
    int rc = zx_object_wait_many(items, 2, deadline);
    zx_time_t returned = times ? zx_clock_get_monotonic() : 0;
    guest_wait_lock();
    if (times) {
        times->kernel = returned - before;
        times->reentry = zx_clock_get_monotonic() - returned;
    }
    int caught = !rc && !(items[0].pending & items[0].waitfor) && fl_poll_interrupted();
    (void)fl_poll_end(caught ? -EINTR : 0);
    // A dead writer cannot make progress. A reader may still drain
    // messages which were queued before peer closure.
    if (!rc && wanted == ZX_SOCKET_WRITABLE && (items[0].pending & (ZX_SOCKET_PEER_CLOSED | disabled)))
        return ZX_ERR_PEER_CLOSED;
    return caught ? FL_DGRAM_INTERRUPTED : rc;
}
static int datagram_wait(zx_handle_t h, zx_signals_t wanted, zx_time_t deadline,
                         int short_gap) {
    return socket_wait_io(h, wanted, deadline, short_gap, NULL);
}

// Called with the guest lock. Keep a private reference during waits so a
// concurrent close/reconnect cannot redirect this packet to a reused fd.
// Explicit sendto destinations already belong to the caller for this call.
static int datagram_send(zx_handle_t h, int borrowed, const void *data, size_t size,
                         int nonblocking, int64_t timeout) {
    size_t actual;
    int rc = zx_socket_write(h, 0, data, size, &actual);
    if (rc != ZX_ERR_SHOULD_WAIT || nonblocking)
        return rc;
    zx_time_t deadline = timeout ? zx_deadline_after(timeout) : ZX_TIME_INFINITE;
    zx_handle_t sender = h;
    if (borrowed && (rc = zx_handle_duplicate(h, ZX_RIGHT_SAME_RIGHTS, &sender)))
        return rc;
    for (int retry = 0;; retry = 1) {
        rc = datagram_wait(sender, ZX_SOCKET_WRITABLE, deadline, retry);
        if (rc == ZX_ERR_TIMED_OUT || (!rc && zx_clock_get_monotonic() >= deadline))
            rc = ZX_ERR_SHOULD_WAIT;
        if (rc)
            break;
        rc = zx_socket_write(sender, 0, data, size, &actual);
        if (rc != ZX_ERR_SHOULD_WAIT)
            break;
    }
    if (borrowed)
        zx_handle_close(sender);
    return rc;
}

// net/unix/af_unix.c unix_dgram_sendmsg accounts for skb overhead
// once per payload, independent of vector count and hub framing.
static int datagram_fits(unsigned sndbuf, size_t payload) {
    return sndbuf >= 32 && payload <= sndbuf - 32;
}
static long datagram_result(int rc, size_t payload) {
    switch (rc) {
    case 0: return (long)payload;
    case FL_DGRAM_INTERRUPTED: return -EINTR;
    case ZX_ERR_OUT_OF_RANGE: return -90;
    case ZX_ERR_NO_MEMORY: return -12;
    case ZX_ERR_SHOULD_WAIT: return -11;
    case ZX_ERR_PEER_CLOSED: return -111;
    default: return -5;
    }
}
static long datagram_lookup_miss_rc(int rpc_err) {
    if (rpc_err == -ENOENT || rpc_err == -ECONNREFUSED)
        return rpc_err;
    if (!rpc_err || rpc_err == -ENODEV)
        return -ENOENT;
    return -EAGAIN;
}
static long datagram_one(int fd, long nr, uint64_t *x) {
    struct message m = {0};
    struct datagram *packet __attribute__((cleanup(drop_datagram))) = NULL;
    struct io_vectors list __attribute__((cleanup(drop_io_vectors))) = {0};
    struct vector *vec = list.small;
    int vector = nr == FL_writev || nr == FL_readv;
    int reading = nr == FL_readv || nr == FL_recvmsg || nr == FL_recvfrom || nr == FL_read;
    if (reading && handles[description(fd)].rd_shutdown)
        return 0;
    if (!reading && handles[description(fd)].wr_shutdown)
        return -EPIPE;
    int simple = nr == FL_sendto || nr == FL_write || nr == FL_recvfrom || nr == FL_read;
    unsigned flags = nr == FL_recvfrom ? x[3] : nr == FL_recvmsg ? x[2] :
                     nr == FL_sendmsg ? x[2] :
                     nr == FL_sendto ? x[3] : 0;
    flags = unix_io_flags(flags, reading, 1);
    if (flags & FL_UNIX_OOB)
        return -95;
    if (vector) {
        m.vec = x[1];
        m.nvec = x[2];
    } else if (simple) {
        vec[0] = (struct vector){x[1], x[2]};
        m.nvec = 1;
    } else if (__arch_copy_from_user(&m, (void *)x[1], sizeof m))
        return -14;
    if (!reading && m.controllen) {
        long crc = datagram_send_creds_ok(&m);
        if (crc)
            return crc;
    }
    if (!simple) {
        if (m.nvec > 1024)
            return vector ? -22 : -90;
        int rc = import_io_vectors(&list, m.vec, m.nvec);
        if (rc || (vector && !list.bytes))
            return rc;
        vec = list.v;
    }
    zx_handle_t h = reading ? (handles[fd].datagram ? handles[fd].datagram : handles[fd].connected)
                            : handles[fd].connected;
    char addr[111] = {0};
    uintptr_t dest = nr == FL_sendto ? x[4] : nr == FL_sendmsg ? m.name : 0;
    size_t len = nr == FL_sendto ? x[5] : (unsigned)m.namelen;
    int has_dest = dest && len;
    char dest_key[110] = {0}, dest_path[512] = {0};
    if (has_dest) {
        if (len < 3 || len > 110)
            return -22;
        if (__arch_copy_from_user(addr, (void *)dest, len))
            return -14;
        if (addr[0] != 1 || addr[1])
            return -97;
        int arc = unix_datagram_addr_key(handles[fd].unix_netns, (const unsigned char *)addr + 2, len - 2, dest_key, dest_path);
        if (arc)
            return arc;
    } else if (!h && reading) {
        return -107;
    }
    size_t total = 0;
    if (!reading) {
        size_t payload = simple ? vec[0].len : list.bytes;
        if (!datagram_fits(handles[fd].sndbuf, payload))
            return -90;
        // Linux unix_dgram_sendmsg leaves ordinary one-way senders unnamed.
        if (handles[description(fd)].passcred) {
            int arc = unix_dgram_autobind((unsigned)fd);
            if (arc)
                return arc;
        }
        const void *address = handles[description(fd)].address;
        unsigned snd_len = handles[description(fd)].length;
        if (snd_len > FL_UNIX_PATH_MAX)
            return -EINVAL;
        size_t wire_size = sizeof *packet + payload + datagram_address_size(address, snd_len);
        packet = malloc(wire_size);
        if (!packet)
            return -12;
        guest_ids(&packet->pid, &packet->uid, &packet->gid);
        datagram_append_address(packet, payload, address, snd_len);
        for (size_t i = 0; i < m.nvec; i++) {
            if (socket_payload_in(fd, nr, x, "datagram", i, packet->data + total, vec[i].ptr, vec[i].len))
                return -14;
            total += vec[i].len;
        }

        int hilog = has_dest ? datagram_service(dest_path) == 1 : handles[fd].connected_hilog;
        if (!h && !has_dest) {
            hilog_observe_socket_bytes((const uint8_t *)packet->data, total, packet->pid, 1);
            if (!strcmp(guest_domain(), "u:r:composer_host:s0")) {
                static unsigned unconn_logs;
                if (unconn_logs++ < 16) {
                    char uline[128];
                    int un = snprintf(uline, sizeof uline,
                                      "FL_COMP_DGRAM_UNCONN nr=%ld fd=%d kind=%u n=%zu hilog=%d\n",
                                      nr, fd, handles[fd].kind, total, hilog);
                    if (un > 0)
                        zx_debug_write(uline, (size_t)un < sizeof uline ? (size_t)un : sizeof uline - 1);
                }
            }
            return -107;
        }
        // Keep SoftBus on its own fixed-vocabulary hint path.
        int softbus = hilog && softbus_hilog_route(guest_domain(), exe_path,
                                                   (const unsigned char *)packet->data, total, packet->pid);
        if (hilog && (!strcmp(guest_domain(), "u:r:foundation:s0") ||
                      !strcmp(guest_domain(), "u:r:installs:s0"))) {
            // bms_hilog_frame checks full frame length and tag boundaries, so
            // one parser covers 3-vector writev and other layouts without
            // double-counting dictionary offsets.
            bms_hilog_frame((const unsigned char *)packet->data, total,
                            !strcmp(guest_domain(), "u:r:installs:s0"));
            if (hilog && total > 28) {
                const unsigned char *fr = (const unsigned char *)packet->data;
                size_t tl = fr[3] >> 2, hd = 32;
                if (tl && total >= 28 + tl && fr[27 + tl] == 0 && (!memchr(fr + 28, 0, tl - 1)) &&
                    !(total >= 32 + tl && fr[31 + tl] == 0 && !memchr(fr + 32, 0, tl - 1)))
                    hd = 28;
                if (tl > 1 && tl < 44 && total >= hd + tl && fr[hd + tl - 1] == 0) {
                    static struct { char tag[44]; unsigned samples; } seen_tags[96];
                    static unsigned ntags;
                    unsigned slot = 0;
                    for (; slot < ntags; ++slot)
                        if (!strncmp(seen_tags[slot].tag, (const char *)fr + hd, tl - 1)) {
                            size_t k = strlen(seen_tags[slot].tag);
                            if (k == tl - 1) break;
                        }
                    int is_new = slot >= ntags && ntags < 96;
                    if (is_new) {
                        slot = ntags++;
                        memcpy(seen_tags[slot].tag, fr + hd, tl - 1);
                        seen_tags[slot].tag[tl - 1] = 0;
                        seen_tags[slot].samples = 0;
                    } else if (slot >= ntags) {
                        slot = 0;
                    }
                    int bms_like = strstr(seen_tags[slot].tag, "BMS") ||
                                   strstr(seen_tags[slot].tag, "bms") ||
                                   strstr(seen_tags[slot].tag, "Bundle") ||
                                   strstr(seen_tags[slot].tag, "bundle");
                    unsigned sn = seen_tags[slot].samples;
                    if (is_new || (bms_like && sn < 16)) {
                        seen_tags[slot].samples = sn + 1;
                        size_t off = hilog_payload_offset(fr, total);
                        size_t take = total - off < 40 ? total - off : 40;
                        char line[230], *p = line;
                        p += snprintf(p, sizeof line - (size_t)(p - line),
                                      "FL_BMS_TAG tag=%.36s new=%d n=%zu hex=",
                                      seen_tags[slot].tag, is_new, total);
                        for (size_t b = 0; off && b < take && (size_t)(p - line) < sizeof line - 8; ++b)
                            p += snprintf(p, 8, "%02x", fr[off + b]);
                        *p = '\n';
                        zx_debug_write(line, (size_t)(p - line) + 1);
                    }
                }
            }
            static unsigned seen[4][17];
            unsigned kind = nr == FL_writev ? 0 : nr == FL_sendmsg ? 1 : nr == FL_sendto ? 2 : 3;
            if (!seen[kind][m.nvec < 16 ? m.nvec : 16]++) {
                char line[112];
                snprintf(line, sizeof line, "FL_HILOG_LAYOUT pid=%u nr=%ld vectors=%zu bytes=%zu\n",
                         packet->pid, nr, (size_t)m.nvec, total);
                zx_debug_write(line, strlen(line));
            }
        }
        if (total <= 16384 && (nr == FL_writev || nr == FL_sendmsg) && hilog && !softbus && m.nvec == 3 &&
            (!strcmp(exe_path, "/system/bin/sa_main") ||
             !strcmp(exe_path, "/system/bin/storage_daemon") ||
             !strcmp(exe_path, "/system/bin/hdf_devmgr") ||
             !strcmp(exe_path, "/vendor/bin/hdf_devmgr") ||
             !strcmp(exe_path, "/system/bin/render_service") ||
             !strcmp(exe_path, "/system/bin/hdf_devhost") ||
             !strcmp(exe_path, "/vendor/bin/hdf_devhost") ||
             !strcmp(exe_path, "/system/bin/bootanimation") ||
             !strcmp(exe_path, "/system/bin/appspawn") ||
             !strcmp(exe_path, "/system/bin/foundation")))
            remember_hilog(packet, vec);
        if (hilog && !strcmp(exe_path, "/system/bin/appspawn")) {
            char text[520];
            for (size_t j = 0; j < total && j < 500; j++)
                text[j] = (unsigned char)packet->data[j] < 32 || (unsigned char)packet->data[j] > 126
                              ? ' '
                              : packet->data[j];
            text[total < 500 ? total : 500] = 0;
            static const char *const markers[] = {
                "ani_vm has been created", "loaded stub file successfully", "AppSpawnRun",
                "bootevent.appspawn.started", "ArkEtsVm", "ArkCompiler"
            };
            static unsigned seen;
            for (unsigned i = 0; i < sizeof markers / sizeof *markers; i++) {
                if ((seen & (1u << i)) || !strstr(text, markers[i]) ||
                    (i >= 4 && !strstr(text, "failed")))
                    continue;
                char line[96];
                if (i == 3) {
                    // Preserve the actual parameter service status without
                    // retaining arbitrary guest log text.
                    unsigned id;
                    int status;
                    const char *at = strstr(text, markers[i]) + strlen(markers[i]);
                    if (sscanf(at, " id:%u ret:%d", &id, &status) != 2)
                        continue;
                    snprintf(line, sizeof line, "FL_LOG %u %s id:%u ret:%d\n",
                             packet->pid, markers[i], id, status);
                    if (status == 0)
                        seen |= 1u << i;
                } else {
                    seen |= 1u << i;
                    snprintf(line, sizeof line, "FL_LOG %u %s%s\n", packet->pid, markers[i],
                             i >= 4 ? " failed" : "");
                }
                zx_debug_write(line, strlen(line));
            }
        }
        // System datagram writers call sendto repeatedly. The hub refuses
        // replacement of a live receiver. Reuse only its named public service
        // handle, only for nonblocking sends under the gate. A closed peer
        // forces one fresh lookup, so a restarted receiver gets new traffic.
        unsigned open_flags = file_status(fd);
        int nb = datagram_nonblocking(nr, x, open_flags);
        static zx_handle_t service_tx[3];
        zx_handle_t *cached = NULL;
        if (has_dest && nb) {
            int service = datagram_service(dest_path);
            if (service)
                cached = &service_tx[service == 1 ? 0 : !strcmp(dest_path, "/dev/unix/socket/hisysevent") ? 1 : 2];
        }
        if (has_dest) {
            int rpc_err = 0;
            h = cached && *cached ? *cached : hub_datagram_endpoint(dest_key, 0, &rpc_err);
            if (cached)
                *cached = h;
            if (!h) {
                long lrc = datagram_lookup_miss_rc(rpc_err);
                const char *kind = rpc_err == -ENOENT ? "miss" :
                                   rpc_err == -ECONNREFUSED ? "refused" :
                                   rpc_err == -ETIMEDOUT ? "timeout" :
                                   rpc_err == -ENODEV || !rpc_err ? "nohub" : "rpcerr";
                unsigned ki = rpc_err == -ENOENT ? 0 : rpc_err == -ECONNREFUSED ? 1 :
                              rpc_err == -ETIMEDOUT ? 2 : 3;
                static unsigned miss_samples[4];
                unsigned which = ++miss_samples[ki];
                if (which <= 24 || (ki >= 2 && !(which & (which - 1)))) {
                    unsigned pid, uid, gid;
                    guest_ids(&pid, &uid, &gid);
                    char target[64];
                    size_t tl = strlen(dest_path);
                    if (tl >= sizeof target)
                        tl = sizeof target - 1;
                    memcpy(target, dest_path, tl);
                    target[tl] = 0;
                    for (size_t k = 0; target[k]; ++k)
                        if ((unsigned char)target[k] < 32 || (unsigned char)target[k] > 126)
                            target[k] = '.';
                    char line[208];
                    int ln = snprintf(line, sizeof line,
                                      "FL_SENDTO_MISS kind=%s pid=%u fd=%d path=%s nb=%d flags=0x%x rc=%ld rpc=%d\n",
                                      kind, pid, fd, target, nb,
                                      flags, lrc, rpc_err);
                    if (ln > 0)
                        zx_debug_write(line, (size_t)ln < sizeof line ? (size_t)ln : sizeof line - 1);
                }
                return lrc;
            }
        }
        // Snapshot sender identity before a blocking send can release the gate.
        struct hilog_event event;
        if (!hilog)
            hilog_observe_socket_bytes((const uint8_t *)packet->data, total, packet->pid, 1);
        else
            hilog_observe_socket_bytes((const uint8_t *)packet->data, total, packet->pid, 0);
        int forward = hilog && hilog_select(packet, total, &event);
        int rc = datagram_send(h, !has_dest, packet, wire_size, nb,
                               handles[fd].timeout[1]);
        // A cached sender can outlive its receiver (for example a restarted
        // hisysevent daemon). Refresh once or twice on peer close, invalid
        // cached handle, or a full queue whose peer is actually gone.
        for (unsigned refresh = 0; cached && refresh < 2; ++refresh) {
            int peer_closed = rc == ZX_ERR_PEER_CLOSED ||
                              (rc == ZX_ERR_SHOULD_WAIT &&
                               zx_object_wait_one(h, ZX_SOCKET_PEER_CLOSED, 0, NULL) == 0);
            if (!peer_closed && rc != ZX_ERR_BAD_HANDLE)
                break;
            *cached = 0;
            if (rc != ZX_ERR_BAD_HANDLE)
                zx_handle_close(h);
            int rpc_err = 0;
            h = hub_datagram_endpoint(dest_key, 0, &rpc_err);
            if (!h)
                return datagram_lookup_miss_rc(rpc_err);
            *cached = h;
            rc = datagram_send(h, 1, packet, wire_size, 1, 0);
        }
        if (!rc && forward)
            hilog_forward(&event);
        static int count;
        static unsigned large[2];
        if (count++ < 2 || (total > 16384 && large[!!hilog]++ < 2)) {
            char text[96];
            snprintf(text, sizeof text, "FL_DGRAM sent pid=%u size=%zu rc=%d hilog=%d\n", packet->pid,
                     total, rc, !!hilog);
            zx_debug_write(text, strlen(text));
        }
        if (rc == ZX_ERR_SHOULD_WAIT) {
            static unsigned eagain_logs;
            unsigned sample = __atomic_add_fetch(&eagain_logs, 1, __ATOMIC_RELAXED);
            if (sample <= 16 || !(sample & (sample - 1))) {
                char target[96];
                snprintf(target, sizeof target, "%s", has_dest ? dest_path : "<connected>");
                target[sizeof target - 1] = 0;
                for (size_t k = 0; target[k]; ++k)
                    if ((unsigned char)target[k] < 32 || (unsigned char)target[k] > 126)
                        target[k] = '.';
                char line[256];
                unsigned pid = packet->pid;
                zx_info_socket_t q = {0};
                if (has_dest)
                    (void)zx_object_get_info(h, ZX_INFO_SOCKET, &q, sizeof q, NULL, NULL);
                int ln = snprintf(line, sizeof line,
                                  "FL_DGRAM_EAGAIN pid=%u fd=%d nb=%d len=%zu target=%s n=%u queued=%zu max=%zu\n",
                                  pid, fd, nb, total, target, sample, q.tx_buf_size, q.tx_buf_max);
                zx_debug_write(line, ln > 0 && (size_t)ln < sizeof line ? (size_t)ln : sizeof line - 1);
            }
        }
        if (has_dest && !cached)
            zx_handle_close(h);
        return datagram_result(rc, total);
    }
    size_t bytes;
    unsigned desc = description(fd);
    if (!h)
        return -ENOTCONN;
    int nonblocking = (flags & 64) || (file_status(fd) & 0x800);
    int64_t timeout = handles[desc].timeout[0];
    zx_time_t deadline = timeout && !nonblocking ? zx_deadline_after(timeout) : ZX_TIME_INFINITE;
    // Another receiver can consume the first packet while we reacquire the
    // guest gate. Retry against the original SO_RCVTIMEO deadline.
    for (;;) {
        // The bound receiver is private to this process. With the gate held,
        // rx_buf_available is the size of the next packet, not the queue.
        // Never issue a zero-length read when empty: it could drop a new arrival.
        zx_info_socket_t info;
        if (zx_object_get_info(h, ZX_INFO_SOCKET, &info, sizeof info, NULL, NULL))
            return -5;
        int rc = ZX_ERR_SHOULD_WAIT;
        size_t size = info.rx_buf_available;
        if (size) {
            if (size < sizeof *packet ||
                size > sizeof *packet + FL_UNIX_ADDR_MAX + 2 * socket_buffer_max)
                return -5;
            packet = malloc(size);
            if (!packet)
                return -12;
            rc = zx_socket_read(h, (flags & 2) ? ZX_SOCKET_PEEK : 0, packet, size, &bytes);
            if (!rc && bytes != size)
                return -5;
        } else if (!info.tx_buf_max) {
            return -111;
        }
        if (!rc) {
            // Sample the real receiving queue before dequeue, including
            // read/recvfrom and recvmmsg. Never include the event contents.
            if (!(flags & 2) && handles[fd].length >= sizeof "/dev/unix/socket/hisysevent" - 1 &&
                !memcmp(handles[fd].address, "/dev/unix/socket/hisysevent",
                        sizeof "/dev/unix/socket/hisysevent" - 1)) {
                static unsigned long long received[2];
                unsigned fast = handles[fd].length > sizeof "/dev/unix/socket/hisysevent" - 1;
                unsigned long long n = ++received[fast];
                if (!(n & (n - 1))) {
                    char line[192];
                    unsigned receiver, uid, gid;
                    guest_ids(&receiver, &uid, &gid);
                    int len = snprintf(line, sizeof line,
                        "FL_HISYSEVENT_RX pid=%u fd=%d fast=%u n=%llu queued=%zu max=%zu ms=%llu\n",
                        receiver, fd, fast, n, info.rx_buf_size, info.rx_buf_max,
                        (unsigned long long)(zx_clock_get_monotonic() / 1000000));
                    if (len > 0 && (size_t)len < sizeof line)
                        zx_debug_write(line, (size_t)len);
                }
            }
            break;
        }
        if (rc != ZX_ERR_SHOULD_WAIT)
            return rc == ZX_ERR_PEER_CLOSED ? -111 : -5;
        if (nonblocking)
            return -11;
        free(packet);
        packet = NULL;
        rc = datagram_wait(h, ZX_SOCKET_READABLE, deadline, 0);
        if ((handles[fd].datagram ? handles[fd].datagram : handles[fd].connected) != h ||
            rc == ZX_ERR_CANCELED)
            return -9;
        if (rc == FL_DGRAM_INTERRUPTED)
            return -EINTR;
        if (rc == ZX_ERR_NO_MEMORY)
            return -ENOMEM;
        if (rc)
            return rc == ZX_ERR_TIMED_OUT ? -11 : -5;
    }
    if (datagram_payload(packet, bytes, &bytes) ||
        !datagram_fits(2 * socket_buffer_max, bytes))
        return -EIO;
    unsigned from_len = packet->addrlen;
    const char *from = packet->data + bytes;
    long copied = scatter_io(vec, m.nvec, packet->data, bytes);
    size_t capacity = simple ? vec[0].len : list.bytes;
    if (copied < 0 || (size_t)copied < (capacity < bytes ? capacity : bytes))
        return -14;
    if (vector)
        return copied;
    total = copied;
    if (simple) {
        if (nr == FL_recvfrom && x[4]) {
            unsigned cap = from_len;
            if (x[5] && __arch_copy_from_user(&cap, (void *)x[5], 4))
                return -14;
            unsigned take = cap < from_len ? cap : from_len;
            if ((take && copyout(x[4], from, take) < 0) ||
                (x[5] && copyout(x[5], &from_len, 4) < 0))
                return -14;
        }
        return (flags & 32) ? bytes : total;
    }
    unsigned name_cap = (unsigned)m.namelen;
    unsigned name_take = name_cap < from_len ? name_cap : from_len;
    if (name_take && m.name && copyout(m.name, from, name_take) < 0)
        return -14;
    m.namelen = from_len;
    m.flags = unix_recv_flags(flags, total < bytes);
    if (flags & 32)
        total = bytes;
    if (handles[fd].passcred && m.control && m.controllen >= 16) {
        struct {
            uint64_t len;
            unsigned level, type, pid, uid, gid, pad;
        } c = {28, 1, 2, packet->pid, packet->uid, packet->gid, 0};
        // Linux put_cmsg: never write padding beyond msg_controllen.
        // CMSG_LEN(sizeof ucred) is 28, CMSG_SPACE is 32 on arm64.
        if (m.controllen < c.len) {
            m.flags |= 8; // MSG_CTRUNC
            c.len = m.controllen;
        }
        if (m.controllen > sizeof c)
            m.controllen = sizeof c;
        if (copyout(m.control, &c, m.controllen) < 0)
            return -EFAULT;
    } else {
        if (handles[fd].passcred)
            m.flags |= 8;
        m.controllen = 0;
    }
    if (copyout(x[1], &m, sizeof m) < 0)
        return -14;
    static int logged;
    unsigned receiver, uid, gid;
    guest_ids(&receiver, &uid, &gid);
    if (receiver != packet->pid && logged++ < 5) {
        char line[96];
        snprintf(line, sizeof line, "FL_DGRAM received sender=%u receiver=%u bytes=%zu\n",
                 packet->pid, receiver, total);
        zx_debug_write(line, strlen(line));
    }
    return total;
}
#include "datagram-batch.inc"
