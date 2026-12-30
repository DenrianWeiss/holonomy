// SPDX-License-Identifier: GPL-2.0-only
#include "hilog.h"
#include "push-init.h"
#include <stdatomic.h>
extern int fl_hilog_boot(void *, size_t) __attribute__((weak));
extern zx_handle_t fl_hilog_sink(void) __attribute__((weak));

// A HAP enters its own SELinux domain in the fork image, without execve.
// Treat an exit in that image separately from a failing exec by init.
int fl_spawn_app_image(void) {
    const char *ctx = guest_domain();
    return exe_path && !strcmp(exe_path, "/system/bin/appspawn") &&
           ctx && *ctx && strcmp(ctx, "u:r:appspawn:s0");
}

// Retain only fixed error classes for the exiting thread. Ordinary app logs
// must not enter the system-service HiLog stream or expose guest strings.
static const char *const app_error_classes[] = {
    "TypeError", "ReferenceError", "SyntaxError", "RangeError", "RuntimeError",
    "BusinessError", "URIError", "ModuleNotFoundError", "SecurityError",
    "Cannot find module", "Cannot load module", "Load native module failed",
    "dlopen failed", "Permission denied", "No such file or directory",
    "is not defined", "is not a function", "is undefined", "UncaughtException",
    "Cannot read property", "cannot locate symbol", "symbol not found",
    "Error relocating", "dlopen_ns failed", "LoadNativeModule failed",
    "Failed to load module", "not callable", "not initialized",
    "out of memory", "not registered", "JS_ERROR", "Uncaught exception"
};
_Static_assert(sizeof app_error_classes / sizeof *app_error_classes <= 32, "app hint bits");
static _Thread_local struct { unsigned pid, tid, seen; char so_name[80]; char sym[64]; } app_errors;

// The JS runtime can report an exception on a worker and call exit_group
// from a different thread. Keep only fixed class bits and counts globally.
// Each app has a distinct supervisor, and the PID tag rejects fork residue.
static _Atomic unsigned app_report_pid, app_report_classes, app_report_frames, app_report_domain;

// Extract the identifier immediately preceding " is undefined".
static void app_error_sym_name(const uint8_t *buf, size_t size, size_t start, char out[64]) {
    out[0] = 0;
    if (!buf || start >= size)
        return;
    const char marker[] = " is undefined";
    const size_t mlen = sizeof marker - 1;
    for (size_t pos = start; pos + mlen <= size; ++pos) {
        if (memcmp(buf + pos, marker, mlen))
            continue;
        size_t end = pos, begin = end;
        while (begin > start && end - begin < 60) {
            unsigned char c = buf[begin - 1];
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '$' || c == '-'))
                break;
            --begin;
        }
        size_t n = end - begin;
        if (n >= 1 && n <= 60) {
            memcpy(out, buf + begin, n);
            out[n] = 0;
            return;
        }
    }
}

// Extract only a strict [A-Za-z0-9_.+-]+.so token following "so name is ".
static void app_error_so_name(const uint8_t *buf, size_t size, size_t start, char out[80]) {
    out[0] = 0;
    if (!buf || start >= size)
        return;
    const char marker[] = "so name is ";
    const size_t mlen = sizeof marker - 1;
    for (size_t pos = start; pos + mlen <= size; ++pos) {
        if (memcmp(buf + pos, marker, mlen))
            continue;
        size_t p = pos + mlen, n = 0;
        while (p + n < size && n < 80) {
            unsigned char c = buf[p + n];
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '+' || c == '-'))
                break;
            ++n;
        }
        if (n >= 3 && n <= 79 && !memcmp(buf + p + n - 3, ".so", 3)) {
            memcpy(out, buf + p, n);
            out[n] = 0;
            return;
        }
    }
}

static void app_error_observe(const struct hilog_config *cfg, const struct datagram *packet,
                              size_t size, const struct hilog_event *e) {
    if (cfg->service || e->level < 6 || size > 16384 || !fl_spawn_app_image())
        return;
    unsigned tid = fl_signal_reader();
    if (app_errors.pid != packet->pid || app_errors.tid != tid) {
        app_errors.pid = packet->pid;
        app_errors.tid = tid;
        app_errors.seen = 0;
        app_errors.so_name[0] = 0;
        app_errors.sym[0] = 0;
    }
    // Skip header and tag. Compact argument frames can contain embedded NUL.
    size_t start_off = e->header + ((unsigned char)packet->data[3] >> 2);
    size_t off = start_off;
    while (off < size) {
        unsigned char c = packet->data[off];
        if (c >= 'A' && c <= 'z') {
            for (unsigned i = 0; i < sizeof app_error_classes / sizeof *app_error_classes; i++) {
                const char *key = app_error_classes[i];
                if (key[0] != c || (app_errors.seen & (1u << i)))
                    continue;
                size_t len = strlen(key);
                if (size - off >= len && !memcmp(packet->data + off, key, len))
                    app_errors.seen |= 1u << i;
            }
        }
        ++off;
    }
    if (atomic_load(&app_report_pid) != packet->pid) {
        atomic_store(&app_report_classes, 0);
        atomic_store(&app_report_frames, 0);
        atomic_store(&app_report_pid, packet->pid);
    }
    atomic_fetch_or(&app_report_classes, app_errors.seen);
    atomic_store(&app_report_domain, e->domain);
    atomic_fetch_add(&app_report_frames, 1);
    if (!app_errors.so_name[0])
        app_error_so_name((const uint8_t *)packet->data, size, start_off, app_errors.so_name);
    if (!app_errors.sym[0])
        app_error_sym_name((const uint8_t *)packet->data, size, start_off, app_errors.sym);
}

void fl_spawn_app_errors(unsigned pid, unsigned tid) {
    int local = app_errors.pid == pid && app_errors.tid == tid;
    unsigned classes = local ? app_errors.seen : 0;
    if (pid == tid && pid == atomic_load(&app_report_pid)) {
        unsigned frames = atomic_exchange(&app_report_frames, 0);
        classes |= atomic_exchange(&app_report_classes, 0);
        if (frames) {
            char line[144];
            int n = snprintf(line, sizeof line,
                             "FL_APP_ERROR_META pid=%u frames=%u last_domain=%x classes=%x\n",
                             pid, frames, atomic_load(&app_report_domain), classes);
            if (n > 0 && (size_t)n < sizeof line)
                zx_debug_write(line, (size_t)n);
        }
    }
    if (!classes)
        return;
    for (unsigned i = 0; i < sizeof app_error_classes / sizeof *app_error_classes; i++) {
        if (!(classes & (1u << i)))
            continue;
        char line[288];
        int n = snprintf(line, sizeof line, "FL_APP_ERROR_HINT pid=%u tid=%u class=%s so=%s sym=%s\n",
                         pid, tid, app_error_classes[i], local && app_errors.so_name[0] ? app_errors.so_name : "-",
                         local && app_errors.sym[0] ? app_errors.sym : "-");
        if (n > 0 && (size_t)n < sizeof line)
            zx_debug_write(line, (size_t)n);
    }
    if (local)
        memset(&app_errors, 0, sizeof app_errors);
}

static int push_error_code(const char *p, size_t n, int *code) {
    size_t i = 0;
    while (i < n && p[i] == ' ')
        ++i;
    int neg = i < n && p[i] == '-';
    i += neg;
    size_t start = i;
    int64_t value = 0;
    while (i < n && p[i] >= '0' && p[i] <= '9') {
        value = value * 10 + (p[i++] - '0');
        if (value > (int64_t)INT32_MAX + neg)
            return 0;
    }
    if (i == start || i - start > 10 || (i < n && p[i] && p[i] != ')' && p[i] != ',' && p[i] != ' '))
        return 0;
    *code = (int)(neg ? -value : value);
    return 1;
}

static void push_observe(const char *p, size_t size, unsigned pid) {
    static const struct { const char *marker, *stage; int numeric; } stages[] = {
        {"Emulator directly query trs with ucs", "emulator_trs", 0},
        {"Open dev random file fail", "random_open", 0},
        {"ReadDevRandom fail:", "random_read", 1},
        {"HksInitParamSet fail:", "hks_params_init", 1},
        {"HksAddParams fail:", "hks_params_add", 1},
        {"HksBuildParamSet fail:", "hks_params_build", 1},
        {"HksKeyExist fail:", "hks_exists", 1},
        {"HksGenerateKey fail:", "hks_generate", 1},
        {"HksInit session fail(", "hks_init", 1},
        {"HksFinish session fail:", "hks_finish", 1},
        {"InitAesGcmKey InitParamSet fail(", "aes_params", 1},
        {"fail to call HksKeyExist", "hks_exists", 0},
        {"fail to call HksGenerateKey", "hks_generate", 0},
        {"fail to call HksInit", "hks_init", 0},
        {"fail to call HksFinish", "hks_finish", 0},
        {"Failed to EncryptAesGcm", "encrypt", 0},
        {"Change work key file permission error", "file_mode", 0},
        {"Read and decrypt work key fail", "decrypt", 0},
        {"Encrypt and save work key fail", "encrypt_save", 0},
        {"Generate work key fail", "generate", 0},
        {"init work key fail", "work_key", 0},
        {"PushManagerInfrastructure init:", "infrastructure", 1},
        {"PushConnectionService init:", "connection", 1},
        {"PushMessageDistribute init:", "distribute", 1},
        {"PushOpenApi init:", "open_api", 1},
        {"Push manager service init fail", "exit", 0},
    };
    static _Atomic unsigned counts[2];
    if (!size || size > 16384)
        return;
    if (atomic_load(&counts[0]) >= 32 && atomic_load(&counts[1]) >= 64)
        return;
    const char *stage = NULL;
    int code = 0, known = 0;
    // The failure report may be embedded in a compact frame. Only classify
    // the five exact ROM descriptions following the fixed report prefix.
    static const char prefix[] = "PushManagerService init failed:";
    size_t len_prefix = sizeof prefix - 1;
    for (size_t i = 0; !stage && i + len_prefix < size; ++i) {
        if (p[i] != 'P' || memcmp(p + i, prefix, len_prefix))
            continue;
        const char *start = p + i + len_prefix;
        size_t left = size - i - len_prefix;
        const char *end = memchr(start, ')', left > 40 ? 40 : left);
        if (end)
            stage = push_init_failure(start, (size_t)(end - start) + 1, &code);
        known = stage != NULL;
    }
    for (size_t i = 0; !stage && i < sizeof stages / sizeof *stages; ++i) {
        size_t n = strlen(stages[i].marker);
        for (size_t j = 0; j + n <= size; ++j) {
            if (p[j] != stages[i].marker[0] || memcmp(p + j, stages[i].marker, n))
                continue;
            stage = stages[i].stage;
            known = stages[i].numeric && push_error_code(p + j + n, size - j - n, &code);
            break;
        }
    }
    const struct hilog_config probe = {.level = 3};
    struct hilog_event frame = {0};
    hilog_frame(&probe, (const uint8_t *)p, size, &frame);
    unsigned level = frame.level;
    if (!level && size >= 4 && size == ((uint8_t)p[0] | ((unsigned)(uint8_t)p[1] << 8)))
        level = ((uint8_t)p[2] >> 7) | ((p[3] & 3) << 1);
    if (!stage && level < 5)
        return;
    _Atomic unsigned *count = &counts[stage != NULL];
    unsigned limit = stage ? 64 : 32;
    if (atomic_load(count) >= limit || atomic_fetch_add(count, 1) >= limit)
        return;
    char line[160], error[16] = "na";
    if (known)
        snprintf(error, sizeof error, "%d", code);
    int len = snprintf(line, sizeof line, "FL_PUSH_LOG pid=%u tid=%u bytes=%zu hdr=%u dom=%x lvl=%u stage=%s err=%s\n",
                       pid, fl_signal_reader(), size, (unsigned)frame.header, frame.domain, level,
                       stage ? stage : "unknown", error);
    if (len > 0 && (size_t)len < sizeof line) {
        zx_handle_t sink = fl_hilog_sink ? fl_hilog_sink() : ZX_HANDLE_INVALID;
        if (!sink || zx_debuglog_write(sink, 0, line, (size_t)len))
            zx_debug_write(line, (size_t)len);
    }
}


// Composer VDI HDM diagnostics: VDI logs through HiLogPrintDict with
// domain 0x0d0014a0 (HDM[dumd] and HDM[cmdlist]) or 0x0d0014b1. Dict frames
// do not embed the format string text; they carry the library build-id
// word and the format string offset relative to the _hilog_ pool base
// (VA 0x31c in libdisplay_composer_vdi_impl.z.so). Resolve those offsets
// offline and write directly to serial so failures cannot get lost in
// the hilog ring buffer.
static const struct { uint32_t off; const char *fmt; } hilog_vdi_fmts[] = {
    {0x7aeu, "DoGenNetworkCmd:55: network->prePipelines is empty"},
    {0x7e1u, "DoGenNetworkCmdAcc:25: network->prePipelines is empty"},
    {0x817u, "SetOprData:88: [SDMA]nextOprDatas is empty"},
    {0x842u, "SetOprData:57: mDmAddr is nullptr or nextOprDatas is empty"},
    {0x87du, "SetOprData:89: [OV]preOprData is nullptr or nextOprDatas is empty"},
    {0x8bfu, "SetDmData:156: mDmAddr or preOprData is nullptr or nextOprDatas is empty"},
    {0x908u, "SetDmData:66: nextOprDatas is empty"},
    {0x92cu, "SetDmData:73: nextOprDatas is empty"},
    {0x1a8cu, "RequestOpr:121: RequestOpr OprId 0x%{public}x"},
    {0x226cu, "MapDispIova:108: shareFd=%{public}d size=0x%{public}lx"},
    {0x286eu, "SetDmData:72: [ITFSW]: SceneId = %{public}d input rect(%{public}d, %{public}d), format = 0x%{public}x, neededCaps=%{public}lx"},
    {0x2c34u, "SetDmData:298: [SDMA]Sdma out: Rect[l t r b]=[%{public}d %{public}d %{public}d %{public}d] format=%{public}d layer num = %{public}d, neededCaps=%{public}#lx"},
    {0x2e00u, "Booking:53: sceneType is over max"},
    {0x36c5u, "RequestOpr:164: request opr type is(%{public}d), not ov"},
    {0x4276u, "Booking:247: request lbuf fail user_type=%{public}d conn_num=%{public}u"},
    {0x42beu, "Booking:90: request lbuf fail user_type=%{public}d conn_num=%{public}u"},
    {0x4305u, "Booking:236: request from kernel succ, all lbuf demand is satisfied, node_num=%{public}u"},
    {0x435eu, "Booking:85: request from kernel succ, all lbuf demand is satisfied, node_num=%{public}u"},
    {0x4477u, "Booking:51: Lbuf Booking: displayId=%{public}li sceneId=%{public}d sceneType=%{public}d, sceneLb1Num=%{public}u"},
    {0x49d3u, "Create:54: alloc mem fail, size=%{public}u"},
    {0x4f33u, "GetPostPipeSearchOprOrder:65: get opr order failed WBType=%{public}u"},
    {0x4f78u, "GetPostPipeStartOpr:435: get opr order failed WBType=%{public}u"},
    {0x4fffu, "SetOprData:85: [SDMA]layer[%{public}lu] DmLayerId=%{public}u format=%{public}d transform=%{public}d postTransform=%{public}d srcRect[l t r b]=[%{public}d %{public}d %{public}d %{public}d] dstRect[l t r b]=[%{public}d %{public}d %{public}d %{public}d] stride=%{public}u"},
    {0x5560u, "Release:116: vir addr is null id=%{public}d mMode=%{public}u mSceneId=%{public}u"},
    {0x55b1u, "Create:40: id=%{public}d mMode=%{public}u mSceneId=%{public}u"},
    {0x55efu, "Release:110: id=%{public}d mMode=%{public}u mSceneId=%{public}u"},
    {0x5856u, "Booking:255: %{public}s booking: mHwPoolId=%{public}d mHwNodeId=%{public}d mUsedLb=%{public}u"},
    {0x684eu, "Booking:59: sceneType is nullptr, type is %{public}u"},
    {0x6959u, "Booking:53: sceneType is nullptr, type is %{public}u"},
    {0x87b0u, "Create:46: offset size is invalid, client.offset=%{public}lx node_size: %{public}u"},
    {0x88a9u, "Release:85: release cmdlist node failed, id: %{public}u"},
    {0x902du, "SetOprData:34: [ITFSW]: mCfgAddrVec.size=%{public}zu nextOprDatas.size=%{public}zu"},
    {0x9080u, "SetOprData:38: mCfgAddrVec.size=%{public}zu nextOprDatas.size=%{public}zu"},
    {0x90cau, "SetOprData:34: mCfgAddrVec.size=%{public}zu nextOprDatas.size=%{public}zu"},
    {0x914bu, "RequestCfgClient:148: oprCfgSizeVec.size=%{public}zu not equals cfgAddrVec.size=%{public}zu"},
    {0x91a7u, "SetCfgClient:231: oprCfgSizeVec.size=%{public}zu not equals cfgAddrVec.size=%{public}zu"},
    {0x95ceu, "SetOprData:54: hdr nextOprDatas.size()=%{public}zu"},
    {0x9601u, "SetOprData:86: [OV] nextOprDatas.size()=%{public}zu"},
    {0x9c42u, "GenPipelineCmd:91: oprCount = %{public}zu"},
    {0x9cfeu, "GenOprCmdAcc:105: mOprId=%{public}d nextOprCmdGens size = %{public}zu"},
    {0x9d44u, "GenOprCmd:60: mOprId=%{public}d nextOprCmdGens size = %{public}zu"},
    {0xa0b7u, "DoGenNetworkCmd:50: disp%{public}lu"},
    {0xa0dbu, "DoGenNetworkCmdAcc:20: disp%{public}lu"},
    {0xb3c4u, "SetOprData:33: [WCH] wch%{public}d is not support"},
    {0xbc3eu, "RequestCfgClient:142: oprCfgSizeVec is 0, no need to request CFG client"},
    {0xbc86u, "SetCfgClient:225: oprCfgSizeVec is 0, no need to set CFG client"},
    {0xc12fu, "GenPrePipelineCmd:130: acc has been appendInfo skip it"},
    {0xc166u, "GenOprCmd:194: acc has been linkd cfg node skip it"},
    {0xca6eu, "Booking:73: booking oprType=%{public}d from %{public}s"},
    {0xcb0au, "BookingNodeFromPool:85: got lbuf [pool-node:lb]=[%{public}d-%{public}d:%{public}u] from %{public}s"},
    {0xd578u, "RequestOpr:124: Prenegotiation requestOpr bypass"},
    {0xdea8u, "AppendInfo:392: opr cmd generator is nullptr"},
    {0xdf4fu, "SetOprData:39: base layer is nullptr"},
    {0xe121u, "GenPostPipelineCmd:150: postPipeline->blockLayer is nullptr"},
    {0xe15du, "GenPrePipelineCmd:113: prePipeline->blockLayer is nullptr"},
    {0xe568u, "GenPostPipelineCmd:145: postPipeline is nullptr"},
    {0xe598u, "GenPrePipelineCmd:108: prePipeline is nullptr"},
    {0xe8fcu, "SetDmData:231: [SDMA]layer[%{public}lu] mHandle is nullptr"},
    {0xe937u, "SetCfgClient:238: curNode is nullptr"},
    {0xe95cu, "LinkCfgClient:169: sceneNode or dmNode is nullptr"},
    {0x1053bu, "Release:121: id=%{public}d type=%{public}u mSceneId=%{public}u mBufferSize=%{public}u mMemSize=%{public}u mHeaderDmaAddr=0x%{public}lx mHeaderVirAddr=%{public}p"},
    {0x105dcu, "Create:60: id=%{public}d type=%{public}u mSceneId=%{public}u mBufferSize=%{public}u mMemSize=%{public}u mHeaderDmaAddr=0x%{public}lx mHeaderVirAddr=%{public}p"},
    {0x1067bu, "Release:77: id: %{public}d type: %{public}u, scene_id: %{public}u, node_size: %{public}u mHeaderDmaAddr=0x%{public}lx mHeaderVirAddr=%{public}p"},
    {0x1070bu, "Create:55: id: %{public}d type: %{public}u, scene_id: %{public}u, node_size: %{public}u mHeaderDmaAddr=0x%{public}lx mHeaderVirAddr=%{public}p"},
    {0x1079au, "RequestDmClient:267: mSceneId=%{public}d mSceneMode=%{public}d mSceneType=%{public}d dmParam=%{public}p"},
    {0x10a74u, "SetDmData:54: [ITFSW]: ins=%{public}d not support clip"},
    {0x10d11u, "SetCfgClient:218: mCfgNodeVec's size=%{public}zu is non-zero"},
    {0x1179fu, "InitOprCmd:75: mOprFactory is null"},
    {0x11f3fu, "RequestReuseCfgClient:66: sceneId=%{public}d request cmdlist node for opr=%{public}#x fail"},
    {0x11f9au, "RequestCfgRegClient:285: cfgClient new fail"},
    {0x11fc6u, "RequestDmClient:262: DM Client new fail"},
    {0x11feeu, "RequestSceneClient:216: SceneClientHeader new fail"},
    {0x12216u, "DoGenNetworkCmdAcc:40: set dm client fail"},
    {0x12240u, "DoGenNetworkCmdAcc:46: set cfg reg client fail"},
    {0x1226fu, "DoGenNetworkCmdAcc:34: set scene client fail"},
    {0x13649u, "Release:59: release opr fail"},
    {0x13666u, "BuildBlockPostPipeline:57: get post layer[%{public}lu] oprIdVector fail"},
    {0x136aeu, "BuildBlockPrePipeline:181: get pre layer[%{public}lu] oprIdVector fail"},
    {0x136f5u, "BuildBlockPrePipeline:187: new DisplayLayer fail"},
    {0x13760u, "BuildBlockPostPipeline:63: new WbLayer fail"},
    {0x13b0fu, "SetDmData:257: [SDMA]layer[%{public}lu] set clip info fail"},
    {0x13cfeu, "GenOprCmd:48: Set Opr Data Common Info fail"},
    {0x13d2au, "GenOprCmdAcc:93: Set Opr Data Common Info fail"},
    {0x13dd5u, "RequestOpr:129: RES_REQUEST_OPR ioctl fail"},
    {0x14242u, "CalcPostPipLbuf:166: post pipeline calc opr index=%{public}zu lbuf fail"},
    {0x1428au, "CalcPrePipLbuf:152: pre pipeline calc opr index=%{public}zu lbuf fail"},
    {0x145bdu, "DoGenNetworkCmd:106: generate post pipeline fail"},
    {0x145eeu, "DoGenNetworkCmdAcc:72: generate post pipeline fail"},
    {0x14621u, "GetPostPipeline:110: generate post pipeline fail"},
    {0x14652u, "GetPostPipeline:103: layer[%{public}lu] generate pipeline fail"},
    {0x14acbu, "Booking:57: booking oprType %{public}d fail"},
    {0x14ba0u, "DoGenNetworkCmd:87: generator pre pipeline cmd fail"},
    {0x14bd4u, "DoGenNetworkCmdAcc:57: generator pre pipeline cmd fail"},
    {0x14d24u, "SetOprDataAcc:538: SetDmLayerAddrAcc fail"},
    {0x14d4eu, "MapDispIova:106: map disp iova fail"},
    {0x14d72u, "SetOprData:62: SetOprData fail"},
    {0x14dc4u, "Booking:223: BookingNodes %{public}zu: [curOpr-nxtOpr:lb]=[%{public}#x-%{public}#x:%{public}u] fail"},
    {0x14e28u, "Booking:72: BookingNodes %{public}zu: [curOpr-nxtOpr:lb]=[%{public}#x-%{public}#x:%{public}u] fail"},
    {0x163d5u, "Booking:115: %{public}s cannot book Lbuf"},
    {0x1927cu, "Release:122: mBusyStateRefCnt=%{public}d mOprId type = %{public}d, ins = %{public}d cannot release"},
    {0x19861u, "GenPipelineCmd:86: No opr in prePipeline"},
    {0x1a2c4u, "Release:54: [Release]Opr_type(%{public}d) ins (%{public}d) isn't sharedResource"},
    {0x1a5a5u, "Booking:85: %{public}s cannot book oprType%{public}d"},
    {0x1bc21u, "Booking:66: Booking Lbuf: userType=%{public}d displayId=%{public}li sceneId=%{public}d sceneType=%{public}d"},
    {0x1bc8du, "Booking:33: Booking Lbuf: userType=%{public}d displayId=%{public}li sceneId=%{public}d sceneType=%{public}d"},
    {0x1bcf9u, "Booking:61: Booking Lbuf: userType=%{public}d displayId=%{public}li sceneId=%{public}d sceneType=%{public}d"},
    {0x1bd65u, "Booking:28: Booking Lbuf Ver10: userType=%{public}d displayId=%{public}li sceneId=%{public}d sceneType=%{public}d"},
    {0x1c46du, "Booking:262: %{public}s booking fail: cannot find mHwPoolId=%{public}d"},
    {0x1c6c7u, "Booking:268: %{public}s booking fail: cannot find mHwNodeId=%{public}d"},
    {0x1ccf5u, "SetDmData:183: HdrLayer type =%{public}d"},
    {0x1e6cdu, "SetOprData:78: endItemIdx is %{public}d, endSubIdx is %{public}d"},
    {0x1f57cu, "UpdateRequestLbufInfo:67: conn_num will be greater than %{public}d"},
    {0x20da5u, "Release:127: Release mOprId type = %{public}d, ins = %{public}d"},
    {0x21fb2u, "SetDmData:118: [DPP]: input rect(%{public}d, %{public}d), format = 0x%{public}x, SceneId = %{public}d"},
    {0x22018u, "SetDmData:105: [DSC]: input rect(%{public}d, %{public}d), format = 0x%{public}x, SceneId = %{public}d"},
    {0x23309u, "Booking:80: no need to request lbuf, no connection found"},
    {0x248e4u, "Release:116: mOprId type = %{public}d, ins = %{public}d has been released"},
    {0x24defu, "GenOprCmd:205: Link CFG client failed"},
    {0x2518au, "BuildBlockPrePipeline:195: layer[%{public}lu] calc src align rect failed"},
    {0x254bdu, "DoGenNetworkCmd:99: get start search opr failed"},
    {0x254edu, "DoGenNetworkCmdAcc:66: get start search opr failed"},
    {0x2595cu, "GenOprCmd:176: get Opr=%{public}#x cmd generate failed"},
    {0x25993u, "GenOprCmd:191: Opr cmd generate failed"},
    {0x259bau, "GenOprCmd:200: Opr cmd generate failed"},
    {0x25b15u, "GetPostPipeline:96: layer[%{public}lu] get postpipeline first&last oprid failed"},
    {0x25d7cu, "SetOprData:72: ARSR SetDmData failed"},
    {0x25da1u, "SetOprData:45: DPP SetDmData failed"},
    {0x25dc5u, "SetOprData:51: VSCF SetDmData failed"},
    {0x25deau, "SetOprData:41: CLD SetDmData failed"},
    {0x2612eu, "Booking:231: no need to request from kernel, all lbuf demand is satisfied"},
    {0x2659eu, "Booking:115: request opr [%{public}d:%{public}d] from opr factory succ"},
    {0x2693cu, "Booking:93: request opr [%{public}d:%{public}d] from recyclingPool succ"},
    {0x26984u, "Booking:104: request opr [%{public}d:%{public}d] from dispRecyclingPool succ"},
    {0x269d1u, "Booking:83: request opr [%{public}d:%{public}d] from workingPool succ"},
    {0x26a17u, "Booking:75: request opr [%{public}d:%{public}d] from bookedPool succ"},
    {0x26b42u, "BookingNodes:141: request lbuf [curOpr-nxtOpr:lb]=[%{public}#x-%{public}#x:%{public}u] succ"},
    {0x26b9eu, "BookingNodes:160: request lbuf [curOpr-nxtOpr:lb]=[%{public}#x-%{public}#x:%{public}u] succ"},
    {0x26ed7u, "InitOpr:110: oprType.[opr_type opr_count opr_id_ptr]=[%{public}u %{public}u %{public}lx]"},
    {0x27012u, "UpdateRequestLbufInfo:57: conn_num=%{public}u input:[cur_opr-nxt_opr:lb]=[%{public}#x-%{public}#x:%{public}u]"},
    {0x2992bu, "BuildBlockPrePipeline:208: block layer[%{public}lu] dmLayerIdx=%{public}u DisplayId=%{public}lisrcRect[%{public}d %{public}d %{public}d %{public}d] dstRect[%{public}d %{public}d %{public}d %{public}d]"},
    {0x29a86u, "BuildBlockPostPipeline:93: postLayer final: srcRect[%{public}d %{public}d %{public}d %{public}d] dstRect[%{public}d %{public}d %{public}d %{public}d]"},
    {0x29b1cu, "BuildBlockPostPipeline:114: postLayer final: srcRect[%{public}d %{public}d %{public}d %{public}d] dstRect[%{public}d %{public}d %{public}d %{public}d] GetDstRect[%{public}d %{public}d %{public}d %{public}d]"},
    {0x2ac4bu, "SetOprData:41: [WCH] transform=%{public}d srcRect[l t r b]=[%{public}d %{public}d %{public}d %{public}d] dstRect[l t r b]=[%{public}d %{public}d %{public}d %{public}d]"},
    {0x2acf3u, "SetOprData:100: [SDMA] srcRect[l t r b]=[%{public}d %{public}d %{public}d %{public}d]"},
    {0x2af7bu, "GenOprCmd:75: pre out rect [%{public}d %{public}d %{public}d %{public}d]"},
    {0x2afc4u, "GenOprCmdAcc:120: pre out rect [%{public}d %{public}d %{public}d %{public}d]"},
    {0x2c2aeu, "SetDmData:116: dmIndex is over DM_SCL_NUM"},
    {0x2cb98u, "GenPostPipelineCmd:142: GenPostPipelineCmd start ================>"},
    {0x2cbdbu, "GenPrePipelineCmd:117: LayerId %{public}lu GenPrePipelineCmd start ================>"},
    {0x2d4c2u, "InitOpr:100: opr_type(%{public}u) oprs count is 0"},
    {0x2e89cu, "SetDmData:272: [SDMA]DIM layer needn't config sdma addr & stride."},
    {0x2e8deu, "SetOprDataAcc:522: [SDMA] DIM layer needn't config sdma addr & stride."},
    {0x30872u, "SetOprData:36: ++++"},
    {0x3140fu, "InitOpr:113: RES_INIT_OPR ioctl fail, opr_type(%{public}u)"},
    {0x31d30u, "Create:36: request client failed, cmd: %{public}#x, type: %{public}u, scene_id: %{public}u, node_size: %{public}u!"},
    {0x32d34u, "Append:124: CmdlistHwNode append fail!"},
    {0x32d5bu, "CreateNode:105: not initial!"},
    {0x333eau, "Create:47: size=%{public}#x is not 128bit aligned or out of range!"},
    {0x3381eu, "Append:119: do not build!"},
    {0x3389du, "Release:145: do not build!"},
    {0x33ac6u, "Flush:300: do not build!"},
    {0x33fd1u, "Flush:101: flush cmdlist id:%{public}u, scene_id:%{public}u node failed!"},
    {0x3401au, "CreateNode:116: create scene node failed!"},
    {0x34044u, "CreateNode:124: append scene node failed!"},
};

static int hilog_hdm_domain(uint32_t d) {
    return d == 0x0d0014a0u || d == 0x0d0014b1u || d == 0x14a0u || d == 0x14b1u;
}

// Fallback printable summary for payloads where two runs >= 6 chars do not
// suffice (short fragments, binary-separated tokens). Always NUL-terminates.
static int hilog_hdm_summary(const uint8_t *p, size_t n, char *out, size_t cap) {
    if (!cap)
        return 0;
    out[0] = 0;
    if (p && n >= 6 && hilog_printable_summary(p, n, out, cap) > 0)
        return (int)strlen(out);
    if (!p || cap < 2)
        return 0;
    size_t pos = 0, i = 0;
    unsigned runs = 0;
    while (i < n && pos + 4 < cap && runs < 4) {
        while (i < n && (p[i] < 32 || p[i] > 126))
            ++i;
        size_t s = i;
        while (i < n && p[i] >= 32 && p[i] <= 126)
            ++i;
        size_t len = i - s;
        if (len >= 3) {
            if (runs)
                out[pos++] = '|';
            size_t take = len > 40 ? 40 : len;
            if (take > cap - 1 - pos)
                take = cap - 1 - pos;
            memcpy(out + pos, p + s, take);
            pos += take;
            ++runs;
        }
    }
    out[pos] = 0;
    return (int)pos;
}

// Decode one integer field (5 initial bits, 7-bit continuation groups).
static size_t hilog_hdm_uint_masked(const uint8_t *p, size_t n, unsigned type_bits,
                                    unsigned *out) {
    if (!n || (p[0] & 0xc0) != type_bits)
        return 0;
    unsigned value = p[0] & 31;
    size_t i = 1;
    if (p[0] & 32) {
        for (unsigned shift = 5; ; shift += 7) {
            if (i == n || shift > 26 || (shift == 26 && p[i] > 63))
                return 0;
            unsigned b = p[i++];
            value |= (b & 127) << shift;
            if (!(b & 128)) {
                if (!b)
                    return 0;
                break;
            }
        }
    }
    *out = value;
    return i;
}

static size_t hilog_hdm_uint(const uint8_t *p, size_t n, unsigned *out) {
    return hilog_hdm_uint_masked(p, n, 0, out);
}

static const char *hilog_vdi_find_fmt(uint32_t off) {
    size_t lo = 0, hi = sizeof hilog_vdi_fmts / sizeof *hilog_vdi_fmts;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (hilog_vdi_fmts[mid].off < off)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo < sizeof hilog_vdi_fmts / sizeof *hilog_vdi_fmts && hilog_vdi_fmts[lo].off == off)
        return hilog_vdi_fmts[lo].fmt;
    return NULL;
}

static void hilog_hdm_emit(const struct hilog_event *ev, const uint8_t *pkt, size_t size) {
    static unsigned count_a0, count_b1;
    uint32_t dom0 = ev->domain;
    unsigned *budget = (dom0 == 0x0d0014b1u || dom0 == 0x14b1u) ? &count_b1 : &count_a0;
    unsigned cap = budget == &count_b1 ? 64u : 192u;
    if (ev->header >= size || size < 4)
        return;
    uint32_t dom = ev->domain;
    if (dom == 0x14a0u)
        dom = 0x0d0014a0u;
    else if (dom == 0x14b1u)
        dom = 0x0d0014b1u;
    unsigned fields = pkt[2] | ((unsigned)pkt[3] << 8);
    size_t tag = fields >> 10;
    size_t off = ev->header + tag;
    if (ev->header == 32 && (pkt[31] & 0x20))
        off += 16;
    if (off > size)
        off = ev->header;

    const uint8_t *pay = pkt + off;
    size_t pn = size - off;
    char body[300];
    body[0] = 0;
    unsigned module = 0, fmt_off = 0;
    size_t a = hilog_hdm_uint(pay, pn, &module);
    size_t b = a ? hilog_hdm_uint(pay + a, pn - a, &fmt_off) : 0;
    // The current HDM dictionary only needs the format offset to
    // identify a rule. Never include its argument payload in this trace.
    if (b && module == 0xd8f045e1u && dom == 0x0d0014a0u && ev->level <= 4 &&
        !hilog_vdi_find_fmt(fmt_off)) {
        static _Atomic unsigned seen[1024];
        if (fmt_off >= 0x35a8au)
            return;
        unsigned word = fmt_off + 1;
        for (unsigned i = 0; i < 16; ++i) {
            unsigned index = ((word * 2654435761u >> 22) + i) & 1023u;
            unsigned empty = 0;
            if (atomic_compare_exchange_strong(&seen[index], &empty, word)) {
                char line[128];
                int len = snprintf(line, sizeof line,
                    "FL_HDM_RULE pid=%u tid=%u lvl=%u mod=%x off=%x\n",
                    ev->pid, ev->tid, (unsigned)ev->level, module, fmt_off);
                if (len > 0 && (size_t)len < sizeof line)
                    zx_debug_write(line, (size_t)len);
                break;
            }
            if (empty == word)
                break;
        }
        return;
    }
    if (*budget >= cap)
        return;
    const char *fmt = (b && module == 0xd8f045e1u) ? hilog_vdi_find_fmt(fmt_off) : NULL;
    char hexbuf[2 * 32 + 1];
    size_t hx = 0;
    size_t hex_start = fmt ? a + b : 0;
    size_t hex_cap = fmt ? 24 : 32;
    for (size_t i = hex_start; i < pn && i < hex_start + hex_cap; ++i) {
        static const char hd[] = "0123456789abcdef";
        hexbuf[hx++] = hd[pay[i] >> 4];
        hexbuf[hx++] = hd[pay[i] & 15];
    }
    hexbuf[hx] = 0;
    char strbuf[120];
    strbuf[0] = 0;
    if (!fmt && pn >= 2 && (pay[0] & 0xc0) == 0x40) {
        unsigned slen = 0;
        size_t su = hilog_hdm_uint_masked(pay, pn, 0x40, &slen);
        if (su && slen && slen <= pn - su) {
            size_t k = 0;
            for (; k < slen && k < sizeof strbuf - 1; ++k)
                strbuf[k] = (pay[su + k] >= 32 && pay[su + k] <= 126) ? (char)pay[su + k] : '.';
            strbuf[k] = 0;
        }
    }
    if (fmt) {
        int n = snprintf(body, sizeof body, "off=%x fmt=%.104s hex=%s", fmt_off, fmt, hexbuf);
        if (n < 0 || (size_t)n >= sizeof body)
            body[sizeof body - 1] = 0;
    } else if (strbuf[0]) {
        int n = snprintf(body, sizeof body, "mod=%x off=%x slen_fmt=%s hex=%s", module, fmt_off,
                         strbuf, hexbuf);
        if (n < 0 || (size_t)n >= sizeof body)
            body[sizeof body - 1] = 0;
    } else {
        char text[120];
        hilog_hdm_summary(pay, pn, text, sizeof text);
        int n = snprintf(body, sizeof body, "mod=%x off=%x hex=%s %.60s", module, fmt_off, hexbuf, text);
        if (n < 0 || (size_t)n >= sizeof body)
            body[sizeof body - 1] = 0;
    }
    char line[380];
    int len = snprintf(line, sizeof line, "FL_HDM_LOG pid=%u tid=%u dom=%x lvl=%u %s\n",
                       ev->pid, ev->tid, dom, (unsigned)ev->level, body);
    if (len > 0 && (size_t)len < sizeof line) {
        ++*budget;
        zx_debug_write(line, (size_t)len);
    }
}

// Structural hilog frame parse without level threshold gating so level-4 INFO
// or non-standard frames on HDM domains are still decoded for diagnostics.
static int hilog_parse_relaxed(const uint8_t *p, size_t n, struct hilog_event *ev) {
    if (!p || n < 29 || n > 65536 || (size_t)(p[0] | ((unsigned)p[1] << 8)) != n)
        return 0;
    unsigned fields = p[2] | ((unsigned)p[3] << 8);
    unsigned tag = fields >> 10, type = (fields >> 3) & 15;
    if (!tag || tag > 64)
        return 0;
    unsigned header = 0;
    if (n >= 32 + tag && !p[31 + tag] && !memchr(p + 32, 0, tag - 1))
        header = 32;
    else if (n >= 28 + tag && !p[27 + tag] && !memchr(p + 28, 0, tag - 1))
        header = 28;
    else
        return 0;
    uint32_t dw;
    memcpy(&dw, p + header - 4, 4);
    uint32_t dom = (dw & 0xffffffu) | (type ? 0x0d000000u : 0);
    *ev = (struct hilog_event){.domain = dom, .type = (uint8_t)type,
                               .level = (uint8_t)((fields >> 7) & 7), .header = (uint8_t)header};
    return 1;
}

// Both the connected HiLog socket and inherited unclassified descriptors
// use the same boot filters. No application payload is forwarded.
static struct hilog_config hilog_sender_config(void) {
    static struct hilog_config cfg = {.magic = {'H','L','G','1'}, .level = 6};
    static int loaded;
    if (!loaded) {
        loaded = 1;
        if ((fl_hilog_boot && fl_hilog_boot(&cfg, sizeof cfg) < 0) || !hilog_config_valid(&cfg))
            cfg.level = 0;
    }
    return cfg;
}
static int scene_target(const char *ctx) {
    if (!strcmp(ctx, "u:r:sceneboard_hap:s0"))
        return 1;
    if (strcmp(ctx, "u:r:normal_hap:s0"))
        return 0;
    const char *root = guest_fs_root();
    const char *base = root ? strrchr(root, '/') : NULL;
    return base && !strcmp(base, "/com.ohos.settingsdata") ? 2 : 0;
}
static void scene_startup_hint(const uint8_t *, size_t, unsigned,
                               const struct hilog_event *, int);

// Startup guide and media service share the player startup path. Only
// report dictionary coordinates and fixed categories, never argument values.
static void player_log_hint(const uint8_t *data, size_t size, unsigned pid,
                            const struct hilog_event *event) {
    const char *domain = guest_domain();
    int guide = !strcmp(domain, "u:r:hwstartupguide_hap:s0");
    if (!guide && strcmp(domain, "u:r:media_service:s0") && strcmp(domain, "u:r:av_codec_service:s0"))
        return;
    // The boot animation exercises CodecServer well before StartupGuide.
    if (size < 32 || size > 16384 || (zx_clock_get_monotonic() < 120000000000LL &&
        strcmp(domain, "u:r:av_codec_service:s0")))
        return;
    size_t pos = event->header + (data[3] >> 2);
    if (event->header == 32 && (data[31] & 0x20))
        pos += 16;
    if (pos >= size)
        return;
    static const char *const terms[] = {
        "showNextPage not ready", "showNextPage", "last key handleNextButtonClick",
        "click next button.", "handleNextButtonClick", "INIT_CONTROLLER_ARRAY_READY",
        "boot completed!", "bootCompletedMonitor", "videoPlayDelayTime", "onPrepared",
        "Media configuration initialized successfully.", "Failed to parse the media configuration JSON file.",
        "Ccm media config load error.", "get media resource success", "getStringByFile failed.",
        "getStringByFile error", "getStringByFile of ", "getLottieData error",
        "getLottieData return", "getStringByFile. get resourceManager from ability",
        "getStringByFile. get resourceManager from component", "getStringByFile start",
        "media_configs.json", "page_configs.json", "mediaPath", "RawFileUtil", "register mediaPlayerEvent fail",
        "get video data by name failed", "GetMediaFileInfo failed", "Open hap file failed",
        "GetRawFD", "SetSource failed", "SetSource", "PrepareAsync", "PrepareSurface",
        "Not a valid source", "RawFile", "rawfile", "onStart", "onError", "Video", "Player", "Surface", "Decoder",
        "isNeedScrolEnd: ", "initEnhanceServiceList error.", "aboutToAppear size:",
        "set component loader ", "refreshUI with refreshId: ", "init enhance_service_list size: ",
        "Codec", "permission denied", "timeout", "failed", "error"
    };
    char summary[192] = {0};
    hilog_printable_summary(data + pos, size - pos, summary, sizeof summary);
    unsigned i = 0;
    const unsigned count = sizeof terms / sizeof *terms;
    while (i < count && !strstr(summary, terms[i]))
        ++i;
    static _Atomic unsigned samples[sizeof terms / sizeof *terms + 1][2];
    unsigned n = atomic_fetch_add(&samples[i][event->level >= 5], 1) + 1;
    if (n > (i == count ? 128u : 16u) && (n & (n - 1)))
        return;
    unsigned module = 0, fmt = 0;
    size_t a = hilog_hdm_uint(data + pos, size - pos, &module);
    size_t b = a ? hilog_hdm_uint(data + pos + a, size - pos - a, &fmt) : 0;
    char line[192];
    int len = snprintf(line, sizeof line,
        "FL_PLAYER_LOG pid=%u tid=%u ms=%ld level=%u domain=%x module=%x fmt=%x kind=%s n=%u\n",
        pid, fl_signal_reader(), (long)(zx_clock_get_monotonic() / 1000000), event->level,
        event->domain, b && a >= 4 ? module : 0, b && a >= 4 ? fmt : 0, i < count ? terms[i] : "-", n);
    if (len > 0 && (size_t)len < sizeof line)
        zx_debug_write(line, (size_t)len);
}

// Only record fixed render lifecycle categories. Do not print names or log arguments.
static void render_log_hint(const uint8_t *data, size_t size, unsigned pid,
                            const struct hilog_event *event) {
    if (size < 32 || size > 16384 || strcmp(guest_domain(), "u:r:render_service:s0"))
        return;
    size_t pos = event->header + (data[3] >> 2);
    if (event->header == 32 && (data[31] & 0x20))
        pos += 16;
    if (pos >= size)
        return;
    static const char *const patterns[] = {
        "CanvasDrawing PostPlayback", "NotifyUIStartingWindow", "into disappearingChildren",
        "RemoveFromTree", "RemoveChild", "StartingWindow", "DrawCurtainScreen"
    };
    static _Atomic unsigned count[sizeof patterns / sizeof *patterns];
    char summary[256] = {0};
    hilog_printable_summary(data + pos, size - pos, summary, sizeof summary);
    for (unsigned i = 0; i < sizeof patterns / sizeof *patterns; ++i) {
        if (!strstr(summary, patterns[i]))
            continue;
        unsigned n = atomic_fetch_add(&count[i], 1) + 1;
        if (n > 48 && (n & (n - 1)))
            return;
        char line[168];
        int bytes = snprintf(line, sizeof line,
            "FL_RS_LOG pid=%u tid=%u ms=%ld kind=%u level=%u n=%u\n", pid,
            fl_signal_reader(), (long)(zx_clock_get_monotonic() / 1000000), i, event->level, n);
        if (bytes > 0 && (size_t)bytes < sizeof line)
            zx_debug_write(line, (size_t)bytes);
        return;
    }
}

static int hilog_bytes_have(const uint8_t *p, size_t n, const char *needle);

enum { HILOG_TAIL_N = 64 };
static struct { unsigned pid, tid, level, domain; char text[200]; } hilog_tail[HILOG_TAIL_N];
static unsigned hilog_tail_pos;

// nwebspawn children can fail before the structured ArkWeb logger starts.
// Only emit fixed tokens, never the message, its arguments or guest paths.
static void web_gpu_hint(const uint8_t *pkt, size_t size, unsigned pid) {
    int client = 0;
#ifdef FL_WEB_POLL_TRACE
    client = pid && atomic_load_explicit(&web_client_pid, memory_order_relaxed) == pid;
#endif
    if ((!client && (!exe_path || strcmp(exe_path, "/system/bin/nwebspawn"))) || size > 16384)
        return;
    static const char *const kinds[] = {
        "eglInitialize", "eglGetDisplay", "eglCreateContext", "eglChooseConfig",
        "EGL_NOT_INITIALIZED", "EGL_BAD_ATTRIBUTE", "EGL_BAD_ALLOC",
        "EGL_BAD_MATCH", "EGL_BAD_CONFIG", "EGL_BAD_CONTEXT", "EGL_BAD_PARAMETER", "EGL_BAD_", "GLDisplay", "GLContext",
        "InitializeGL", "Vulkan", "Failed to load", "failed to load", "GpuInit",
        "gpu_init.cc", "gpu_main.cc", "gpu_child_thread", "GPU process",
        "gpu_service_impl", "GpuChannel", "SharedContext", "Mojo", "mojo/",
        "Channel error", "Lost connection", "libEGL", "libGLES", "libgbm",
        "VSync", "Vsync", "vsync", "BeginFrame", "Compositor", "FrameSink",
        "Surface", "SwapBuffers", "ContextLost", "SharedImage", "Raster",
        "gpu_channel", "context_provider", "output_surface", "eglMakeCurrent",
        "Failed to create", "failed to create", "GL_INVALID", "GpuMemoryBuffer"
    };
    static _Atomic unsigned counts[sizeof kinds / sizeof *kinds];
    for (unsigned i = 0; i < sizeof kinds / sizeof *kinds; ++i) {
        if (atomic_load_explicit(&counts[i], memory_order_relaxed) >= 4 ||
            !hilog_bytes_have(pkt, size, kinds[i]))
            continue;
        unsigned n = atomic_fetch_add_explicit(&counts[i], 1, memory_order_relaxed);
        if (n >= 4)
            continue;
        char line[112];
        int len = snprintf(line, sizeof line, "FL_WEB_GPU_HINT pid=%u kind=[%s] n=%u\n",
                           pid, kinds[i], n + 1);
        if (len > 0 && (size_t)len < sizeof line)
            zx_debug_write(line, (size_t)len);
    }
}

static void hilog_tail_note(const uint8_t *pkt, size_t size, unsigned pid,
                            int level_known, unsigned level, unsigned domain) {
    web_gpu_hint(pkt, size, pid);
    if (!size || size > 65536 || (level_known && level < 5))
        return;
    if (hilog_bytes_have(pkt, size, "SettingUtil") ||
        hilog_bytes_have(pkt, size, "Selinux check name") ||
        hilog_bytes_have(pkt, size, "SystemReadParam failed") ||
        hilog_bytes_have(pkt, size, "faultloggerd.priv.mixstack.enabled"))
        return;
    char text[200];
    if (hilog_hdm_summary(pkt, size, text, sizeof text) <= 0)
        return;
    unsigned tid = fl_signal_reader();
    unsigned prev = hilog_tail_pos ? (hilog_tail_pos - 1) % HILOG_TAIL_N : HILOG_TAIL_N - 1;
    if (hilog_tail_pos && hilog_tail[prev].pid == pid &&
        hilog_tail[prev].tid == tid && !strcmp(hilog_tail[prev].text, text))
        return;
    unsigned slot = hilog_tail_pos++ % HILOG_TAIL_N;
    hilog_tail[slot].pid = pid;
    hilog_tail[slot].tid = tid;
    hilog_tail[slot].level = level_known ? level : 0;
    hilog_tail[slot].domain = domain;
    snprintf(hilog_tail[slot].text, sizeof hilog_tail[slot].text, "%s", text);
}

static void hilog_tail_write(unsigned pid, unsigned tid, unsigned level, unsigned domain, const char *text) {
    char line[300];
    int len = snprintf(line, sizeof line, "FL_EXIT_HILOG pid=%u tid=%u lvl=%u dom=%x %.200s\n",
                       pid, tid, level, domain, text);
    if (len <= 0 || (size_t)len >= sizeof line)
        return;
    zx_handle_t sink = fl_hilog_sink ? fl_hilog_sink() : ZX_HANDLE_INVALID;
    if (!sink || zx_debuglog_write(sink, 0, line, (size_t)len))
        zx_debug_write(line, (size_t)len);
}

void hilog_dump_exit_tail(unsigned pid, unsigned tid) {
    unsigned hit = 0;
    for (unsigned i = 0; i < HILOG_TAIL_N; ++i) {
        unsigned idx = (hilog_tail_pos + i) % HILOG_TAIL_N;
        if (hilog_tail[idx].pid != pid || hilog_tail[idx].tid != tid)
            continue;
        hilog_tail_write(pid, tid, hilog_tail[idx].level, hilog_tail[idx].domain, hilog_tail[idx].text);
        ++hit;
    }
    if (hit)
        return;
    for (unsigned i = 0; i < HILOG_TAIL_N; ++i) {
        unsigned idx = (hilog_tail_pos + i) % HILOG_TAIL_N;
        if (hilog_tail[idx].pid != pid)
            continue;
        hilog_tail_write(pid, hilog_tail[idx].tid, hilog_tail[idx].level, hilog_tail[idx].domain, hilog_tail[idx].text);
    }
}

// Passive socket-write hilog observation for paths where hilog_select is not
// called (unconnected datagram early return, non-hilog-connected fd flag, or
// stream/seqpacket socket write). Never alters payload or socket behavior.
static void hilog_observe_socket_bytes(const uint8_t *pkt, size_t size, unsigned pid, int emit_hdm) {
    struct hilog_event ev;
    int parsed = hilog_parse_relaxed(pkt, size, &ev);
    hilog_tail_note(pkt, size, pid, parsed, parsed ? ev.level : 0, parsed ? ev.domain : 0);
    if (parsed && emit_hdm && !strcmp(guest_domain(), "u:r:push_manager_service:s0") &&
        hilog_sender_config().level)
        push_observe((const char *)pkt, size, pid);
    if (parsed) {
        player_log_hint(pkt, size, pid, &ev);
        render_log_hint(pkt, size, pid, &ev);
    }
    if (parsed && scene_target(guest_domain()) &&
        fl_spawn_app_image())
        scene_startup_hint(pkt, size, pid, &ev, 1);
    if (parsed && hilog_hdm_domain(ev.domain)) {
        if (emit_hdm) {
            ev.pid = pid;
            ev.tid = fl_signal_reader();
            hilog_hdm_emit(&ev, pkt, size);
        }
        return;
    }
    if (strcmp(guest_domain(), "u:r:composer_host:s0"))
        return;
    static unsigned log_count, raw_count;
    char line[360];
    if (parsed) {
        unsigned low24 = ev.domain & 0xffffffu;
        if (low24 == 0x3f07u || low24 == 0x2c00u || low24 == 0x2c02u)
            return;
        unsigned seq = __atomic_add_fetch(&log_count, 1, __ATOMIC_RELAXED);
        if (seq > 128)
            return;
        size_t pos = (size_t)snprintf(line, sizeof line, "FL_COMP_LOG pid=%u n=%zu hlen=%u dom=%x lvl=%u type=%u hex=",
                                      pid, size, ev.header, ev.domain, (unsigned)ev.level, (unsigned)ev.type);
        size_t cap = size < 96 ? size : 96;
        static const char hd[] = "0123456789abcdef";
        for (size_t i = 0; i < cap && pos + 3 < sizeof line - 2; ++i) {
            line[pos++] = hd[pkt[i] >> 4];
            line[pos++] = hd[pkt[i] & 15];
        }
        line[pos++] = '\n';
        zx_debug_write(line, pos);
    } else if (emit_hdm && size >= 16) {
        unsigned seq = __atomic_add_fetch(&raw_count, 1, __ATOMIC_RELAXED);
        if (seq > 16)
            return;
        size_t pos = (size_t)snprintf(line, sizeof line, "FL_COMP_RAW pid=%u n=%zu hex=", pid, size);
        size_t cap = size < 64 ? size : 64;
        static const char hd[] = "0123456789abcdef";
        for (size_t i = 0; i < cap && pos + 3 < sizeof line - 2; ++i) {
            line[pos++] = hd[pkt[i] >> 4];
            line[pos++] = hd[pkt[i] & 15];
        }
        line[pos++] = '\n';
        zx_debug_write(line, pos);
    }
}

// Raw composer_host hilog datagrams before any hilog_frame/domain gate so missing
// or non-standard VDI encodings are still observable. Bounded, never touches sink.
static void hilog_comp_raw(const struct datagram *packet, size_t size) {
    static unsigned count;
    unsigned seq = __atomic_add_fetch(&count, 1, __ATOMIC_RELAXED);
    if (seq > 96 || size > 65536)
        return;
    char line[480];
    size_t pos = (size_t)snprintf(line, sizeof line, "FL_COMP_HLOG pid=%u n=%zu hex=",
                                  packet->pid, size);
    size_t cap = size < 192 ? size : 192;
    static const char hd[] = "0123456789abcdef";
    for (size_t i = 0; i < cap && pos + 3 < sizeof line - 2; ++i) {
        uint8_t b = (uint8_t)packet->data[i];
        line[pos++] = hd[b >> 4];
        line[pos++] = hd[b & 15];
    }
    line[pos++] = '\n';
    zx_debug_write(line, pos);
}

// Classify only fixed public SceneBoard startup milestones in accepted
// frames. A marker is not evidence of a successful parameter write. The
// launcher itself logs "for lockscreen" before writing launcher.ready.
static void scene_phase(unsigned pid, const char *phase) {
    char line[128];
    int len = snprintf(line, sizeof line, "FL_SCENE_HINT pid=%u tid=%u ms=%ld phase=%s\n",
                       pid, fl_signal_reader(), (long)(zx_clock_get_monotonic() / 1000000), phase);
    if (len > 0 && (size_t)len < sizeof line)
        zx_debug_write(line, (size_t)len);
}

// ROM libdatashare_consumer.z.so, _hilog_ at 0x31c. Match its build
// word and dictionary offset only, never decode URIs or connection data.
static const char *scene_datashare_phase(const uint8_t *p, size_t n) {
    unsigned module, offset;
    size_t used = hilog_hdm_uint(p, n, &module);
    if (!used || module != 0xc75003f2u ||
        !hilog_hdm_uint(p + used, n - used, &offset))
        return NULL;
    switch (offset) {
    case 0x233: return "provider-connected";
    case 0x271: return "provider-timeout";
    case 0x7ab: return "provider-connect";
    case 0x9f3: return "provider-sa-timeout";
    case 0xb5a: return "provider-slow";
    case 0xe5e: return "provider-null-proxy";
    case 0x11cf: return "provider-callback-expired";
    case 0x1322: return "provider-invalid";
    case 0x1656: return "provider-reconnect";
    case 0x244c: return "provider-failure";
    case 0x24ad: return "provider-remote-died";
    default: return NULL;
    }
}

static void scene_startup_hint(const uint8_t *data, size_t size, unsigned pid,
                               const struct hilog_event *event, int passive) {
    static const struct { const char *marker, *phase; } phases[] = {
        {"preloadAllSettingData done", "settings-preload-done"},
        {"preloadAllSettingData failed", "settings-preload-failed"},
        {"init is done.", "init-done"},
        {"switch user id not satisfied", "switch-wait"},
        {"oobe is enable not show cover", "oobe-active"},
        {"voteBootEvent timer begin", "vote-timer"},
        {"voteBootEvent timer cancel", "vote-cancel"},
        {"voteBootEvent increaseVoteTimeOut", "vote-extend"},
        {"GridSwiperPreloadFinished", "grid-preload"},
        // SceneBoard.pcbase.SCBScreenLock and VoteDevice, before/after
        // the parameter write. The launcher shares the vote-start text.
        {"aboutToAppear isReadyToShow: ", "lock-view"},
        {"hwItOsCheck result:true", "lock-enterprise"},
        {"publishScreenLockBoot isScreenLockShow:", "lock-publish"},
        {"set voteBootEvent failed.", "lock-param-failed"},
        {"voteBootEvent for lockscreen begin", "vote-start"},
        {"voteBootEvent for lockscreen success", "vote-success"},
        {"set voteBootEvent error", "vote-error"},
        {"bootevent.launcher.ready", "launcher-key"},
        {"bootevent.lockscreen.ready", "lockscreen-key"},
    };
    _Static_assert(sizeof phases / sizeof *phases <= 32, "scene phase mask");
    static _Atomic unsigned seen;
    size_t pos = event->header + ((uint8_t)data[3] >> 2);
    if (event->header == 32 && (data[31] & 0x20))
        pos += 16;
    if (size <= pos || size > 16384)
        return;
    int target = scene_target(guest_domain());
    // Sample the socket only. Report dictionary coordinates and fixed terms,
    // never free-form user text, URI arguments or raw packet bytes.
    if (passive && target) {
        static _Atomic unsigned samples[2][2];
        unsigned n = atomic_fetch_add(&samples[target-1][event->level >= 5], 1);
        if (n < 24 || (n < 65536 && !(n & (n - 1)))) {
            unsigned module = 0, fmt = 0;
            size_t a = hilog_hdm_uint(data + pos, size - pos, &module);
            size_t b = a ? hilog_hdm_uint(data + pos + a, size - pos - a, &fmt) : 0;
            char summary[128] = {0}, line[224];
            hilog_printable_summary(data + pos, size - pos, summary, sizeof summary);
            const char *terms[] = {"DataShare", "CreateExtHelper", "settingsdata", "timeout",
                                    "failed", "Error", "exit", "voteBootEvent", "preload"};
            const char *term = "-";
            for (unsigned i = 0; i < sizeof terms / sizeof *terms; ++i)
                if (strstr(summary, terms[i])) { term = terms[i]; break; }
            int len = snprintf(line, sizeof line,
                "FL_SCENE_MSG pid=%u ms=%ld app=%s level=%u domain=%x bytes=%zu var=%zu,%zu module=%x fmt=%x term=%s n=%u\n",
                pid, (long)(zx_clock_get_monotonic()/1000000), target == 1 ? "scene" : "settings",
                event->level, event->domain, size-pos, a, b, b && a >= 4 ? module : 0,
                b && a >= 4 ? fmt : 0, term, n+1);
            if (len > 0 && (size_t)len < sizeof line)
                zx_debug_write(line, (size_t)len);
        }
    }
    if (target != 1)
        return;
    if (passive) {
        // libace_compatible _hilog_ dictionary offsets relative to 0x31c.
        // Match the build ID too. Do not parse or log the dynamic arguments.
        unsigned module = 0, fmt = 0;
        size_t a = hilog_hdm_uint(data + pos, size - pos, &module);
        int ace = a && module == 0xb6291a75u &&
                  hilog_hdm_uint(data + pos + a, size - pos - a, &fmt);
        static const struct { const char *marker, *phase; unsigned offset; } window[] = {
            {"BufferAvailableCallback id", "window-buffer-available", 0x50911},
            {"enableRemoveStartingWindow", "window-remove-check", 0x5bcbe},
            {"isWindowSizeEqual", "window-size-check", 0x613b4},
            {"Remove starting window finished", "window-starting-removed", 0x1b1eb}
        };
        static _Atomic unsigned events[sizeof window / sizeof *window];
        for (unsigned i = 0; i < sizeof window / sizeof *window; ++i) {
            if (ace) {
                if (fmt == window[i].offset &&
                    atomic_fetch_add_explicit(&events[i], 1, memory_order_relaxed) < 64)
                    scene_phase(pid, window[i].phase);
                continue;
            }
            size_t n = strlen(window[i].marker);
            for (size_t at = pos; n <= size - at; ++at) {
                const uint8_t *hit = memchr(data + at, window[i].marker[0], size - at - n + 1);
                if (!hit)
                    break;
                at = (size_t)(hit - data);
                if (!memcmp(hit, window[i].marker, n)) {
                    if (atomic_fetch_add_explicit(&events[i], 1, memory_order_relaxed) < 64)
                        scene_phase(pid, window[i].phase);
                    break;
                }
            }
        }
    }
    static _Atomic unsigned routes, provider_events;
    unsigned bit = 1u << passive;
    if (!(atomic_fetch_or_explicit(&routes, bit, memory_order_relaxed) & bit))
        scene_phase(pid, passive ? "socket-observed" : "hilog-observed");
    const char *provider = scene_datashare_phase(data + pos, size - pos);
    if (provider && atomic_fetch_add_explicit(&provider_events, 1, memory_order_relaxed) < 48)
        scene_phase(pid, provider);
    unsigned known = atomic_load_explicit(&seen, memory_order_relaxed);
    for (unsigned i = 0; i < sizeof phases / sizeof *phases; ++i) {
        if (known & (1u << i))
            continue;
        const char *m = phases[i].marker;
        size_t n = strlen(m);
        for (size_t at = pos; n <= size - at; ++at) {
            const uint8_t *hit = memchr(data + at, m[0], size - at - n + 1);
            if (!hit)
                break;
            at = (size_t)(hit - data);
            if (memcmp(hit, m, n))
                continue;
            if (!(atomic_fetch_or_explicit(&seen, 1u << i, memory_order_relaxed) & (1u << i))) {
                scene_phase(pid, phases[i].phase);
            }
            break;
        }
    }
}

static int hilog_bytes_have(const uint8_t *p, size_t n, const char *needle) {
    size_t len = strlen(needle);
    if (len > n)
        return 0;
    for (size_t i = 0; i + len <= n; ++i) {
        const uint8_t *hit = memchr(p + i, (unsigned char)needle[0], n - i - len + 1);
        if (!hit)
            return 0;
        size_t at = (size_t)(hit - p);
        if (at + len > n)
            return 0;
        if (!memcmp(hit, needle, len))
            return 1;
        i = at;
    }
    return 0;
}

static void hilog_diag_line(const char *tag, const struct datagram *packet, size_t size,
                            unsigned off, unsigned *count, unsigned cap) {
    if (*count >= cap)
        return;
    const uint8_t *data = (const uint8_t *)packet->data;
    char text[300];
    int ok = off < size ? hilog_printable_summary(data + off, size - off, text, sizeof text) : 0;
    if (!ok)
        ok = hilog_hdm_summary(data, size, text, sizeof text) > 0;
    if (!ok)
        return;
    char line[360];
    int len = snprintf(line, sizeof line, "%s pid=%u tid=%u %s\n",
                       tag, packet->pid, fl_signal_reader(), text);
    if (len <= 0 || (size_t)len >= sizeof line)
        return;
    ++*count;
    zx_handle_t sink = fl_hilog_sink ? fl_hilog_sink() : ZX_HANDLE_INVALID;
    if (!sink || zx_debuglog_write(sink, 0, line, (size_t)len))
        zx_debug_write(line, (size_t)len);
}

// App domains need not be in the service allowlist. Report only fixed
// diagnostic categories, never the application-supplied body or paths.
static void search_check_observe(const struct datagram *packet, size_t size,
                                 const struct hilog_event *event) {
    if (event->domain != 0x2112u && event->domain != 0x0d002112u)
        return;
    const uint8_t *data = (const uint8_t *)packet->data;
    if (!hilog_bytes_have(data, size, "FusionSearch"))
        return;
    static const char *const keys[] = {"check resultEl2", "check resultEl5",
        "check resultResource", "SecondMounted", "PreInitCheck"};
    static unsigned count;
    for (size_t i = 0; i < sizeof keys / sizeof *keys && count < 96; ++i) {
        if (!hilog_bytes_have(data, size, keys[i]))
            continue;
        char line[128];
        int n = snprintf(line, sizeof line, "FL_SEARCH_CHECK pid=%u stage=%s value=%s\n",
                         packet->pid, keys[i], hilog_bytes_have(data, size, "false") ? "false" :
                         hilog_bytes_have(data, size, "true") ? "true" : "unknown");
        if (n > 0 && (size_t)n < sizeof line) {
            ++count;
            zx_handle_t sink = fl_hilog_sink ? fl_hilog_sink() : ZX_HANDLE_INVALID;
            if (!sink || zx_debuglog_write(sink, 0, line, (size_t)n))
                zx_debug_write(line, (size_t)n);
        }
        break;
    }
}

// Report only fixed loader diagnostics. A browser message may also
// carry URLs, file names and other application data.
static void arkweb_observe(const struct datagram *packet, size_t size,
                           const struct hilog_event *e) {
    if ((e->domain != 0x0d004500u && e->domain != 0x0d004501u &&
         e->domain != 0x4500u && e->domain != 0x4501u) || e->level < 5)
        return;
    static const char *const tags[] = {"libarkweb_engine", "libarkweb_render",
        "libnweb_ohos_adapter", "entry.hap", "dlopen", "dlsym", "namespace",
        "ArkWebCore", "WebDownloader", "arkwebcore", "NWeb", "other"};
    static unsigned counts[sizeof tags / sizeof *tags];
    unsigned i = 0;
    while (i + 1 < sizeof tags / sizeof *tags &&
           !hilog_bytes_have((const uint8_t *)packet->data, size, tags[i]))
        ++i;
    if (counts[i] >= 4)
        return;
    ++counts[i];
    char line[128];
    int n = snprintf(line, sizeof line, "FL_ARKWEB_LOG pid=%u lvl=%u domain=%x kind=%s n=%u\n",
                     packet->pid, (unsigned)e->level, e->domain, tags[i], counts[i]);
    if (n > 0 && (size_t)n < sizeof line) {
        zx_handle_t sink = fl_hilog_sink ? fl_hilog_sink() : ZX_HANDLE_INVALID;
        if (!sink || zx_debuglog_write(sink, 0, line, (size_t)n))
            zx_debug_write(line, (size_t)n);
    }
}

static int hilog_select(const struct datagram *packet, size_t size, struct hilog_event *event) {
    struct hilog_config cfg = hilog_sender_config();
    const char *context = guest_domain();
    if (!strcmp(context, "u:r:hishell_hap:s0")) {
        // Never copy terminal content, command arguments, or paths into diagnostics.
        static const char *const marks[] = {
            "terminateSelf", "onWinCountChange", "open_failed", "Failed to spawn command",
            "NEW_PTY command spawn success", "getpwuid_r failed", "terminal_init", "create HiShell",
            "create OpenEuler", "create_terminal", "on_surface", "addDefaultTab", "getImageInstall",
            "Permission denied", "No such file", "exit app", "registerFont failed",
            "close window", "onDestroy", "onWindowStageDestroy", "onBackground", "onForeground",
            "HiShellFsUtil", "onSessionStatus", "show err msg", "Failed to create",
            "onPrepareToTerminate", "openpty", "ptmx", "onCreate", "onWindowStageCreate",
            "pty_read before draw", "pty_read after draw", "EventLoop polling error",
            "Error reading from PTY", "Error writing to PTY", "pty exited",
            "will not callback for close_tab", "shell instance exit", "deleteTabFuc",
            "channel token event", "x_component_id!", "UiEventLoop creat successful",
            "CallbackCall will call close_tab", "set_controlling_terminal res err",
            "Failed to set nonblocking mode", "No foreground process group",
            "Failed to send SIGWINCH", "SIGWINCH sent to process group", "pty on_resize err"
        };
        static unsigned counts[sizeof marks / sizeof *marks];
        for (unsigned i = 0; i < sizeof marks / sizeof *marks; ++i) {
            if (counts[i] >= 8 || !hilog_bytes_have((const uint8_t *)packet->data, size, marks[i]))
                continue;
            char msg[144];
            snprintf(msg, sizeof msg, "FL_SHELL_STAGE pid=%u ms=%ld n=%u kind=%s\n",
                     packet->pid, (long)(zx_clock_get_monotonic()/1000000), ++counts[i], marks[i]);
            zx_debug_write(msg, strlen(msg));
            break;
        }
    }
    if (!strcmp(context, "u:r:foundation:s0") || !strcmp(context, "u:r:sceneboard_hap:s0")) {
        static const char *const life[] = {
            "foreground timeout", "Foreground timeout", "foregroundTimeout", "ForegroundTimeout",
            "FirstFrame", "first frame", "firstFrame", "LOAD_TIMEOUT", "FOREGROUND_TIMEOUT",
            "window timeout", "window freeze", "WindowTimeout", "load timeout", "LoadTimeout",
            "terminateAbility", "TerminateAbility", "TerminateUIAbility", "CloseSession", "closeSession"
        };
        static unsigned counts[sizeof life / sizeof *life];
        for (unsigned i = 0; i < sizeof life / sizeof *life; ++i) {
            if (counts[i] >= 32 || !hilog_bytes_have((const uint8_t *)packet->data, size, life[i]))
                continue;
            char line[128];
            snprintf(line, sizeof line, "FL_ABILITY_STAGE pid=%u ms=%ld kind=%s n=%u\n", packet->pid,
                     (long)(zx_clock_get_monotonic()/1000000), life[i], ++counts[i]);
            zx_debug_write(line, strlen(line));
            break;
        }
    }
    if (!strcmp(context, "u:r:foundation:s0") || !strcmp(context, "u:r:nwebspawn:s0")) {
        static const char *const tokens[] = {
            "StartRenderProcess", "startRenderProcess", "spawn new render", "renderRecord",
            "nwebSpawnClient", "RenderProcess", "NWebSpawn", "nwebspawn", "ipcFd",
            "GenerateUid", "renderUid", "render process", "CloneNwebSpawn",
            "Invalid processType", "renderParam", "renderPid"
        };
        static unsigned counts[sizeof tokens / sizeof *tokens];
        for (unsigned i = 0; i < sizeof tokens / sizeof *tokens; ++i) {
            if (counts[i] >= 8 || !hilog_bytes_have((const uint8_t *)packet->data, size, tokens[i]))
                continue;
            char line[120];
            snprintf(line, sizeof line, "FL_WEB_STAGE pid=%u kind=%s n=%u\n", packet->pid, tokens[i], ++counts[i]);
            zx_debug_write(line, strlen(line));
            break;
        }
    }
    struct hilog_event hdm_pre;
    int relaxed_pre = hilog_parse_relaxed((const uint8_t *)packet->data, size, &hdm_pre);
    hilog_tail_note((const uint8_t *)packet->data, size, packet->pid,
                    relaxed_pre, relaxed_pre ? hdm_pre.level : 0, relaxed_pre ? hdm_pre.domain : 0);
    if (!strcmp(context, "u:r:composer_host:s0"))
        hilog_comp_raw(packet, size);
    int push = !strcmp(context, "u:r:push_manager_service:s0");
    if (push && cfg.level)
        push_observe(packet->data, size, packet->pid);
    struct hilog_event hdm_ev = hdm_pre;
    int relaxed = relaxed_pre;
    if (relaxed && hilog_hdm_domain(hdm_ev.domain)) {
        hdm_ev.pid = packet->pid;
        hdm_ev.tid = fl_signal_reader();
        hilog_hdm_emit(&hdm_ev, (const uint8_t *)packet->data, size);
    }
    if (relaxed && scene_target(context) && fl_spawn_app_image())
        scene_startup_hint((const uint8_t *)packet->data, size, packet->pid, &hdm_ev, 0);
    if (!hilog_decode(&cfg, context, (const uint8_t *)packet->data, size, event)) {
        static unsigned xraw, graw;
        if (!strcmp(context, "u:r:hwstartupguide_hap:s0") &&
            !hilog_bytes_have((const uint8_t *)packet->data, size, "SettingUtil") &&
            !hilog_bytes_have((const uint8_t *)packet->data, size, "foldScreen") &&
            !hilog_bytes_have((const uint8_t *)packet->data, size, "getSync unexpected") &&
            !hilog_bytes_have((const uint8_t *)packet->data, size, "System parameter not found"))
            hilog_diag_line("FL_GUIDE_RAW", packet, size, 0, &graw, 120);
        if ((relaxed && hdm_ev.domain == 0x0d002d06u) ||
            hilog_bytes_have((const uint8_t *)packet->data, size, "XCollie") ||
            hilog_bytes_have((const uint8_t *)packet->data, size, "process will exit"))
            hilog_diag_line("FL_XCOLLIE_RAW", packet, size, 0, &xraw, 64);
        if (!push && fl_spawn_app_image() && hilog_frame(&cfg, (const uint8_t *)packet->data, size, event)) {
            arkweb_observe(packet, size, event);
            search_check_observe(packet, size, event);
            app_error_observe(&cfg, packet, size, event);
        }
        return 0;
    }
    event->pid = packet->pid;
    event->tid = fl_signal_reader();
    search_check_observe(packet, size, event);
    if (!push)
        arkweb_observe(packet, size, event);
    // Keep newly monitored core services on the metadata-only path.
    if (push || !strcmp(context, "u:r:hiview:s0") ||
        !strcmp(context, "u:r:resource_schedule_service:s0") ||
        !strcmp(context, "u:r:resource_schedule_executor:s0"))
        return 1;
    // XCollie domain: capture task-name/reason argument strings without the
    // general 4/s budget so 30s watchdog timeouts are diagnosable.
    int asp = !strcmp(context, "u:r:appspawn:s0") && event->level >= 5 &&
              event->domain != 0x0d002d06u;
    if (asp || event->domain == 0x0d002d06u) {
        static unsigned xcount[2];
        if (xcount[asp] < (asp ? 64u : 48u)) {
            char text[300];
            if (hilog_printable_summary((const uint8_t *)packet->data + event->header,
                                        size - event->header, text, sizeof text)) {
                char line[368];
                int len = snprintf(line, sizeof line, "%s pid=%u tid=%u lvl=%u %s\n",
                                   asp ? "FL_ASP_LOG" : "FL_XCOLLIE", event->pid, event->tid, (unsigned)event->level, text);
                if (len > 0 && (size_t)len < sizeof line) {
                    ++xcount[asp];
                    zx_handle_t sink = fl_hilog_sink ? fl_hilog_sink() : ZX_HANDLE_INVALID;
                    if (!sink || zx_debuglog_write(sink, 0, line, (size_t)len))
                        zx_debug_write(line, (size_t)len);
                }
            }
        }
    }
    if ((event->domain == 0x00000501u || event->domain == 0x0d000501u) &&
        !hilog_bytes_have((const uint8_t *)packet->data, size, "SettingUtil") &&
        !hilog_bytes_have((const uint8_t *)packet->data, size, "PcDeviceUtil") &&
        !hilog_bytes_have((const uint8_t *)packet->data, size, "HtmlParser") &&
        !hilog_bytes_have((const uint8_t *)packet->data, size, "BaseUtils:get unexpected error")) {
        static unsigned guide_count;
        hilog_diag_line("FL_GUIDE_LOG", packet, size, event->header, &guide_count, 256);
    }
    if (event->level >= 5 && event->domain != 0x00000501u &&
        (hilog_bytes_have((const uint8_t *)packet->data, size, "UIExtension") ||
         hilog_bytes_have((const uint8_t *)packet->data, size, "uiExtension") ||
         hilog_bytes_have((const uint8_t *)packet->data, size, "OobeLocalUserAbility") ||
         hilog_bytes_have((const uint8_t *)packet->data, size, "EnrollUIAbility"))) {
        static unsigned uiext_count;
        hilog_diag_line("FL_UIEXT_LOG", packet, size, event->header, &uiext_count, 96);
    }
    if (!strcmp(context, "u:r:render_service:s0") && event->level >= 5 &&
        event->domain != 0x0d002d06u &&
        !hilog_bytes_have((const uint8_t *)packet->data, size, "Selinux check name") &&
        !hilog_bytes_have((const uint8_t *)packet->data, size, "WatchParameter") &&
        !hilog_bytes_have((const uint8_t *)packet->data, size, "SystemReadParam failed")) {
        static unsigned rs_err_count;
        hilog_diag_line("FL_RS_LOG", packet, size, event->header, &rs_err_count, 96);
    }
    if (event->domain == 0x0d002c0bu) {
        static unsigned svc_count;
        if (svc_count < 64) {
            char text[160];
            if (hilog_printable_summary((const uint8_t *)packet->data + event->header,
                                        size - event->header, text, sizeof text)) {
                extern void fl_syscap_failure(unsigned) __attribute__((weak));
                if (fl_syscap_failure && strstr(text, "[init_syscap.c:52]Failed get paramName."))
                    fl_syscap_failure(event->tid);
                char line[256];
                int len = snprintf(line, sizeof line, "FL_SVC_LOG pid=%u dom=%x lvl=%u %s\n",
                                   event->pid, event->domain, (unsigned)event->level, text);
                if (len > 0 && (size_t)len < sizeof line) {
                    ++svc_count;
                    zx_handle_t sink = fl_hilog_sink ? fl_hilog_sink() : ZX_HANDLE_INVALID;
                    if (!sink || zx_debuglog_write(sink, 0, line, (size_t)len))
                        zx_debug_write(line, (size_t)len);
                }
            }
        }
    }
    return 1;
}

static _Thread_local struct {
    unsigned next;
    struct hilog_event frames[8];
} hilog_recent;

static void hilog_emit(const struct hilog_event *event, unsigned dropped, int history) {
    char line[192];
    int len = hilog_format(line, sizeof line, event, dropped, history);
    if (!len)
        return;
    zx_handle_t sink = fl_hilog_sink ? fl_hilog_sink() : ZX_HANDLE_INVALID;
    if (!sink || zx_debuglog_write(sink, 0, line, len))
        zx_debug_write(line, len);
}

static void hilog_forward(const struct hilog_event *event) {
    static struct hilog_budget budget[2];
    unsigned dropped;
    hilog_recent.frames[hilog_recent.next++ % 8] = *event;
    if (hilog_admit(budget, event->level, zx_clock_get_monotonic(), &dropped))
        hilog_emit(event, dropped, 0);
}

void report_hilog(int pid, int tid) {
    for (unsigned i = 0; i < 8; ++i) {
        const struct hilog_event *e = &hilog_recent.frames[(hilog_recent.next + i) % 8];
        if (e->level && e->pid == (unsigned)pid && e->tid == (unsigned)tid)
            hilog_emit(e, 0, 1);
    }
    memset(&hilog_recent, 0, sizeof hilog_recent);
}
