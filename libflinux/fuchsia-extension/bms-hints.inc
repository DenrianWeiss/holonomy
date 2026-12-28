// A literal or word in a compact HiLog packet is a clue, not a decoded
// return value. Limit scanning to the tag and payload, never the header.
static int known_bms_error(unsigned code) {
    // Contiguous assigned groups in OpenHarmony appexecfwk_errors.h.
    return (code >= 8519681 && code <= 8519700) || code == 8519704 ||
           code == 8519706 || (code >= 8519708 && code <= 8519711) ||
           (code >= 8519713 && code <= 8519716) || code == 8519718 || code == 8519719 ||
           (code >= 8519721 && code <= 8519727) || (code >= 8519730 && code <= 8519765) ||
           (code >= 8519767 && code <= 8519769) || code == 8521220 || code == 8521801 ||
           (code >= 8522300 && code <= 8522336) ||
           (code >= 8522640 && code <= 8522645);
}

#include "bms-dict.inc"

// Drain on the same guest thread after writev or openat. Only static labels
// crosses the syscall boundary, never pointers into a packet.
static _Thread_local const char *pending_bms_topic;
const char *take_bms_topic(void) {
    const char *topic = pending_bms_topic;
    pending_bms_topic = NULL;
    return topic;
}

static void bundle_log_hints(const char *domain, const unsigned char *data, size_t n) {
    unsigned service = !strcmp(domain, "u:r:installs:s0");
    if (!service && strcmp(domain, "u:r:foundation:s0"))
        return;
    // Dictionary references are decoded once per complete frame by
    // bms_hilog_frame, which also accounts for the trace-context flag.
    // Called under the guest gate. Bound both per-packet work and total logs.
    static unsigned emitted;
    if (emitted >= 192)
        return;
    size_t len = n < 2048 ? n : 2048;
    static const char *const words[] = {
        "com.ohos.sceneboard", "SceneBoard", "com.ohos.launcher",
        "CheckCriticalAppAreInstalled", "IsBundleInstalled", "OnCreateNewUser",
        "InstallByBundleName", "CreateDataDir", "CreateBundleUserData",
        "SQLITE_BUSY", "SQLITE_CANTOPEN", "SQLITE_IOERR", "SQLITE_READONLY",
        "database is locked", "unable to open database", "disk I/O error",
        "no such table", "no critical app", "not in preInfos", "GetCriticalAppList",
        "create user:", "bundle size:", "SavePreInstallException", "skip install",
        "failed due to insufficient disk memory", "install failed, errCode",
        "bundle_user_info.json", "bundleResource.db", "bmsdb.db", "RdbManager", "RdbStore", "SQLite", "BMS"
    };
    enum { count = sizeof words / sizeof *words };
    unsigned topic = count, code = 0, binary = 0;
    for (size_t i = 0; i < len; ++i) {
        if (!code && i + 4 <= len && data[i + 2] == 0x82 && !data[i + 3]) {
            unsigned word = data[i] | ((unsigned)data[i + 1] << 8) | 0x820000U;
            if (known_bms_error(word)) {
                code = word;
                binary = 1;
            }
        }
        if (!code && i + 7 <= len && data[i] == '8' && data[i + 1] == '5' &&
            (!i || data[i - 1] < '0' || data[i - 1] > '9') &&
            (i + 7 == n || data[i + 7] < '0' || data[i + 7] > '9')) {
            unsigned word = 85;
            for (unsigned j = 2; j < 7 && data[i + j] >= '0' && data[i + j] <= '9'; ++j)
                word = word * 10 + data[i + j] - '0';
            if (known_bms_error(word))
                code = word;
        }
        switch (data[i]) {
        case 'B': case 'C': case 'I': case 'O': case 'R': case 'S':
        case 'G': case 'b': case 'c': case 'd': case 'f': case 'i': case 'n': case 's': case 'u':
            break;
        default:
            continue;
        }
        for (unsigned j = 0; j < topic; ++j) {
            if (data[i] != words[j][0])
                continue;
            size_t k = strlen(words[j]);
            if (k <= len - i && !memcmp(data + i, words[j], k)) {
                topic = j;
                break;
            }
        }
    }
    if (!code && topic >= count - 4)
        return;
    const char *label = topic == count ? "unclassified" : words[topic];
    static struct hit {
        unsigned topic, code, binary, samples;
    } hits[96];
    for (unsigned i = 0; i < sizeof hits / sizeof *hits; ++i) {
        struct hit *h = &hits[i];
        if (!h->samples)
            *h = (struct hit){topic, code, binary, 0};
        if (h->topic != topic || h->code != code || h->binary != binary)
            continue;
        unsigned sample = ++h->samples;
        if (sample == 1 || sample == 16 || sample == 256) {
            char msg[144];
            snprintf(msg, sizeof msg, "FL_BMS_HINT service=%s topic=%s code=%u encoding=%s samples=%u\n",
                     service ? "installs" : "foundation", label, code,
                     !code ? "none" : binary ? "le32" : "text", sample);
            zx_debug_write(msg, strlen(msg));
            if (sample == 1 && (code || topic < 3 || !strcmp(label, "no such table")))
                pending_bms_topic = label;
            ++emitted;
        }
        return;
    }
}
