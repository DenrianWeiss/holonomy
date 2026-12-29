// SPDX-License-Identifier: GPL-2.0-only
// Read-only delivery of native libraries packed inside ROM HAP/HSP archives.
// installd normally inflates HAP libs/ members into <bundle>/libs/arm64 and
// links libs/arm64. Until that BMS install finishes, serve the exact archive
// member verified by central-directory CRC-32 and ELF magic, never fabricated
// code. Real installed workspace/index entries always win before this fallback.
#include "fs28-zip.h"

enum { FL_HAPLIB_MAX_BLOBS = 64, FL_HAPLIB_MAX_NODES = 128 };
#define FL_HAPLIB_MAX_SO ((size_t)(256UL * 1024 * 1024))
#define FL_HAPLIB_INLINE_MAX ((size_t)(16UL * 1024 * 1024))
#define FL_HAPLIB_MAX_TOTAL ((size_t)(48UL * 1024 * 1024))

struct fl_haplib_archive {
    const char *hap_path;
    const char *bundle;
    const char *module;
    const char *version;
    uint32_t manifest_crc;
    int version_only;
};
static const struct fl_haplib_archive fl_haplib_archives[] = {
    {"/system/app/SettingsData/SettingsData.hap", "com.ohos.settingsdata", "entry", NULL, 0, 0},
    {"/system/app/LocationEnhanceService/LocationEnhanceService.hap", "com.huawei.hmos.location", "location", NULL, 0, 0},
    {"/system/app/shared_bundles/CloudCommon/CloudCommon.hsp", "com.huawei.hms.cloudcommon", "CloudCommon", "v50018328", 0x1310f4acu, 0},
    // Immutable system modules grouped by module.json app.bundleName.
    // Only the package's own members participate. The entry HAP and its
    // shared modules can contribute different native libraries.
    {"/system/app/AiDataService/entry-default-signed.hap", "com.huawei.hmos.aidataservice", "entry", NULL, 0, 0},
    {"/system/app/AiDataService/framework-default-signed.hsp", "com.huawei.hmos.aidataservice", "framework", NULL, 0, 0},
    {"/system/app/AiDispatchService/common-default-signed.hsp", "com.huawei.hmos.aidispatchservice", "common", NULL, 0, 0},
    {"/system/app/AiDispatchService/recinfer-default-signed.hsp", "com.huawei.hmos.aidispatchservice", "recinfer", NULL, 0, 0},
    {"/system/app/AiDispatchService/sceneengine-default-signed.hsp", "com.huawei.hmos.aidispatchservice", "sceneengine", NULL, 0, 0},
    {"/system/app/CalendarData/CalendarData.hap", "com.huawei.hmos.calendardata", "entry", NULL, 0, 0},
    {"/system/app/HmFileManager/HmFileManager.hap", "com.huawei.hmos.filemanager", "pc", NULL, 0, 0},
    {"/system/app/HmFindService/HmFindService.hap", "com.huawei.hmos.findservice", "entry", NULL, 0, 0},
    {"/system/app/HSDRFwk/HSDRFwk.hap", "com.huawei.hmos.hsdr", "phone", NULL, 0, 0},
    {"/system/app/CeliaKeyboard/CeliaKeyboard.hap", "com.huawei.hmos.inputmethod", "default", NULL, 0, 0},
    {"/system/app/AppGallery/@hw-ae-foundation+network-framework-default.hsp", "com.huawei.hmsapp.appgallery", "networkFramework", NULL, 0, 0},
    {"/system/app/AppGallery/entry.hap", "com.huawei.hmsapp.appgallery", "entry", NULL, 0, 0},
    {"/system/app/Mms/Mms.hap", "com.ohos.mms", "entry", NULL, 0, 0},
    {"/system/app/SceneBoard/SceneBoard.hap", "com.ohos.sceneboard", "pc_sceneboard", NULL, 0, 0},
    {"/system/app/SceneBoard/basecommon.hsp", "com.ohos.sceneboard", "basecommon", NULL, 0, 0},
    {"/system/app/AiDataService/dataaiprocess-entry-default-signed.hap", "com.huawei.hmos.aidataservice", "dataaiprocess", NULL, 0, 0},
    {"/system/app/AiDataService/dataflowengine-default-signed.hsp", "com.huawei.hmos.aidataservice", "dataflowengine", NULL, 0, 0},
    {"/system/app/AiDataService/datamemory-default-signed.hsp", "com.huawei.hmos.aidataservice", "datamemory", NULL, 0, 0},
    {"/system/app/AiDataService/networkmanager-default-signed.hsp", "com.huawei.hmos.aidataservice", "networkmanager", NULL, 0, 0},
    {"/system/app/AppCalendar/phone-default-signed.hap", "com.huawei.hmos.calendar", "phone", NULL, 0, 0},
    {"/system/app/ArkWebCore/ArkWebCore.hap", "com.huawei.hmos.arkwebcore", "entry", NULL, 0x0b39f073u, 0},
    {"/system/app/ArkWebCore/ArkWebCoreEx.hap", "com.huawei.hmos.arkwebcore", "feature", NULL, 0x74786242u, 0},
    {"/system/app/FusionSearchService/core-default-release-signed.hap", "com.ohos.FusionSearch", "core", NULL, 0, 0},
    {"/system/app/FusionSearchService/core_workers-default-release-signed.hap", "com.ohos.FusionSearch", "core_workers", NULL, 0, 0},
    {"/system/app/FusionSearchService/fscommon-default-release-signed.hsp", "com.ohos.FusionSearch", "fscommon", NULL, 0, 0},
    {"/system/app/FusionSearchService/pab-default-release-signed.hap", "com.ohos.FusionSearch", "pab", NULL, 0, 0},
    {"/system/app/FusionSearchService/search_engine-default-release-signed.hsp", "com.ohos.FusionSearch", "search_engine", NULL, 0, 0},
    {"/system/app/FusionSearchService/search-default-release-signed.hap", "com.ohos.FusionSearch", "search", NULL, 0, 0},
    // Shared HSPs installed as <bundle>/v<versionCode>/<module>/libs.
    // verify-haplibs.py validates each identity and pins its module.json.
    {"/system/app/appServiceFwk/AIEngineHsp/agentKitHsp.hsp", "com.huawei.hmsapp.hiai.hsp", "agentKitHsp", "v2007011301", 0x306addceu, 1},
    {"/system/app/appServiceFwk/AIEngineHsp/interactivelivenessHsp.hsp", "com.huawei.hmsapp.hiai.hsp", "interactivelivenessHsp", "v2007011301", 0x237017d5u, 1},
    {"/system/app/appServiceFwk/ConfidentialComputingZoneSdk/ConfidentialComputingZoneSdk.hsp", "com.huawei.hmos.pic", "library", "v70000333", 0x4e7f83ebu, 1},
    {"/system/app/appServiceFwk/HdsComponent/HdsAesthetic.hsp", "com.huawei.hmos.hdscomponent", "HdsAesthetic", "v70000129", 0xfca45955u, 1},
    {"/system/app/appServiceFwk/HwMapKitHsp/mapLibrary.hsp", "com.huawei.hms.mapservice.kit", "mapLibrary", "v62200309", 0x76c203c3u, 1},
    {"/system/app/appServiceFwk/HwStylusFeature/HwStylusFeature.hsp", "com.huawei.hmos.hwstylusfeature", "Penkit", "v170000306", 0xdbd99179u, 1},
    {"/system/app/appServiceFwk/PaymentServiceHsp/PaymentServiceHsp.hsp", "com.huawei.hmos.paymentServiceHsp", "paymentServiceHsp", "v10025302", 0xfb3704abu, 1},
    {"/system/app/appServiceFwk/ReaderKit/readerLibrary.hsp", "com.huawei.hmsapp.readerkit", "kitview", "v10001305", 0x66d92f6cu, 1},
    {"/system/app/shared_bundles/Animatronix/animatronix.hsp", "com.huawei.hmos.animatronix", "animatronix", "v70008301", 0x7eee3c6cu, 1},
    {"/system/app/shared_bundles/Animatronix/animatronix_minimize.hsp", "com.huawei.hmos.animatronix", "animatronix_minimize", "v70008301", 0xfd3e70fdu, 1},
    {"/system/app/shared_bundles/FlexibleLayout/FLayoutCore.hsp", "com.huawei.hmsapp.flexiblelayout", "FLayoutCore", "v122200301", 0x0d14317du, 1},
    {"/system/app/shared_bundles/HarmonyOSPreloadComponent/HarmonyOSPreloadComponent.hsp", "com.huawei.hms.hpc", "HarmonyOSPreloadComponent", "v70000320", 0x22497e29u, 1},
    {"/system/app/shared_bundles/PhotoBrowser/PhotoBrowser.hsp", "com.huawei.hmos.photobrowser", "browserlibrary", "v70000688", 0x8755a268u, 1},
    {"/system/app/shared_bundles/UnifiedMediaService/UnifiedMediaServiceCore.hsp", "com.huawei.hmsapp.unifiedmediaservice", "UnifiedMediaServiceCore", "v10001300", 0x3c6e16a7u, 1},
    {"/system/app/PhoneClone/PCClone.hap", "com.huawei.hmos.dataclone", "pc", NULL, 0x961e658au, 0},
    {"/system/app/Browser/HuaweiBrowser.hap", "com.huawei.hmos.browser", "entry", NULL, 0x5d8ee669u, 0},
    {"/sys_prod/app/HwAIEngine/hms-core-ml-coBackboneService-signed.hap", "com.huawei.hmsapp.hiai", "coBackboneService", NULL, 0x8158ef32u, 0},
    {"/system/app/AILifeSvc/entry-default-signed.hap", "com.huawei.hmos.ailifesvc", "entry", NULL, 0x7a7782d5u, 0},
    {"/system/app/AILifeSvc/oneStep-default-signed.hsp", "com.huawei.hmos.ailifesvc", "oneStep", NULL, 0xab2bbcc1u, 0},
    {"/system/app/GameService/GameService.hap", "com.huawei.hms.gameservice", "gameservice", NULL, 0xab2f2e68u, 0},
    {"/system/app/HiShell/HiShell.hap", "com.huawei.hmos.hishell", "entry", NULL, 0x108fecb5u, 0},
    {"/system/app/HmCloudDrive/HmCloudDrive.hap", "com.huawei.hmos.clouddrive", "phone", NULL, 0x2a5efe0fu, 0},
    {"/system/app/Restores/restores.hap", "com.huawei.hmos.restores", "pc_restores", NULL, 0x1e0c56e9u, 0},
    {"/system/app/SuperDevice/ServiceCollaboration-default-signed.hap", "com.huawei.hmos.superdevice", "ServiceCollaboration", NULL, 0x6416f74du, 0},
    {"/system/app/ArkWebCoreLegacy/ArkWebCoreLegacy.hap", "com.huawei.hmos.arkwebcorelegacy", "entry", NULL, 0x925742aeu, 0},
    {"/system/app/Settings/Settings.hap", "com.huawei.hmos.settings", "pc_settings", NULL, 0xd3bf1adau, 0},
    {"/system/app/Push/PushService.hap", "com.huawei.hms.pushservice", "PushService", NULL, 0x3e58cc20u, 0},
    {"/system/app/QuickGameEngine/@hms-minigame+runtime-signed.hsp", "com.huawei.hmsapp.litegamelauncher", "runtime", NULL, 0x529d5883u, 0},
    {"/system/app/QuickGameEngine/QGEngine-Launcher-rom-release.hap", "com.huawei.hmsapp.litegamelauncher", "entry", NULL, 0x671972ffu, 0},
    {"/system/app/QuickGameEngine/QGEngine-Launcher1-rom-release.hap", "com.huawei.hmsapp.litegamelauncher", "entry1", NULL, 0x5f4b8057u, 0},
};
#define FL_HAPLIB_ARCHIVE_COUNT (sizeof fl_haplib_archives / sizeof fl_haplib_archives[0])

struct fl_haplib_blob {
    _Atomic int state; // 0 unused, 1 inflating, 2 ready, 3 rejected/missing
    unsigned archive, size;
    uint32_t crc;
    char base[96];
    const unsigned char *bytes;
    unsigned vmo;
};

struct fl_haplib_node {
    struct file f;
    char path[512];
    unsigned vmo;
};

static struct fl_haplib_blob fl_haplib_blobs[FL_HAPLIB_MAX_BLOBS];
static struct fl_haplib_node fl_haplib_nodes[FL_HAPLIB_MAX_NODES];
static unsigned fl_haplib_blob_used, fl_haplib_node_used;
static size_t fl_haplib_bytes_total, fl_haplib_large_total;

// Extracts basename when path is a .so under .../libs/arm64 or .../libs/arm64-v8a
// within bundle/sandbox bundle storage.
static int fl_haplib_path_base(const char *path, char out_base[96]) {
    if (!path || path[0] != '/' || strlen(path) >= 512)
        return 0;
    if (strncmp(path, "/data/app/el1/bundle/", 21) &&
        strncmp(path, "/data/storage/el1/bundle/", 25) &&
        strncmp(path, "/mnt/sandbox/", 13))
        return 0;
    const char *slash = strrchr(path, '/');
    if (!slash || slash == path)
        return 0;
    size_t blen = strlen(slash + 1);
    if (blen < 4 || blen > 95)
        return 0;
    // A DT_NEEDED SONAME may include a numeric ABI suffix (e.g.
    // libminizip.so.1). Validate the suffix but keep the exact member name.
    const char *base = slash + 1;
    size_t end = blen;
    while (end && base[end - 1] >= '0' && base[end - 1] <= '9') {
        do {
            --end;
        } while (end && base[end - 1] >= '0' && base[end - 1] <= '9');
        if (!end || base[--end] != '.')
            return 0;
    }
    if (end < 4 || memcmp(base + end - 3, ".so", 3))
        return 0;
    for (const char *p = slash + 1; *p; ++p)
        if (*p == '/' || *p == '\\')
            return 0;
    size_t plen = (size_t)(slash - path);
    static const char d1[] = "/libs/arm64", d2[] = "/libs/arm64-v8a";
    int ok = (plen >= sizeof d1 - 1 && !memcmp(path + plen - (sizeof d1 - 1), d1, sizeof d1 - 1)) ||
             (plen >= sizeof d2 - 1 && !memcmp(path + plen - (sizeof d2 - 1), d2, sizeof d2 - 1));
    if (!ok)
        return 0;
    memcpy(out_base, slash + 1, blen + 1);
    return 1;
}

// A web engine is mounted inside the caller's bundle. Never mix the
// separately released legacy engine with the active core, even for libraries
// with identical basenames.
struct fl_web_root {
    const char *bundle, *public_path, *sandbox;
};
static const struct fl_web_root fl_web_roots[] = {
    {"com.huawei.hmos.arkwebcore", "/data/app/el1/bundle/public/com.huawei.hmos.arkwebcore",
     "/data/storage/el1/bundle/arkwebcore"},
    {"com.huawei.hmos.arkwebcorelegacy", "/data/app/el1/bundle/public/com.huawei.hmos.arkwebcorelegacy",
     "/data/storage/el1/bundle/arkwebcorelegacy"},
};
#define FL_WEB_ROOTS (sizeof fl_web_roots / sizeof *fl_web_roots)

static int fl_web_root_for(const char *path, int sandbox) {
    for (unsigned i = 0; i < FL_WEB_ROOTS; ++i) {
        const struct fl_web_root *r = &fl_web_roots[i];
        const char *prefix = sandbox ? r->sandbox : r->public_path;
        size_t n = strlen(prefix);
        if (strncmp(path, prefix, n) || (path[n] && path[n] != '/'))
            continue;
        if (sandbox) {
            struct guest_bind *m = covering_mount(prefix, 0);
            if (m && !strcmp(m->target, prefix) && strcmp(m->source, r->public_path))
                return -1;
        }
        return (int)i;
    }
    return -1;
}

// Resolve the package before looking in the cache. Same-soname libraries in
// different HAPs frequently have different ABIs, including network-api.
static int fl_haplib_archive_for(const char *path, int *exact, const char **resource) {
    static const char public_root[] = "/data/app/el1/bundle/public/";
    static const char bundle_root[] = "/data/storage/el1/bundle";
    static const char sandbox_root[] = "/mnt/sandbox/";
    const char *pkg, *suffix;
    *exact = 0;
    size_t length;
    if (!strncmp(path, public_root, sizeof public_root - 1)) {
        pkg = path + sizeof public_root - 1;
        length = strcspn(pkg, "/");
        suffix = pkg + length;
    } else if (!strncmp(path, sandbox_root, sizeof sandbox_root - 1)) {
        const char *user = path + sizeof sandbox_root - 1;
        size_t n = strspn(user, "0123456789");
        if (!n || user[n] != '/' || (n > 1 && *user == '0'))
            return -1;
        pkg = user + n + 1;
        length = strcspn(pkg, "/");
        suffix = pkg + length;
        if (strncmp(suffix, bundle_root, sizeof bundle_root - 1))
            return -1;
        suffix += sizeof bundle_root - 1;
    } else if (!strncmp(path, "/data/storage/el1/bundle/arkwebcore", sizeof "/data/storage/el1/bundle/arkwebcore" - 1)) {
        int id = fl_web_root_for(path, 1);
        if (id < 0)
            return -1;
        pkg = fl_web_roots[id].bundle;
        length = strlen(pkg);
        suffix = path + strlen(fl_web_roots[id].sandbox);
    } else if (!strncmp(path, bundle_root, sizeof bundle_root - 1)) {
        struct guest_bind *m = covering_mount(bundle_root, 0);
        if (!m || strncmp(m->source, public_root, sizeof public_root - 1))
            return -1;
        pkg = m->source + sizeof public_root - 1;
        length = strlen(pkg);
        suffix = path + sizeof bundle_root - 1;
    } else {
        return -1;
    }
    // Nested package mounts (notably arkwebcore) must resolve through
    // their own source, never through the enclosing app's same-soname lib.
    static const char arm64[] = "/libs/arm64/", v8a[] = "/libs/arm64-v8a/";
    const char *version = NULL;
    size_t version_len = 0;
    if (suffix[0] == '/' && suffix[1] == 'v' && suffix[2] >= '0' && suffix[2] <= '9') {
        version = suffix + 1;
        version_len = 1 + strspn(version + 1, "0123456789");
        if (version[version_len] != '/')
            return -1;
        suffix = version + version_len;
    }
    const char *module = NULL;
    size_t module_len = 0;
    if (*suffix == '/' && strncmp(suffix, "/libs/", 6)) {
        module = suffix + 1;
        module_len = strcspn(module, "/");
        if (!module_len)
            return -1;
        suffix = module + module_len;
        *exact = 1;
    }
    if (version && !module)
        return -1;
    if (resource) {
        if (!module || strncmp(suffix, "/resources", 10) || (suffix[10] && suffix[10] != '/'))
            return -1;
        *resource = suffix + 1;
    } else {
        size_t skip = !strncmp(suffix, arm64, sizeof arm64 - 1) ? sizeof arm64 - 1 :
                  !strncmp(suffix, v8a, sizeof v8a - 1) ? sizeof v8a - 1 : 0;
        if (!skip || !suffix[skip] || strchr(suffix + skip, '/'))
            return -1;
    }
    for (unsigned i = 0; i < FL_HAPLIB_ARCHIVE_COUNT; ++i)
        if (length == strlen(fl_haplib_archives[i].bundle) &&
            !memcmp(pkg, fl_haplib_archives[i].bundle, length) &&
            (version ? (fl_haplib_archives[i].version &&
                        version_len == strlen(fl_haplib_archives[i].version) &&
                        !memcmp(version, fl_haplib_archives[i].version, version_len)) :
                       !fl_haplib_archives[i].version_only) &&
            (!module || (module_len == strlen(fl_haplib_archives[i].module) &&
                         !memcmp(module, fl_haplib_archives[i].module, module_len))))
            return (int)i;
    return -1;
}

struct fl_haplib_member {
    unsigned owner;
    const struct file *hap;
    struct fl_zip_member member;
};

// ROM images are trusted inputs. Fail closed on a changed module.json even
// when a replacement package reuses the same path and member names.
static int fl_manifest_matches(const struct file *hap, const struct fl_haplib_archive *arc) {
    struct fl_zip_member m;
    if (fl_zip_find(hap->data, hap->size, "module.json", &m) ||
        m.crc != arc->manifest_crc || !m.usize || m.usize > 65536)
        return 0;
    unsigned char *manifest = malloc(m.usize);
    int valid = manifest && !fl_zip_extract(hap->data, hap->size, &m, manifest);
    free(manifest);
    return valid;
}

static int fl_haplib_find(unsigned first, int exact, const char *base, struct fl_haplib_member *out) {
    struct fl_zip_member m = {0};
    int found = 0;
    for (unsigned i = first; i < (exact ? first + 1 : FL_HAPLIB_ARCHIVE_COUNT); ++i) {
        const struct fl_haplib_archive *arc = &fl_haplib_archives[i];
        if ((!exact && arc->version_only) || strcmp(arc->bundle, fl_haplib_archives[first].bundle))
            continue;
        const struct file *hap = lookup(arc->hap_path);
        if (!hap || !hap->data || hap->size < 22 || ((arc->version || arc->manifest_crc) && !fl_manifest_matches(hap, arc)))
            continue;
        for (unsigned variant = 0; variant < 2; ++variant) {
            char member[160];
            int n = snprintf(member, sizeof member, "%s/%s",
                             variant ? "libs/arm64" : "libs/arm64-v8a", base);
            struct fl_zip_member candidate;
            if (n <= 0 || (size_t)n >= sizeof member ||
                fl_zip_find(hap->data, hap->size, member, &candidate))
                continue;
            // A flat library path cannot disambiguate incompatible modules.
            if (found && (candidate.crc != m.crc || candidate.usize != m.usize))
                return -1;
            *out = (struct fl_haplib_member){i, hap, candidate};
            m = candidate;
            found = 1;
            break;
        }
    }
    if (!found || m.usize < 64 || m.usize > FL_HAPLIB_MAX_SO)
        return -1;
    return 0;
}

static int fl_haplib_elf(const unsigned char *buf) {
    return !memcmp(buf, "\177ELF\2\1\1", 7) && fl_zip_u16(buf + 16) == 3 &&
           fl_zip_u16(buf + 18) == 183 && fl_zip_u32(buf + 20) == 1;
}

struct fl_haplib_sink {
    unsigned vmo;
    uint32_t crc;
    size_t off, limit;
};

static int fl_haplib_write(void *opaque, const unsigned char *data, size_t size) {
    struct fl_haplib_sink *s = opaque;
    if ((!s->off && (size < 64 || !fl_haplib_elf(data))) || size > s->limit - s->off ||
        zx_vmo_write(s->vmo, data, s->off, size))
        return -1;
    s->crc = fl_zip_crc_extend(s->crc, data, size);
    s->off += size;
    return 0;
}

// Publish only after consuming exactly the declared input/output and
// validating the member. Keep the huge engine out of the runner heap.
static int fl_haplib_load(const struct fl_haplib_member *src, struct fl_haplib_blob *blob) {
    const struct fl_zip_member *m = &src->member;
    const unsigned char *zip = src->hap->data;
    if (m->usize <= FL_HAPLIB_INLINE_MAX) {
        unsigned char *buf = malloc(m->usize);
        if (!buf || fl_zip_extract(zip, src->hap->size, m, buf) || !fl_haplib_elf(buf)) {
            free(buf);
            return -1;
        }
        blob->bytes = buf;
        return 0;
    }
    size_t rounded = ((size_t)m->usize + 4095) & ~(size_t)4095;
    struct fl_haplib_sink sink = {.limit = m->usize};
    if (zx_vmo_create(rounded, 0, &sink.vmo))
        return -1;
    const unsigned char *in = zip + m->data_off;
    int rc = -1;
    if (m->method == 8) {
        unsigned char *window = malloc(FL_ZIP_WINDOW);
        if (window) {
            rc = fl_inf_raw_sink(window, m->usize, in, m->csize, fl_haplib_write, &sink);
            free(window);
        }
    } else if (!m->method && m->usize == m->csize) {
        while (sink.off < sink.limit) {
            size_t n = sink.limit - sink.off;
            rc = fl_haplib_write(&sink, in + sink.off, n > FL_ZIP_CHUNK ? FL_ZIP_CHUNK : n);
            if (rc)
                break;
        }
    }
    uintptr_t addr;
    if (rc || sink.off != m->usize || sink.crc != m->crc ||
        zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ, 0, sink.vmo, 0, rounded, &addr)) {
        zx_handle_close(sink.vmo);
        return -1;
    }
    blob->bytes = (const unsigned char *)addr;
    blob->vmo = sink.vmo;
    return 0;
}

static const struct file *hap_lib_node_for(const char *path, struct fl_haplib_blob *blob) {
    for (unsigned i = 0; i < fl_haplib_node_used; ++i)
        if (!strcmp(fl_haplib_nodes[i].path, path) && fl_haplib_nodes[i].f.data == blob->bytes)
            return &fl_haplib_nodes[i].f;
    if (fl_haplib_node_used >= FL_HAPLIB_MAX_NODES)
        return NULL;
    struct fl_haplib_node *n = &fl_haplib_nodes[fl_haplib_node_used++];
    memset(n, 0, sizeof *n);
    strcpy(n->path, path);
    n->f.path = n->path;
    n->f.data = blob->bytes;
    n->f.size = blob->size;
    n->f.mode = 0100755u;
    n->vmo = blob->vmo;
    return &n->f;
}

#include "fs28-hapresources.inc"

static const struct file *hap_lib_fallback(const char *path) {
    char base[96];
    if (!fl_haplib_path_base(path, base))
        return hap_resource_lookup(path);
    int exact;
    int first = fl_haplib_archive_for(path, &exact, NULL);
    if (first < 0)
        return NULL;
    struct fl_haplib_member src = {0};
    unlock_guest();
    int missing = fl_haplib_find((unsigned)first, exact, base, &src);
    lock_guest();
    if (missing)
        return NULL;
    unsigned archive = src.owner;
    size_t size = src.member.usize;
    uint32_t crc = src.member.crc;
    int large = size > FL_HAPLIB_INLINE_MAX;
    size_t *used = large ? &fl_haplib_large_total : &fl_haplib_bytes_total;
    size_t limit = large ? FL_HAPLIB_MAX_SO : FL_HAPLIB_MAX_TOTAL;
    for (unsigned attempt = 0; attempt < 5000; ++attempt) {
        struct fl_haplib_blob *blob = NULL, *reuse = NULL;
        for (unsigned i = 0; i < fl_haplib_blob_used; ++i) {
            struct fl_haplib_blob *b = &fl_haplib_blobs[i];
            if (b->archive == (unsigned)archive && !strcmp(b->base, base)) {
                blob = b;
                break;
            }
            if (atomic_load(&b->state) == 3)
                reuse = b;
        }
        if (blob) {
            int state = atomic_load_explicit(&blob->state, memory_order_acquire);
            if (state == 2)
                return hap_lib_node_for(path, blob);
            if (state == 3) {
                reuse = blob;
                blob = NULL;
            } else {
                unlock_guest();
                zx_nanosleep(zx_deadline_after(2000000LL));
                lock_guest();
                continue;
            }
        }
        // Charge in-flight inflations too. Missing SDK probes use no slot.
        if (size > limit - *used)
            return NULL;
        if (reuse)
            blob = reuse;
        else if (fl_haplib_blob_used < FL_HAPLIB_MAX_BLOBS)
            blob = &fl_haplib_blobs[fl_haplib_blob_used++];
        else
            return NULL;
        *used += size;
        blob->archive = archive;
        strcpy(blob->base, base);
        atomic_store(&blob->state, 1);
        unlock_guest();
        long long started = zx_clock_get_monotonic();
        int rc = fl_haplib_load(&src, blob);
        long long finished = zx_clock_get_monotonic();
        lock_guest();
        if (rc) {
            *used -= size;
            atomic_store_explicit(&blob->state, 3, memory_order_release);
            return NULL;
        }
        blob->size = (unsigned)size;
        blob->crc = crc;
        atomic_store_explicit(&blob->state, 2, memory_order_release);

        static unsigned hits;
        unsigned h = ++hits;
        if (h <= FL_HAPLIB_MAX_BLOBS) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            char msg[224];
            int w = snprintf(msg, sizeof msg, "FL_HAPLIB_HIT lib=%.80s size=%zu crc=%08x n=%u pid=%u archive=%d ms=%lld extract_us=%lld\n",
                             base, size, crc, h, pid, (int)archive, finished / 1000000, (finished - started) / 1000);
            if (w > 0)
                zx_debug_write(msg, (size_t)w < sizeof msg ? (size_t)w : sizeof msg - 1);
        }
        return hap_lib_node_for(path, blob);
    }
    return NULL;
}

// A private mapping gets its own snapshot. The file backing itself is
// never handed to the guest. Failed snapshots fall back to ordinary copy.
int fl_haplib_mapping(const struct file *file, const char *path) {
    char leaf[96];
    if (!fl_haplib_path_base(path, leaf) || strstr(path, "/../") || strpbrk(path, "\r\n\t"))
        return 0;
    if (!file)
        return 1; // Validate the name only when reading fork metadata.
    uintptr_t addr = (uintptr_t)file;
    return addr >= (uintptr_t)fl_haplib_nodes &&
           addr < (uintptr_t)(fl_haplib_nodes + fl_haplib_node_used) &&
           !((addr - (uintptr_t)fl_haplib_nodes) % sizeof(struct fl_haplib_node));
}
unsigned fl_haplib_snapshot(const struct file *file, size_t off, size_t len) {
    uintptr_t p = (uintptr_t)file;
    if (p < (uintptr_t)fl_haplib_nodes || p >= (uintptr_t)(fl_haplib_nodes + fl_haplib_node_used) ||
        (p - (uintptr_t)fl_haplib_nodes) % sizeof(struct fl_haplib_node))
        return 0;
    const struct fl_haplib_node *node = (const struct fl_haplib_node *)file;
    size_t rounded = (file->size + 4095) & ~(size_t)4095;
    unsigned child;
    if (!node->vmo || !len || ((off | len) & 4095) || off >= rounded || len > rounded - off ||
        zx_vmo_create_child(node->vmo, ZX_VMO_CHILD_SNAPSHOT, off, len, &child))
        return 0;
    return child;
}

// Report only the real member basename after VM mapping, never mapping
// addresses, JS payloads or arbitrary application paths.
void fl_haplib_map_result(const struct file *file, unsigned prot, long rc) {
    if (!fl_haplib_node_used || !file ||
        (uintptr_t)file < (uintptr_t)fl_haplib_nodes ||
        (uintptr_t)file >= (uintptr_t)(fl_haplib_nodes + fl_haplib_node_used))
        return;
    static unsigned samples;
    if (++samples > 64)
        return;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    const char *leaf = strrchr(file->path, '/');
    if (!leaf)
        return;
    char msg[176];
    int n = snprintf(msg, sizeof msg, "FL_HAPLIB_MAP pid=%u lib=%.95s prot=%u rc=%ld\n",
                     pid, leaf + 1, prot & 7, rc < 0 ? rc : 0);
    if (n > 0 && (size_t)n < sizeof msg)
        zx_debug_write(msg, (size_t)n);
}

static void hap_lib_miss_log(long nr, long rc, const char *path) {
    if (nr != FL_openat || rc >= 0 || !path || path[0] != '/')
        return;
    char base[96];
    if (!fl_haplib_path_base(path, base)) {
        const char *leaf = strrchr(path, '/');
        const char *name = leaf ? leaf + 1 : path;
        if (strncmp(name, "libnetwork-", 11) && strncmp(name, "librestclient", 13))
            return;
    }
    static _Atomic unsigned seen;
    unsigned n = atomic_fetch_add_explicit(&seen, 1, memory_order_relaxed) + 1;
    if (n > 32)
        return;
    const char *role = !strncmp(path, "/data/app/el1/bundle/public/", 28) ? "bundle-public" :
                       !strncmp(path, "/data/storage/el1/bundle", 24) ? "bundle-sandbox" :
                       !strncmp(path, "/mnt/sandbox/", 13) ? "sandbox-ns" : "other";
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    char line[224];
    int w = snprintf(line, sizeof line, "FL_HAPLIB_MISS pid=%u role=%s path=%.128s rc=%ld n=%u\n",
                     pid, role, path, rc, n);
    if (w > 0)
        zx_debug_write(line, (size_t)w < sizeof line ? (size_t)w : sizeof line - 1);
}
