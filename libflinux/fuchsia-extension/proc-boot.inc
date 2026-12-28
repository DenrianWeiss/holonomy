// SPDX-License-Identifier: GPL-2.0-only
// The serialized volume worker snapshots this after prepare() validated
// /dev/ram0. Neither process argv nor board/host identifiers are inputs.
static struct {
    char cid[34];
    char args[4096];
    int args_len;
} proc_boot;

static int proc_boot_console(const char *s, size_t len) {
    // Do not expose device paths, arbitrary console options or MMIO addresses.
    static const char *const types[] = {"console=ttyAMA", "console=ttyS", "console=tty", "console=hvc"};
    for (size_t i = 0; i < sizeof types / sizeof types[0]; ++i) {
        size_t n = strlen(types[i]);
        if (len <= n || len > n + 3 || memcmp(s, types[i], n))
            continue;
        while (n < len && s[n] >= '0' && s[n] <= '9')
            ++n;
        if (n == len)
            return 1;
    }
    return 0;
}
static int proc_boot_hw_name(const char *s, size_t len, const char *prefix) {
    size_t n = strlen(prefix);
    if (len <= n || len - n > 32 || memcmp(s, prefix, n))
        return 0;
    for (size_t i = n; i < len; ++i)
        if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') ||
              (s[i] >= '0' && s[i] <= '9') || s[i] == '_'))
            return 0;
    return 1;
}

static int proc_boot_public_arg(const char *s, size_t len) {
    static const char *const options[] = {"earlycon", "quiet", "ro", "rw"};
    for (size_t i = 0; i < sizeof options / sizeof options[0]; ++i)
        if (len == strlen(options[i]) && !memcmp(s, options[i], len))
            return 1;
    static const char *const uapp_args[] = {
        "ohos.boot.uapp_ctx.auth_role=0",
        "ohos.boot.uapp_ctx.match_nonce=1",
    };
    for (size_t i = 0; i < sizeof uapp_args / sizeof uapp_args[0]; ++i)
        if (len == strlen(uapp_args[i]) && !memcmp(s, uapp_args[i], len))
            return 1;
    if (len == 10 && !memcmp(s, "loglevel=", 9) && s[9] >= '0' && s[9] <= '7')
        return 1;
    if (proc_boot_hw_name(s, len, "hardware=") ||
        proc_boot_hw_name(s, len, "ohos.boot.hardware=") ||
        proc_boot_hw_name(s, len, "androidboot.hardware="))
        return 1;
    if (len >= 11 && len <= 12 && !memcmp(s, "bootslots=", 10)) {
        int digits = 1;
        for (size_t i = 10; i < len; ++i)
            if (s[i] < '0' || s[i] > '9')
                digits = 0;
        if (digits)
            return 1;
    }
    return proc_boot_console(s, len);
}

// Append filtered, deduplicated tokens to proc_boot.args without its newline.
static int proc_boot_append_tokens(const char *line, size_t len) {
    if (len && line[len - 1] == 0)
        --len;
    if (memchr(line, 0, len))
        return -EINVAL;
    size_t used = strlen(proc_boot.args), i = 0;
    while (i < len) {
        while (i < len && (unsigned char)line[i] <= ' ')
            ++i;
        size_t start = i;
        int quotes = 0;
        while (i < len && (quotes || (unsigned char)line[i] > ' ')) {
            if (line[i] == '"')
                quotes = !quotes;
            ++i;
        }
        size_t n = i - start;
        if (n == 2 && !memcmp(line + start, "--", 2))
            break; // remaining words belong to init
        if (!n || !proc_boot_public_arg(line + start, n))
            continue;
        int duplicate = 0;
        for (size_t pos = 0; pos < used;) {
            size_t end = pos;
            while (end < used && proc_boot.args[end] != ' ')
                ++end;
            if (end - pos == n && !memcmp(proc_boot.args + pos, line + start, n)) {
                duplicate = 1;
                break;
            }
            pos = end + 1;
        }
        if (duplicate)
            continue;
        if (used + !!used + n + 2 > sizeof proc_boot.args)
            return -EOVERFLOW;
        if (used)
            proc_boot.args[used++] = ' ';
        memcpy(proc_boot.args + used, line + start, n);
        used += n;
        proc_boot.args[used] = 0;
    }
    return 0;
}

static int proc_boot_args(const char *line, size_t len) {
    if (!line || len >= sizeof proc_boot.args)
        return -EOVERFLOW;
    proc_boot.args[0] = 0;
    int rc = proc_boot_append_tokens(line, len);
    if (rc)
        return rc;
    size_t used = strlen(proc_boot.args);
    proc_boot.args[used++] = '\n';
    proc_boot.args[used] = 0;
    return (int)used;
}

static inline int proc_boot_append_args(const char *line, size_t len) {
    if (!line || len >= sizeof proc_boot.args)
        return -EOVERFLOW;
    size_t old_used = strlen(proc_boot.args);
    int had_nl = old_used && proc_boot.args[old_used - 1] == '\n';
    if (had_nl)
        proc_boot.args[--old_used] = 0;
    int rc = proc_boot_append_tokens(line, len);
    if (rc) {
        if (had_nl) {
            proc_boot.args[old_used] = '\n';
            proc_boot.args[old_used + 1] = 0;
        } else {
            proc_boot.args[old_used] = 0;
        }
        return rc;
    }
    size_t used = strlen(proc_boot.args);
    proc_boot.args[used++] = '\n';
    proc_boot.args[used] = 0;
    proc_boot.args_len = (int)used;
    return (int)used;
}

#ifdef FL_CORE_LAUNCH
extern int fl_boot_hw_args(char *buf, size_t capacity);
#endif

static void proc_boot_init(void *kernel, const struct volume_image *install) {
    memset(&proc_boot, 0, sizeof proc_boot);
    proc_boot.args_len = -ENODATA;
    if (kernel) {
        // Huawei arm64 exports a pointer and a 32-bit byte count. Bound
        // parsing to the public boot command; never fall back to raw procfs.
        const char *const *line = dlsym(kernel, "saved_command_line");
        const uint32_t *n = dlsym(kernel, "saved_command_line_len");
        if (line && *line && n)
            proc_boot.args_len = proc_boot_args(*line, *n);
    }
#ifdef FL_CORE_LAUNCH
    // liblinux saved_command_line comes from the static FDT, whose bootargs is
    // empty. Append the boot.py hardware boot arguments delivered in bootfs.
    if (proc_boot.args_len > 0) {
        char extra[512];
        int n = fl_boot_hw_args(extra, sizeof extra);
        if (n > 0 && proc_boot_append_args(extra, (size_t)n) > 0 &&
            (size_t)proc_boot.args_len + 1 < sizeof proc_boot.args) {
            // The init property importer splits on space, retaining a
            // terminating LF in the last value without a separator.
            proc_boot.args[proc_boot.args_len - 1] = ' ';
            proc_boot.args[proc_boot.args_len++] = '\n';
            proc_boot.args[proc_boot.args_len] = 0;
        }
    }
#endif
    // volume_image_check() removed the FLRAM001 signature already. If
    // packed, block zero still has its eight-byte logical block number.
    if (!install || !install->data || install->bytes < (install->packed ? 4104u : 4096u))
        return;
    static const unsigned char zero[16];
    if (install->packed && memcmp(install->data, zero, 8))
        return;
    const unsigned char *sb = install->data + (install->packed ? 8 : 0) + 1024;
    const unsigned char *uuid = sb + 0x68;
    if (sb[56] != 0x53 || sb[57] != 0xef || !memcmp(uuid, zero, 16))
        return;
    // OpenHarmony ReadSnFromFile expects one line. The first four bytes
    // spell FLVM, the remaining twelve come from the generated install
    // volume UUID. Rebuilding that volume changes the virtual identifier.
    static const char hex[] = "0123456789abcdef";
    memcpy(proc_boot.cid, "464c564d", 8);
    for (size_t i = 4; i < 16; ++i) {
        proc_boot.cid[2 * i] = hex[uuid[i] >> 4];
        proc_boot.cid[2 * i + 1] = hex[uuid[i] & 15];
    }
    proc_boot.cid[32] = '\n';
}

static int proc_boot_text(const char *path, char *buf, size_t capacity) {
    if (!path || !buf)
        return -EINVAL;
    const char *data;
    size_t len;
    if (!strcmp(path, "/proc/cmdline")) {
        if (proc_boot.args_len <= 0)
            return proc_boot.args_len ? proc_boot.args_len : -ENODATA;
        data = proc_boot.args;
        len = (size_t)proc_boot.args_len;
    } else if (!strcmp(path, "/proc/bootdevice/cid")) {
        if (!proc_boot.cid[0])
            return -ENODATA;
        data = proc_boot.cid;
        len = 33;
    } else if (!strcmp(path, "/proc/bootdevice/name")) {
        // This is the real liblinux block name. The FBEX-specific
        // storage_daemon worker has a separate driver lookup in files.c.
        data = "ram0";
        len = 4;
    } else {
        return -ENODEV;
    }
    if (capacity <= len)
        return -EOVERFLOW;
    memcpy(buf, data, len + 1);
    return (int)len;
}
