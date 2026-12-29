// SPDX-License-Identifier: GPL-2.0-only
// The volume API is dlclosed after a request. Its encryption client registers
// an AdapterDeathRecipient that can outlive the API. In this ROM the IPC
// proxy still destroys the recipient on peer exit and calls through its
// unloaded vtable. Let musl own the client for the daemon's lifetime. Keep
// the actual dlclose, binder notifications, and the client's teardown intact.
#define STORAGE_DAEMON_PATH "/system/bin/storage_daemon"
#define STORAGE_CLIENT_PATH "/system/lib64/libpc_encryption_ext_client.z.so"
static const char storage_env[] = "LD_PRELOAD=" STORAGE_CLIENT_PATH;
static struct {
    const struct file *client;
    uintptr_t text;
} storage_load;

static int storage_build(const struct file *f, const char *path, size_t offset,
                         const unsigned char *id) {
    return f && guest_rom_file(f) && !strcmp(f->path, path) &&
           f->size >= offset + 16 && !memcmp(f->data + offset, id, 16);
}

// Only use these GNU build IDs from immutable system entries. A missing
// optional library or another image must retain the original startup path.
static const struct file *storage_client(const struct file *prog, const struct file *ld,
                                         const char *domain, int root) {
    static const unsigned char daemon_id[] = {
        0xed,0x13,0x36,0xa5,0x52,0x1b,0x62,0xfe,0xaa,0xfc,0x80,0xd2,0xe7,0xcf,0x1e,0x74
    };
    static const unsigned char ld_id[] = {
        0x8f,0xe2,0xa2,0xd6,0x85,0x3b,0x5f,0xcd,0xb4,0x11,0xa2,0x55,0x8d,0x95,0x92,0x9e
    };
    static const unsigned char client_id[] = {
        0x97,0xd0,0xa4,0x36,0xf8,0x10,0x4f,0x99,0x28,0x70,0xca,0x19,0x01,0x87,0x37,0x53
    };
    if (!root || strcmp(domain, "u:r:storage_daemon:s0") ||
        !storage_build(prog, STORAGE_DAEMON_PATH, 0x364, daemon_id) ||
        !storage_build(ld, "/system/lib/ld-musl-aarch64.so.1", 0x364, ld_id))
        return NULL;
    const struct file *client = guest_exec_lookup(STORAGE_CLIENT_PATH);
    return storage_build(client, STORAGE_CLIENT_PATH, 0x2d4, client_id) ? client : NULL;
}

static int storage_add_env(char args[][512], unsigned argc, unsigned *total, unsigned capacity) {
    // Leave space for the terminating NULL accepted by capture().
    if (*total + 1 >= capacity)
        return 0;
    for (unsigned i = argc; i < *total; ++i)
        if (!strncmp(args[i], "LD_PRELOAD=", 11))
            return 0;
    memcpy(args[(*total)++], storage_env, sizeof storage_env);
    return 1;
}

// A forked worker may exec another program with its inherited environment.
// Scope the added dependency to this image even across fork + exec.
static void storage_drop_env(char args[][512], unsigned argc, unsigned *total) {
    for (unsigned i = argc; i < *total; ++i)
        if (!strcmp(args[i], storage_env)) {
            --*total;
            memmove(args[i], args[i + 1], (*total - i) * sizeof *args);
            break;
        }
}
