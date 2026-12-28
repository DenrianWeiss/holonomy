#pragma once
#include <string.h>

// Leave the physical partition to the board's VFS when supplied.
static inline int guest_log_volume(const char *path) {
#ifdef FL_BOARD_LOG_VOLUME
    (void)path;
    return 0;
#else
    return !strncmp(path, "/log", 4) && (!path[4] || path[4] == '/');
#endif
}

// Volatile guest trees only. A path below /mnt does not imply a mounted device.
static inline int storage_tree(const char *path) {
    static const char *const names[] = {"/data", "/mnt", "/storage", "/dev/shm"};
    for (unsigned i = 0; i < sizeof names / sizeof *names; ++i) {
        size_t n = strlen(names[i]);
        if (!strncmp(path, names[i], n) && (!path[n] || path[n] == '/'))
            return i + 1;
    }
    return guest_log_volume(path) ? 5 : 0;
}

// Commercial memmgrservice.cfg provisions these independent VMO pools.
static inline unsigned shm_pool(const char *path) {
    if (!strncmp(path, "/dev/shm", 8) && (!path[8] || path[8] == '/'))
        return 1;
    if (!strncmp(path, "/mnt/sandbox/shm", 16) && (!path[16] || path[16] == '/'))
        return 2;
    return 0;
}
static inline int shm_root(const char *path) {
    return !strcmp(path, "/dev/shm") || !strcmp(path, "/mnt/sandbox/shm");
}
static inline int storage_child(const char *path) {
    int tree = storage_tree(path);
    return tree && strchr(path + 1, '/') ? tree : 0;
}

// OH init's early, VMO-backed storage roots (services/init/standard/device.c).
static inline int boot_tmpfs_root(const char *path) {
    return !strcmp(path, "/mnt") || !strcmp(path, "/storage") || !strcmp(path, "/mnt/data");
}
static inline unsigned storage_flags(const char *path) {
    // The USB configfs view only exports directories and control attributes.
    if (!strncmp(path, "/config", 7) && (!path[7] || path[7] == '/'))
        return 2 | 4 | 8;
    if (guest_log_volume(path))
        return 2 | 4 | 1024; // ST_NOSUID | ST_NODEV | ST_NOATIME
    if (shm_pool(path))
        return 2 | 8;
    int tree = storage_tree(path);
    return tree == 3 ? 2 | 4 | 8 : tree == 2 ? 2 : 0;
}
