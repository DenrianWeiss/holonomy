// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <stdatomic.h>

// ARM64 arch/liblinux/include/liblinux/pal.h. The static initializer
// supplied by the vendor is all zeroes, including for built-in locks.
struct liblinux_pal_mutex_t {
    unsigned long owner;
    const void *pc;
    atomic_uint lock, waiters;
    unsigned long reserved[4];
};
_Static_assert(sizeof(struct liblinux_pal_mutex_t) == 56 &&
               offsetof(struct liblinux_pal_mutex_t, lock) == 16, "LDK mutex ABI");
void liblinux_pal_mutex_init(struct liblinux_pal_mutex_t *);
void liblinux_pal_mutex_destroy(struct liblinux_pal_mutex_t *);
void liblinux_pal_mutex_lock(struct liblinux_pal_mutex_t *);
int liblinux_pal_mutex_trylock(struct liblinux_pal_mutex_t *);
void liblinux_pal_mutex_unlock(struct liblinux_pal_mutex_t *);
int liblinux_pal_mutex_is_locked(struct liblinux_pal_mutex_t *);
void *liblinux_pal_calloc(size_t, size_t);
void liblinux_pal_free(void *);
int fl_ldk_bind_log_version(const char *);
unsigned int liblinux_pal_get_log_usertype(void);
int fl_ldk_bss_bind(const void *, const void *);
int liblinux_populate_bss(const void *, const void *);

unsigned long long dfx_getcurtime(void);
void boot_record(const char *event);
void set_boot_time_keypoint(unsigned short stage, int step, unsigned short time, unsigned short value);
int do_boottime_initcall(int (*fn)(void));
struct fl_boot_record {
    unsigned long long ns;
    char event[128];
};
int fl_boot_record_read(unsigned index, struct fl_boot_record *);
