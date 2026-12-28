// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <string.h>
enum el5_scope { FL_SCOPE_OTHER, FL_SCOPE_ROOT, FL_SCOPE_PRIVATE, FL_SCOPE_DATA };
static inline enum el5_scope el5_trace_scope(const char *path) {
    if (!path)
        return FL_SCOPE_OTHER;
    if (!strcmp(path, "/data"))
        return FL_SCOPE_ROOT;
    if (!strcmp(path, "/data/app/el5") || !strncmp(path, "/data/app/el5/", 14))
        return FL_SCOPE_PRIVATE;
    return !strncmp(path, "/data/", 6) ? FL_SCOPE_DATA : FL_SCOPE_OTHER;
}

// Metadata only. No ioctl argument or guest memory is passed to tracing.
void binder_el5_ioctl(unsigned cmd, unsigned kind, long result, enum el5_scope scope);

// Per-worker ABI selection only. Never use a Binder operation as a credential.
int binder_el5_appkey(void);
void binder_el5_no_provider(void);
struct hub_dir;
void binder_el5_bound(const char *path, const unsigned char id[8], const struct hub_dir *dir);
