// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <zircon/types.h>

int fl_sysevent_open(zx_handle_t *reader);
void fl_sysevent_close(void);
int liblinux_pal_sysevent_write(const char *, size_t);
void liblinux_pal_log_store(int, const char *, int);
bool liblinux_get_hm_log_buffer(char *, unsigned, size_t *);

// Zircon-local recorder ABI. A controller holds a read-only VMO across
// runner teardown. Read the full record between two equal even sequences.
struct fl_rdr_log {
    uint64_t sequence;
    uint32_t cursor, used;
    char history[65536];
};
int rdr_ap_early_init(void);
int fl_rdr_open(zx_handle_t *log, zx_handle_t *request);
int fl_kmsg_ring_export(zx_handle_t *vmo_out, zx_handle_t *event_out);
void emergency_restart(void);
