// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>

// Called by the trusted termination-report producer, never a guest syscall.
// The input must already be encoded for the consumer. No live RSS fallback.
int fl_publish_rss_report(int pid, const void *bytes, uint64_t size);
int liblinux_pal_acquire_rss_killer_info(char *data, uint64_t size, uint64_t offset, int pid);
void liblinux_pal_release_rss_killer_info(void);
