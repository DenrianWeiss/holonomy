// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>

void *liblinux_pal_sel_seharmony_pool_init(void);
void *liblinux_pal_sel_seharmony_prot_pool_init(void);
void *liblinux_pal_prmem_malloc(void *, size_t, int);
void *liblinux_pal_prmem_calloc(void *, size_t, size_t, int);
char *liblinux_pal_prmem_strdup(void *, const char *, int);
void liblinux_pal_prmem_protect_pool(void *);
void liblinux_pal_prmem_sec_region_protect(void);
