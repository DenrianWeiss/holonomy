// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <string.h>

// Ark maps AOT images read-only before publishing their code with mprotect.
// The immutable ROM contains ET_DYN files with mode 0644 and no .so suffix.
// This classification only retains the existing loader path. It grants no
// mapping rights by itself and is never used to authorize writable storage.
static inline int rom_loader_image(const void *data, size_t size) {
    const unsigned char *p = data;
    return p && size >= 64 && !memcmp(p, "\177ELF\002\001\001", 7) &&
           (p[16] == 2 || p[16] == 3) && !p[17] && p[18] == 183 && !p[19];
}
