// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Shared, pointer-free procfs/sysctl node state. Lives in the task_table VMO so
// every supervisor in this boot observes the same values, metadata and buffers.
// All-zero pages select the compiled-in defaults from pe_nodes.
#include <stdatomic.h>
#include <stdint.h>

enum pe_kind {
    PE_DIR = 1,
    PE_U32,
    PE_I32,
    PE_U64,
    PE_LIST,
    PE_STR,
    PE_BUF,
    PE_STATIC,
    PE_VFILE,
    PE_PSI,
    PE_EXTERNAL,
    PE_VMA,
    PE_UNIX,
    PE_UIDTIME,
    PE_SYSRQ,
    PE_CID
};

enum {
    PE_F_LOCAL = 0x01,  // Keep value in shared state; do not proxy to liblinux sysctl
    PE_F_IFACE = 0x04,  // PE_STR validated as a Linux interface name (<= 15 chars)
    PE_F_ENDIS = 0x08,  // PE_STR enable/disable (also accepts 0/1), canonical text
    PE_F_NOLIST = 0x10, // Directory enumeration already supplied by existing table
    PE_F_EXT = 0x20     // Path/open handled by another existing module (e.g. hguard)
};

enum { PE_N_COUNT = 163 };

enum {
    PE_LIST_SLOTS = 4,
    PE_LIST_MAX = 64,
    PE_STR_SLOTS = 4,
    PE_STR_CAP = 64,   // Multiple of 8
    PE_BUF_SLOTS = 24,
    PE_BUF_CAP = 1024  // Multiple of 8
};
_Static_assert(PE_STR_CAP % 8 == 0 && PE_BUF_CAP % 8 == 0, "word-aligned slots");

struct proc_ext_node {
    const char *path;
    const char *vol_rel;  // Relative path under volume's /fl-proc, or NULL
    const char *def_str;  // Default text for string/static/buffer nodes
    int64_t lo, hi;       // Inclusive value bounds
    uint32_t mode;        // Default st_mode with file type bits
    uint32_t def[3];      // Default scalar values (1..3 values)
    uint16_t kind;
    uint8_t nvals;        // 1..3 for PE_U32
    uint8_t slot;         // List/string/buffer slot index
    uint8_t flags;
};

// Word-sized atomic payloads keep snapshots C11 data-race free; the odd/even
// sequence counters make multi-word updates atomic to concurrent readers.
struct proc_ext_state {
    _Atomic uint64_t owner[PE_N_COUNT];
    _Atomic uint32_t mode[PE_N_COUNT];
    _Atomic uint32_t dirty[PE_N_COUNT];
    _Atomic uint32_t backend[PE_N_COUNT];
    _Atomic uint64_t scalar_seq;
    _Atomic uint64_t val[PE_N_COUNT][3];
    _Atomic uint32_t list_seq[PE_LIST_SLOTS];
    _Atomic uint32_t list_count[PE_LIST_SLOTS];
    _Atomic uint32_t list_val[PE_LIST_SLOTS][PE_LIST_MAX];
    _Atomic uint64_t str_seq[PE_STR_SLOTS];
    _Atomic uint32_t str_meta[PE_STR_SLOTS];
    _Atomic uint64_t str_words[PE_STR_SLOTS][PE_STR_CAP / 8];
    _Atomic uint64_t buf_seq[PE_BUF_SLOTS];
    _Atomic uint32_t buf_meta[PE_BUF_SLOTS];
    _Atomic uint64_t buf_words[PE_BUF_SLOTS][PE_BUF_CAP / 8];
};
