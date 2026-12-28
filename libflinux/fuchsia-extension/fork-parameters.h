// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>

// Starnix MemoryManager::snapshot_of indexes backing VMOs by koid while
// holding the memory lock. Here only the absence of a workspace koid is
// fast-pathed. Hits always use the original bounds and rights checks.
// This filter belongs to a single snapshot under the guest gate.
struct fork_parameters { uint64_t bits[64]; };

static inline unsigned fork_parameter_bit(uint64_t koid) {
    return (unsigned)((koid * UINT64_C(11400714819323198485)) >> 52);
}
static inline void fork_parameter_add(struct fork_parameters *set, uint64_t koid) {
    unsigned bit = fork_parameter_bit(koid);
    set->bits[bit / 64] |= UINT64_C(1) << (bit % 64);
}
static inline int fork_parameter_possible(const struct fork_parameters *set, uint64_t koid) {
    unsigned bit = fork_parameter_bit(koid);
    return !set || ((set->bits[bit / 64] >> (bit % 64)) & 1u);
}
