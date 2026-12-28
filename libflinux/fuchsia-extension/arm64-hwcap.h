// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <zircon/features.h>

// Linux arm64 UAPI asm/hwcap.h. Zircon bit 0 is a validity marker,
// and beyond ATOMICS the bit positions are not ABI-compatible.
// Only report instructions usable by EL0 with the saved guest state.
// SVE needs variable-length context, MOPS needs exception handling, and
// ARM32 support is unrelated to the current ELF64 execution state.
static const struct fl_arm64_feature {
    uint32_t isa;
    uint32_t hwcap;
    uint32_t hwcap2;
    const char *name;
} fl_arm64_features[] = {
    {ZX_ARM64_FEATURE_ISA_FP,      1u << 0,  0, "fp"},
    {ZX_ARM64_FEATURE_ISA_ASIMD,   1u << 1,  0, "asimd"},
    {ZX_ARM64_FEATURE_ISA_AES,     1u << 3,  0, "aes"},
    {ZX_ARM64_FEATURE_ISA_PMULL,   1u << 4,  0, "pmull"},
    {ZX_ARM64_FEATURE_ISA_SHA1,    1u << 5,  0, "sha1"},
    {ZX_ARM64_FEATURE_ISA_SHA256,  1u << 6,  0, "sha2"},
    {ZX_ARM64_FEATURE_ISA_CRC32,   1u << 7,  0, "crc32"},
    {ZX_ARM64_FEATURE_ISA_ATOMICS, 1u << 8,  0, "atomics"},
    {ZX_ARM64_FEATURE_ISA_RDM,     1u << 12, 0, "asimdrdm"},
    {ZX_ARM64_FEATURE_ISA_DPB,     1u << 16, 0, "dcpop"},
    {ZX_ARM64_FEATURE_ISA_SHA3,    1u << 17, 0, "sha3"},
    {ZX_ARM64_FEATURE_ISA_SM3,     1u << 18, 0, "sm3"},
    {ZX_ARM64_FEATURE_ISA_SM4,     1u << 19, 0, "sm4"},
    {ZX_ARM64_FEATURE_ISA_DP,      1u << 20, 0, "asimddp"},
    {ZX_ARM64_FEATURE_ISA_SHA512,  1u << 21, 0, "sha512"},
    {ZX_ARM64_FEATURE_ISA_FHM,     1u << 23, 0, "asimdfhm"},
    {ZX_ARM64_FEATURE_ISA_TS,      1u << 27, 0, "flagm"},
    {ZX_ARM64_FEATURE_ISA_I8MM,    0, 1u << 13, "i8mm"},
    {ZX_ARM64_FEATURE_ISA_RNDR,    0, 1u << 16, "rng"},
};
enum { FL_ARM64_FEATURE_COUNT = sizeof fl_arm64_features / sizeof fl_arm64_features[0] };

struct fl_arm64_caps {
    uint32_t hwcap, hwcap2;
};
static inline struct fl_arm64_caps fl_arm64_hwcap(uint32_t flags) {
    struct fl_arm64_caps caps = {0};
    for (unsigned i = 0; i < FL_ARM64_FEATURE_COUNT; ++i)
        if (flags & fl_arm64_features[i].isa) {
            caps.hwcap |= fl_arm64_features[i].hwcap;
            caps.hwcap2 |= fl_arm64_features[i].hwcap2;
        }
    return caps;
}
