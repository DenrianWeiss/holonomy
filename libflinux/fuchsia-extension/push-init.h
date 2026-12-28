// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

// PushBaseRsp::GetErrDescription() for PushManagerService::Init.
// Consume an exact, non-NUL-terminated field. Never return guest text.
static inline const char *push_init_failure(const char *p, size_t n, int *error) {
    static const struct { const char *prefix, *label; } branches[] = {
        {"PushManagerInfrastructure(", "infrastructure"},
        {"PushConnectionService(", "connection"},
        {"PushMessageDistribute(", "distribute"},
        {"PushOpenApi(", "open_api"},
        {"AddAllSystemAbilityListener(", "sa_listener"},
    };
    if (!p || !error || n < 3 || n > 40 || p[n - 1] != ')')
        return NULL;
    for (size_t i = 0; i < sizeof branches / sizeof *branches; ++i) {
        size_t j = strlen(branches[i].prefix);
        if (j >= n - 1 || memcmp(p, branches[i].prefix, j))
            continue;
        int neg = p[j] == '-';
        j += neg;
        if (j >= n - 1 || n - 1 - j > 10 || p[j] == '0')
            return NULL;
        int64_t value = 0;
        for (; j < n - 1; ++j) {
            if (p[j] < '0' || p[j] > '9')
                return NULL;
            value = value * 10 + p[j] - '0';
        }
        if (value > (int64_t)INT32_MAX + neg)
            return NULL;
        *error = (int)(neg ? -value : value);
        return branches[i].label;
    }
    return NULL;
}
