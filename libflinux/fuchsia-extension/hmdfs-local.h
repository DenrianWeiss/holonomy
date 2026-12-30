// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

// The local device has a single contributor to each merge view. All file
// operations still go through the existing guest backing tree and its DAC.
enum { HM_UID_BASE = 200000, HM_USERS = 1 + INT32_MAX / HM_UID_BASE };
enum hm_kind { HM_ACCOUNT, HM_NON, HM_SHARE, HM_MEDIA, HM_CLOUD, HM_DOCS, HM_COUNT };
enum { HM_NO_DELETE = 1u << HM_COUNT };
struct hm_state {
    _Atomic unsigned active[HM_USERS];
};
struct hm_pair { const char *source, *target; };
static const struct hm_pair hm_pairs[] = {
    {"/data/service/el2/%u/hmdfs/account", "/mnt/hmdfs/%u/account"},
    {"/data/service/el2/%u/hmdfs/non_account", "/mnt/hmdfs/%u/non_account"},
    {"/data/service/el2/%u/share", "/mnt/share/%u"},
    {"/mnt/hmdfs/%u/account/device_view", "/storage/media/%u"},
    {"/mnt/hmdfs/%u/account/cloud_merge_view", "/storage/cloud/%u"},
    {"/mnt/hmdfs/%u/account/device_view/local/files/Docs", "/storage/cloud/%u/files/Docs"}
};
static inline int hm_user(const char **p, unsigned *user) {
    const char *s = *p;
    if (*s < '0' || *s > '9' || (*s == '0' && s[1] >= '0' && s[1] <= '9'))
        return 0;
    unsigned n = 0;
    do {
        n = n * 10u + (unsigned)(*s++ - '0');
        if (n >= HM_USERS)
            return 0;
    } while (*s >= '0' && *s <= '9');
    if (*s && *s != '/')
        return 0;
    *p = s;
    *user = n;
    return 1;
}
static inline int hm_prefix(const char *s, const char *p) {
    size_t n = strlen(p);
    return !strncmp(s, p, n) && (!s[n] || s[n] == '/');
}
#include "sharefs-home.h"
// Return the suffix within the mounted view, never an unchecked user id.
static inline const char *hm_path(const char *path, unsigned *user, unsigned *kind) {
    const char *s;
    if (!strncmp(path, "/mnt/hmdfs/", 11)) {
        s = path + 11;
        if (!hm_user(&s, user))
            return NULL;
        if (hm_prefix(s, "/account")) {
            *kind = HM_ACCOUNT;
            return s + 8;
        }
        if (hm_prefix(s, "/non_account")) {
            *kind = HM_NON;
            return s + 12;
        }
        return NULL;
    }
    if (!strncmp(path, "/mnt/share/", 11)) {
        *kind = HM_SHARE;
        s = path + 11;
    } else if (!strncmp(path, "/storage/media/", 15)) {
        *kind = HM_MEDIA;
        s = path + 15;
    } else if (!strncmp(path, "/storage/cloud/", 15)) {
        *kind = HM_CLOUD;
        s = path + 15;
    } else {
        return NULL;
    }
    return hm_user(&s, user) ? s : NULL;
}
static inline int hm_translate(const struct hm_state *state, char path[512], unsigned uid) {
    if (!strncmp(path, "/mnt/user/", 10))
        return home_translate(state, path, uid);
    unsigned user, kind;
    const char *suffix = hm_path(path, &user, &kind);
    if (!suffix)
        return 0;
    unsigned mask = atomic_load(&state->active[user]);
    if (!(mask & (1u << kind)))
        return 0;
    if (uid >= 10000 && uid / HM_UID_BASE != user)
        return -EACCES;
    for (const char *p = suffix; *p; ++p)
        if (*p == '/' && (p[1] == '/' || hm_prefix(p, "/..") || hm_prefix(p, "/.")))
            return -EINVAL;
    char base[128];
    unsigned lower = kind == HM_MEDIA || kind == HM_CLOUD ? HM_ACCOUNT : kind;
    int n = snprintf(base, sizeof base, hm_pairs[lower].source, user);
    if (kind == HM_MEDIA) {
        if (!*suffix)
            n = snprintf(base, sizeof base, "/mnt/data/%u/hmdfs/.account/device_view", user);
        else if (hm_prefix(suffix, "/local"))
            suffix += 6;
        else
            return -ENOENT;
    } else if (kind == HM_ACCOUNT || kind == HM_NON) {
        if (!*suffix || !strcmp(suffix, "/device_view"))
            n = snprintf(base, sizeof base, "/mnt/data/%u/hmdfs/.%s",
                         user, kind == HM_ACCOUNT ? "account" : "non_account");
        else if (hm_prefix(suffix, "/device_view/local"))
            suffix += sizeof "/device_view/local" - 1;
        else if (hm_prefix(suffix, "/merge_view"))
            suffix += sizeof "/merge_view" - 1;
        else if (hm_prefix(suffix, "/cloud_merge_view"))
            suffix += sizeof "/cloud_merge_view" - 1;
        else
            return -ENOENT;
    }
    size_t rest = strlen(suffix) + 1;
    if (n < 0 || (size_t)n >= sizeof base || n + rest > 512)
        return -ENAMETOOLONG;
    memmove(path + n, suffix, rest);
    memcpy(path, base, (size_t)n);
    return 0;
}
static inline int hm_protected(const struct hm_state *state, const char *path) {
    if (strncmp(path, "/data/service/el2/", 18))
        return 0;
    const char *p = path + 18;
    unsigned user;
    if (!hm_user(&p, &user) || !hm_prefix(p, "/hmdfs/account"))
        return 0;
    const char *leaf = strrchr(p, '/');
    return leaf && !strcmp(leaf, "/.remote_share") && (atomic_load(&state->active[user]) & HM_NO_DELETE);
}
static inline int hm_transition(struct hm_state *state, unsigned user, unsigned kind,
                                int mount, unsigned options) {
    if (user >= HM_USERS || kind >= HM_COUNT)
        return -EINVAL;
    unsigned bit = 1u << kind;
    unsigned mask = atomic_load(&state->active[user]);
    for (;;) {
        if (mount && (mask & bit))
            return -EBUSY;
        if (!mount && !(mask & bit))
            return -EINVAL;
        unsigned next = mask;
        if (mount) {
            if (kind >= HM_MEDIA && !(mask & (1u << HM_ACCOUNT)))
                return -ENOENT;
            if (kind == HM_DOCS && !(mask & (1u << HM_CLOUD)))
                return -ENOENT;
            next |= bit;
            if (kind == HM_ACCOUNT)
                next |= options & HM_NO_DELETE;
        } else {
            if (kind == HM_ACCOUNT) {
                if (mask & ((1u << HM_MEDIA) | (1u << HM_CLOUD)))
                    return -EBUSY;
                next &= ~HM_NO_DELETE;
            }
            if (kind == HM_CLOUD && (mask & (1u << HM_DOCS))) {
                if (!(options & 2))
                    return -EBUSY;
                next &= ~(1u << HM_DOCS);
            }
            next &= ~bit;
        }
        if (atomic_compare_exchange_weak(&state->active[user], &mask, next))
            return 0;
    }
}

// mount_argument_utils.cpp and storage_mount_info.json. Never consume a
// second path from the options without checking its user and destination.
static inline int hm_options(char *data, unsigned user, unsigned kind, const char *dst,
                              unsigned *options) {
    char expected[128];
    unsigned seen = 0;
    *options = 0;
    for (char *p = data; p;) {
        char *next = strchr(p, ',');
        if (next)
            *next++ = 0;
        unsigned bit;
        if (!strncmp(p, "user_id=", 8)) {
            snprintf(expected, sizeof expected, "user_id=%u", user);
            if (strcmp(p, expected))
                return -EINVAL;
            bit = 1;
        } else if (kind == HM_SHARE) {
            return -EOPNOTSUPP;
        } else if (!strncmp(p, "local_dst=", 10)) {
            if (strcmp(p + 10, dst))
                return -EINVAL;
            bit = 2;
        } else if (!strcmp(p, "merge")) {
            bit = 4;
        } else if (!strcmp(p, "ra_pages=512")) {
            bit = 8;
        } else if (!strncmp(p, "cache_dir=", 10)) {
            snprintf(expected, sizeof expected, "cache_dir=/data/service/el2/%u/hmdfs/cache/%s_cache/",
                     user, kind == HM_ACCOUNT ? "account" : "non_account");
            if (strcmp(p, expected))
                return -EINVAL;
            bit = 16;
        } else if (!strncmp(p, "cloud_dir=", 10)) {
            snprintf(expected, sizeof expected, "cloud_dir=/mnt/data/%u/cloud", user);
            if (strcmp(p, expected))
                return -EINVAL;
            bit = 32;
        } else if (!strcmp(p, "no_delete_name=.remote_share") && kind == HM_ACCOUNT) {
            bit = 64;
            *options = HM_NO_DELETE;
        } else {
            return -EOPNOTSUPP;
        }
        if (seen & bit)
            return -EINVAL;
        seen |= bit;
        p = next;
    }
    unsigned required = kind == HM_SHARE ? 1u : 7u;
    return (seen & required) == required ? 0 : -EINVAL;
}
