// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// storage_daemon/storage_mount_info.json. The trusted mount owner publishes
// only these layouts, never arbitrary paths or handles from its namespace.
enum { HOME_OTHER, HOME_OTHER_APPS, HOME_MANAGER_APPS, HOME_MANAGER, HOME_SHARED, HOME_PRIVATE, HOME_COUNT };
#define HOME_FLAG(k) (1u << (8u + (k)))
static const struct hm_pair home_pairs[] = {
    {"/storage/media/%u/local/files/Docs", "/currentUser/other"},
    {"/mnt/user/%u/nosharefs/appdata", "/currentUser/other/appdata"},
    {"/mnt/user/%u/nosharefs/appdata", "/currentUser/filemgr/appdata"},
    {"/storage/media/%u/local/files/Docs", "/currentUser/filemgr"},
    {"/mnt/user/%u/currentUser/other", "/sharefs/docs/currentUser"},
    {"/mnt/user/%u/currentUser/filemgr", "/nosharefs/docs/currentUser"}
};
static inline int home_target(const char *path, unsigned *user) {
    if (strncmp(path, "/mnt/user/", 10)) return -1;
    path += 10;
    if (!hm_user(&path, user)) return -1;
    for (int i=0; i<HOME_COUNT; ++i)
        if (!strcmp(path, home_pairs[i].target)) return i;
    return -1;
}
static inline int home_check(unsigned user, int kind, const char *source, const char *options) {
    char wanted[128];
    snprintf(wanted, sizeof wanted, home_pairs[kind].source, user);
    if (strcmp(source, wanted)) return -EINVAL;
    if (kind >= HOME_MANAGER) return options ? -EINVAL : 0;
    snprintf(wanted, sizeof wanted, "%soverride_support_delete,user_id=%u",
             kind == HOME_OTHER ? "" : "sniffer,", user);
    return options && !strcmp(options, wanted) ? 0 : -EINVAL;
}
static inline void home_publish(struct hm_state *state, unsigned user, int kind, int enable) {
    if (enable) atomic_fetch_or(&state->active[user], HOME_FLAG(kind));
    else atomic_fetch_and(&state->active[user], ~HOME_FLAG(kind));
}
static inline int home_translate(const struct hm_state *state, char path[512], unsigned uid) {
    const char *s = path + 10;
    unsigned user;
    if (!hm_user(&s, &user)) return 0;
    int alias = hm_prefix(s, home_pairs[HOME_SHARED].target) ? HOME_SHARED :
                hm_prefix(s, home_pairs[HOME_PRIVATE].target) ? HOME_PRIVATE : -1;
    if (alias < 0) return 0;
    unsigned mask = atomic_load(&state->active[user]);
    int origin = alias == HOME_SHARED ? HOME_OTHER : HOME_MANAGER;
    if (!(mask & HOME_FLAG(alias)) || !(mask & HOME_FLAG(origin))) return 0;
    if (uid >= 10000 && uid / HM_UID_BASE != user) return -EACCES;
    s += strlen(home_pairs[alias].target);
    for (const char *p=s; *p; ++p)
        if (*p=='/' && (p[1]=='/' || hm_prefix(p,"/..") || hm_prefix(p,"/."))) return -EINVAL;
    char base[128];
    if (hm_prefix(s, "/appdata")) {
        int app = alias == HOME_SHARED ? HOME_OTHER_APPS : HOME_MANAGER_APPS;
        if (!(mask & HOME_FLAG(app))) return -ENOENT;
        snprintf(base, sizeof base, home_pairs[app].source, user);
        s += sizeof "/appdata" - 1;
    } else {
        if (!(mask & (1u << HM_ACCOUNT))) return -ENOENT;
        snprintf(base, sizeof base, "/data/service/el2/%u/hmdfs/account/files/Docs", user);
    }
    size_t len = strlen(base), rest = strlen(s)+1;
    if (len+rest > 512) return -ENAMETOOLONG;
    memmove(path+len,s,rest);
    memcpy(path,base,len);
    return 0;
}
