// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/dac.h>
#include <limits.h>

static _Thread_local unsigned groups[128], group_count;
static _Thread_local struct lnxbase_cred_dac snapshot;

void fl_dac_leave(void) {
    group_count = 0;
    snapshot = (struct lnxbase_cred_dac){0};
}
int fl_dac_enter(const struct lnxbase_cred_dac *d, const unsigned *list, unsigned count) {
    fl_dac_leave();
    if (!d || !d->cnode_idx || d->cnode_idx == UINT_MAX ||
        d->uid == UINT_MAX || d->gid == UINT_MAX || d->suid == UINT_MAX ||
        d->sgid == UINT_MAX || d->euid == UINT_MAX || d->egid == UINT_MAX ||
        d->fsuid == UINT_MAX || d->fsgid == UINT_MAX || (d->umask & ~0777))
        return -22;
    if (count > sizeof groups / sizeof *groups || (count && !list))
        return -22;
    for (unsigned i = 0; i < count; ++i) {
        if (list[i] == UINT_MAX)
            return -22;
        groups[i] = list[i];
    }
    group_count = count;
    snapshot = *d;
    return 0;
}
unsigned lnxbase_current_cnode_idx(void) {
    return snapshot.cnode_idx;
}
void lnxbase_get_dac(struct lnxbase_cred_dac *out) {
    if (out) {
        const unsigned invalid = UINT_MAX;
        *out = snapshot.cnode_idx ? snapshot : (struct lnxbase_cred_dac){
            0, invalid, invalid, invalid, invalid, invalid, invalid, invalid, invalid, 0777};
    }
}

static int member(unsigned gid, unsigned primary) {
    if (!snapshot.cnode_idx || gid == UINT_MAX)
        return 0;
    if (gid == primary)
        return 1;
    for (unsigned i = 0; i < group_count; ++i)
        if (groups[i] == gid)
            return 1;
    return 0;
}
int liblinux_pal_in_group_p(unsigned gid) { return member(gid, snapshot.fsgid); }
int liblinux_pal_in_egroup_p(unsigned gid) { return member(gid, snapshot.egid); }
