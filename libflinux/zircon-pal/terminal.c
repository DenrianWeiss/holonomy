// SPDX-License-Identifier: GPL-2.0-only
// One supervisor-only VMO per boot. A PID stays pinned by its process,
// session, group and foreground tty references, including during fork.
#include <liblinux/terminal.h>
#include <liblinux/account_snapshot.h>
#include <liblinux/rtc.h>
#include <stdatomic.h>
#include <zircon/process.h>
#include <zircon/syscalls.h>

struct sessions {
    _Atomic uint64_t member[FL_PID_LIMIT];   // session and process group
    _Atomic uint64_t terminal[FL_PID_LIMIT]; // device and foreground process group
    _Atomic uint64_t tty_object[FL_PID_LIMIT]; // PTY VMO koid or legacy device key
    _Atomic unsigned next, serial, next_binder;
    _Atomic uint64_t available[(FL_PID_LIMIT + 63) / 64];
    _Atomic unsigned refs[FL_PID_LIMIT], generation[FL_PID_LIMIT];
    _Atomic uint64_t parent[FL_PID_LIMIT]; // parent generation and PID
    _Atomic uint64_t pidns[FL_PID_LIMIT]; // namespace leader generation and outer pid
    _Atomic unsigned netns[FL_PID_LIMIT];
    struct fl_clock_state clock;
    _Atomic unsigned fanotify_mask;
    struct fl_account_snapshot account_snapshot;
};
enum { SESSION_BYTES = (sizeof(struct sessions) + 4095) & ~4095UL };
_Static_assert(sizeof(struct sessions) <= SESSION_BYTES, "shared session ABI");
static struct sessions *sessions;
struct fl_account_snapshot *fl_account_snapshot_get(void) {
    return sessions ? &sessions->account_snapshot : NULL;
}
// Before session startup the standalone DMA probe has only one supervisor.
static _Atomic unsigned early_mask;
unsigned fl_fanotify_mask(void) {
    return atomic_load(sessions ? &sessions->fanotify_mask : &early_mask);
}
void fl_fanotify_publish(unsigned mask) {
    atomic_store(sessions ? &sessions->fanotify_mask : &early_mask, mask);
}
static zx_handle_t backing;
static int self;

static int valid(int n) { return n > 0 && n < FL_PID_LIMIT; }
static uint64_t pair(unsigned a, unsigned b) { return ((uint64_t)a << 32) | b; }

int fl_session_start(int pid, int sid, int group, zx_handle_t table) {
    if (sessions || !valid(pid) || !valid(sid) || !valid(group) || (pid == 1) != !table)
        return -22;
    if (!table && zx_vmo_create(SESSION_BYTES, 0, &table))
        return -12;
    uintptr_t addr;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, table, 0,
                    SESSION_BYTES, &addr)) {
        zx_handle_close(table);
        return -12;
    }
    sessions = (void *)addr;
    fl_clock_attach(&sessions->clock);
    self = pid;
    backing = table;
    if (pid == 1) {
        if (sid != 1 || group != 1)
            return -22;
        sessions->next = 2;
        sessions->serial = FL_PID_LIMIT;
        sessions->next_binder = FL_PID_LIMIT;
        sessions->generation[1] = 1;
        sessions->refs[1] = 3;
        sessions->member[1] = pair(1, 1);
    } else if (!sessions->parent[pid] || sessions->member[pid] != pair(sid, group)) {
        return -22;
    }
    return 0;
}

int fl_session_share(zx_handle_t *table) {
    if (!backing || !table)
        return -1;
    return zx_handle_duplicate(backing, ZX_RIGHT_DUPLICATE | ZX_RIGHT_TRANSFER | ZX_RIGHT_MAP | ZX_RIGHT_READ |
                               ZX_RIGHT_WRITE, table) ? -12 : 0;
}

// Only the final release publishes a free slot. Competing allocators
// claim it with a single atomic bit clear, never by sampling refs == 0.
static void drop_ref(unsigned id) {
    if (atomic_fetch_sub(&sessions->refs[id], 1) == 1)
        atomic_fetch_or(&sessions->available[id / 64], 1UL << (id % 64));
}
static unsigned reuse_id(void) {
    for (unsigned i = 0; i < (FL_PID_LIMIT + 63) / 64; ++i) {
        uint64_t bits = sessions->available[i];
        while (bits) {
            unsigned bit = __builtin_ctzl(bits);
            if (atomic_compare_exchange_weak(&sessions->available[i], &bits, bits & (bits - 1)))
                return i * 64 + bit;
        }
    }
    return 0;
}

static void drop_member(uint64_t member) {
    drop_ref(member >> 32);
    drop_ref((unsigned)member);
}

unsigned fl_session_generation(int pid) {
    return sessions && valid(pid) ? sessions->generation[pid] : 0;
}

// Preserve the original 16-bit owner field. Only a recycled PID that
// actually uses Binder needs a new owner, and old handles never alias.
unsigned fl_session_binder_owner(void) {
    static atomic_uint owner;
    if (!sessions || sessions->generation[self] < FL_PID_LIMIT)
        return self;
    unsigned id = owner;
    if (id)
        return id;
    unsigned next = sessions->next_binder;
    do {
        if (next > UINT16_MAX)
            return owner;
    } while (!atomic_compare_exchange_weak(&sessions->next_binder, &next, next + 1));
    atomic_compare_exchange_strong(&owner, &id, next);
    return owner;
}

#include "session-ns.inc"
int fl_session_reserve(void) {
    return fl_session_reserve_ns(0, 0);
}
int fl_session_reserve_ns(int newpid, int newnet) {
    if (!sessions)
        return -22;
    // One private PID level per supervisor tree. Reject nesting explicitly.
    if (newpid && sessions->pidns[self])
        return -28;
    unsigned id = sessions->next;
    while (id < FL_PID_LIMIT &&
           !atomic_compare_exchange_weak(&sessions->next, &id, id + 1)) {}
    unsigned generation = id;
    if (id >= FL_PID_LIMIT) {
        id = reuse_id();
        if (!id)
            return -11;
        generation = sessions->serial;
        do {
            if (generation == UINT32_MAX)
                return -11;
        } while (!atomic_compare_exchange_weak(&sessions->serial, &generation, generation + 1));
    }
    // The caller serializes fork and changes of its own membership.
    // Pin inherited IDs before the child supervisor can start.
    sessions->refs[id] = 1;
    uint64_t inherited = sessions->member[self];
    atomic_fetch_add(&sessions->refs[inherited >> 32], 1);
    atomic_fetch_add(&sessions->refs[(unsigned)inherited], 1);
    sessions->generation[id] = generation;
    sessions->parent[id] = pair(sessions->generation[self], self);
    sessions->pidns[id] = newpid ? pair(generation, id) : sessions->pidns[self];
    sessions->netns[id] = newnet ? generation : sessions->netns[self];
    sessions->member[id] = inherited;
    return (int)id;
}
int fl_session_parent(void) {
    if (!sessions || self == 1)
        return 0;
    uint64_t owner = sessions->parent[self];
    unsigned parent = owner;
    return valid(parent) && sessions->member[parent] &&
           sessions->generation[parent] == owner >> 32 ? (int)parent : 1;
}
// Only the reserving parent can retire a failed fork or a consumed wait.
int fl_session_reap(int pid, unsigned generation) {
    if (!sessions || pid <= 1 || !valid(pid))
        return -22;
    uint64_t owner = pair(sessions->generation[self], self);
    if (sessions->generation[pid] != generation ||
        !atomic_compare_exchange_strong(&sessions->parent[pid], &owner, 0))
        return -3;
    uint64_t tty = atomic_exchange(&sessions->terminal[pid], 0);
    sessions->tty_object[pid] = 0;
    if (tty)
        drop_ref((unsigned)tty);
    drop_member(atomic_exchange(&sessions->member[pid], 0));
    sessions->netns[pid] = 0;
    sessions->pidns[pid] = 0;
    drop_ref(pid);
    return 0;
}
int fl_session_update(int sid, int group) {
    if (!sessions || !valid(sid) || !valid(group))
        return -22;
    uint64_t old = sessions->member[self];
    if ((sid != self && sid != (int)(old >> 32)) ||
        (group != self && group != (int)(unsigned)old))
        return -1;
    atomic_fetch_add(&sessions->refs[sid], 1);
    atomic_fetch_add(&sessions->refs[group], 1);
    sessions->member[self] = pair(sid, group);
    drop_member(old);
    return 0;
}
int fl_session_query(int pid, int *sid, int *group) {
    if (!sessions || !valid(pid) || !sid || !group)
        return -22;
    uint64_t id = sessions->member[pid];
    if (!id)
        return -3;
    *sid = id >> 32;
    *group = (unsigned)id;
    return 0;
}
int liblinux_pal_get_sid_pgid(int *sid, int *group) {
    return fl_session_query(self, sid, group);
}
int liblinux_pal_get_sid(void) {
    int sid, group;
    int rc = liblinux_pal_get_sid_pgid(&sid, &group);
    return rc ? rc : sid;
}
int liblinux_pal_get_pgid(void) {
    int sid, group;
    int rc = liblinux_pal_get_sid_pgid(&sid, &group);
    return rc ? rc : group;
}

static int set_terminal(struct tty_info *info, int preempt, uint64_t key) {
    if (!info || !info->tty_name || !info->tty_dev_no || (unsigned)preempt > 1)
        return -22;
    int sid = liblinux_pal_get_sid();
    // No TTY takeover without a separate administrative ability provider.
    if (sid <= 0 || sid != self || !(info->f_mode & 1) ||
        (info->tty_sid && info->tty_sid != sid))
        return -1;
    // Reserve the session before checking other owners. Two concurrent
    // claims of the same object cannot both pass the scan.
    uint64_t old = 0;
    if (!atomic_compare_exchange_strong(&sessions->tty_object[sid], &old, key))
        return old == key && sessions->terminal[sid] >> 32 == info->tty_dev_no ? 0 : -1;
    for (int i = 1; i < FL_PID_LIMIT; i++) {
        if (i != sid && sessions->tty_object[i] == key) {
            sessions->tty_object[sid] = 0;
            return -1;
        }
    }
    atomic_fetch_add(&sessions->refs[sid], 1);
    sessions->terminal[sid] = pair(info->tty_dev_no, sid);
    return 0;
}
#define TTY_DEVICE_KEY (UINT64_C(1) << 63)
int liblinux_pal_set_control_terminal(struct tty_info *info, int preempt) {
    return info ? set_terminal(info, preempt, TTY_DEVICE_KEY | info->tty_dev_no) : -22;
}
int fl_session_set_pty(struct tty_info *info, int preempt, zx_koid_t koid) {
    if (!koid || (koid & TTY_DEVICE_KEY))
        return -22;
    return set_terminal(info, preempt, koid);
}
void fl_session_release_pty(int sid, zx_koid_t koid) {
    if (!sessions || !valid(sid) || !koid || (koid & TTY_DEVICE_KEY))
        return;
    // Pin the SID across a concurrent leader reap. Otherwise a reused
    // SID could publish a different terminal between the two exchanges.
    unsigned refs = sessions->refs[sid];
    do {
        if (!refs)
            return;
    } while (!atomic_compare_exchange_weak(&sessions->refs[sid], &refs, refs + 1));
    uint64_t old = koid;
    if (!atomic_compare_exchange_strong(&sessions->tty_object[sid], &old, TTY_DEVICE_KEY)) {
        drop_ref(sid);
        return;
    }
    uint64_t tty = atomic_exchange(&sessions->terminal[sid], 0);
    old = TTY_DEVICE_KEY;
    atomic_compare_exchange_strong(&sessions->tty_object[sid], &old, 0);
    if (tty)
        drop_ref((unsigned)tty);
    drop_ref(sid);
}
int liblinux_pal_get_control_terminal_devno(unsigned *devno) {
    int sid = liblinux_pal_get_sid();
    if (sid < 0)
        return sid;
    unsigned d = sessions->terminal[sid] >> 32;
    if (!d)
        return -6;
    if (devno)
        *devno = d;
    return 0;
}
int liblinux_pal_get_pgrp(int sid) {
    if (!valid(sid))
        return -22;
    if (sid != liblinux_pal_get_sid())
        return -25;
    int group = (unsigned)sessions->terminal[sid];
    return group ? group : -25;
}
int liblinux_pal_set_pgrp(int sid, int group) {
    if (!valid(group) || !valid(sid))
        return -22;
    if (sid != liblinux_pal_get_sid())
        return -25;
    unsigned refs = sessions->refs[group];
    do {
        if (!refs)
            return -3;
    } while (!atomic_compare_exchange_weak(&sessions->refs[group], &refs, refs + 1));
    int rc = -3;
    for (int i = 1; i < FL_PID_LIMIT; i++) {
        if (sessions->member[i] != pair(sid, group))
            continue;
        uint64_t old = sessions->terminal[sid];
        while (old) {
            if (atomic_compare_exchange_weak(&sessions->terminal[sid], &old, pair(old >> 32, group))) {
                drop_ref((unsigned)old);
                return 0;
            }
        }
        rc = -25;
        break;
    }
    drop_ref(group);
    return rc;
}
int liblinux_pal_current_pgrp_isorphaned(void) {
    int sid, group, parent_sid, parent_group;
    return liblinux_pal_get_sid_pgid(&sid, &group) ||
           fl_session_query(fl_session_parent(), &parent_sid, &parent_group) ||
           parent_sid != sid || parent_group == group;
}
