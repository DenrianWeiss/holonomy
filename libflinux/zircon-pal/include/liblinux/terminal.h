// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <zircon/types.h>
// Process leaders and secondary thread IDs occupy disjoint ranges.
enum { FL_PID_LIMIT = 32768, FL_SECONDARY_THREADS = 512,
       FL_TID_LIMIT = FL_PID_LIMIT + FL_SECONDARY_THREADS,
       FL_THREAD_SLOTS = FL_SECONDARY_THREADS + 2 };
// Each supervisor has exactly one leader. Slot zero is never live.
static inline unsigned fl_thread_slot(unsigned tid, unsigned leader) {
    if (tid && tid < FL_PID_LIMIT && tid == leader)
        return 1;
    return tid >= FL_PID_LIMIT && tid < FL_TID_LIMIT ? tid - FL_PID_LIMIT + 2 : 0;
}
struct tty_info {
    int tty_sid;
    unsigned tty_dev_no;
    char *tty_name;
    unsigned f_mode;
};
unsigned fl_fanotify_mask(void);
void fl_fanotify_publish(unsigned);
int fl_session_start(int pid, int sid, int group, zx_handle_t table);
int fl_session_update(int sid, int group);
int fl_session_query(int pid, int *sid, int *group);
int fl_session_share(zx_handle_t *table);
int fl_session_reserve(void);
int fl_session_reserve_ns(int newpid, int newnet);
int fl_netns_alive(unsigned id);
unsigned fl_session_netns(void);
int fl_pidns_root(void);
int fl_pidns_outer(int id);
int fl_pidns_inner(int id);
int fl_session_parent(void);
unsigned fl_session_generation(int pid);
unsigned fl_session_binder_owner(void);
int fl_session_reap(int pid, unsigned generation);
int liblinux_pal_set_control_terminal(struct tty_info *, int);
int liblinux_pal_get_control_terminal_devno(unsigned *);
// A devpts device number is only unique within one devpts instance.
int fl_session_set_pty(struct tty_info *, int, zx_koid_t);
void fl_session_release_pty(int, zx_koid_t);
int liblinux_pal_get_sid(void);
int liblinux_pal_get_sid_pgid(int *, int *);
int liblinux_pal_get_pgid(void);
int liblinux_pal_set_pgrp(int, int);
int liblinux_pal_get_pgrp(int);
int liblinux_pal_current_pgrp_isorphaned(void);
