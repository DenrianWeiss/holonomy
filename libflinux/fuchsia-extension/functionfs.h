// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <liblinux/poll.h>
struct file;
#ifdef FL_CORE_IMAGES
static int fl_ffs_node(const struct file *);
static long fl_ffs_path(const char *, long, uint64_t *);
static long fl_ffs_mount(const char *, long, const char *, uint64_t *);
static long fl_ffs_statfs(const char *, uint64_t);
static long fl_ffs_link(const char *, const char *);
static long fl_ffs_fd(const struct file *, int, long, uint64_t *);
static int fl_ffs_poll(int, struct fl_pollfd *, struct fl_poll_source *);
#else
#define fl_ffs_node(f) 0
#define fl_ffs_path(p,n,x) (-38)
#define fl_ffs_mount(p,n,t,x) (-38)
#define fl_ffs_statfs(p,o) (-38)
#define fl_ffs_link(p,t) (-38)
#define fl_ffs_fd(f,d,n,x) (-38)
#define fl_ffs_poll(d,p,s) (-38)
#endif
