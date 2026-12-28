// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <stddef.h>
#define FL_BBOX_NODE "/dev/bbox"
#define FL_BBOX_SYS "/sys/devices/virtual/bbox/bbox/dev"
#ifndef FL_BBOX_MAJOR
#define FL_BBOX_MAJOR 241
#endif
#define FL_BBOX_STR_(x) #x
#define FL_BBOX_STR(x) FL_BBOX_STR_(x)
#define FL_BBOX_DEV FL_BBOX_STR(FL_BBOX_MAJOR) ":0\n"
// An installed board owns the ioctl namespace, including failures. It must
// validate guest access and copy any pointed-to data via guest uaccess.
struct fl_poll_source;
long fl_board_bbox_ioctl(unsigned fd, unsigned command, uintptr_t arg) __attribute__((weak));
int fl_board_bbox_poll(unsigned fd, struct fl_poll_source *source) __attribute__((weak));
long fl_board_bbox_read(unsigned fd, uintptr_t dst, size_t len) __attribute__((weak));
long fl_board_bbox_writev(unsigned fd, uintptr_t vec, size_t count) __attribute__((weak));
void fl_board_bbox_close(unsigned fd) __attribute__((weak));
const char *guest_bbox_module(uintptr_t pc, uintptr_t *offset);
void fl_bbox_tick(void);
void fl_bbox_exception(unsigned tid, unsigned type, unsigned ec, unsigned sig, unsigned code,
                       const char *module, uintptr_t offset);
void fl_bbox_exit(unsigned sig);
