// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <errno.h>
#include <string.h>
#include <liblinux/fl_port.h>
#define PAGE_SIZE 4096UL
#undef __weak
#define __weak __attribute__((weak))
#define __must_check
#define __user
#define notrace
static const unsigned char empty_zero_page[PAGE_SIZE];
#define page_to_virt(p) (p)
