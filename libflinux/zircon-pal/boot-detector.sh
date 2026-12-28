#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run in a disposable copy of the original Huawei 6.6 sources.
set -eu
src=drivers/hwbootfail/common/single/bootfail_common.c
dst=samples/ldk/zircon_boot_detector.c
grep -qx CONFIG_BOOT_DETECTOR_SINGLE_FRAME=y .config
{
    sed -n '1,5p' "$src"
    cat <<'HEADER'
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/semaphore.h>
#include <linux/uaccess.h>
#include <hwbootfail/chipsets/common/bootfail_common.h>
#include <hwbootfail/chipsets/common/bootfail_timer.h>
HEADER
    sed -n '/^#define NOTIFY_RECV_MAGIC/p; /^#define NOTIFY_SEND_MAGIC/p
        /^enum proc_logs_param/,/^};/p
        /^struct bootfail_char_device {/,/^};/p
        /^struct bootfail_notify_data {/,/^};/p
        /^static bool is_cmd_of_stage(/,/^}/p
        /^static bool is_cmd_of_boot_timer(/,/^}/p
        /^static bool is_cmd_of_action_timer(/,/^}/p
        /^static bool is_cmd_of_ioctl_others(/,/^}/p' "$src"
    echo 'static struct bootfail_char_device bootfail_dev;'
    echo 'static struct bootfail_notify_data notify_handle_data;'
    sed -n '/^void boot_detector_device_init(/,/^}/p
        /^unsigned int boot_detector_poll(/,/^}/p
        /^unsigned int boot_detector_release(/,/^}/p' "$src" |
        sed 's/memset_s(\&notify_handle_data, sizeof(struct bootfail_notify_data), 0, sizeof(struct bootfail_notify_data))/memset(\&notify_handle_data, 0, sizeof(notify_handle_data))/;
        s/filep != bootfail_dev.filep/filep != READ_ONCE(bootfail_dev.filep)/;
        s/if (notify_handle_data.state != INVALID)/if (READ_ONCE(notify_handle_data.state) != INVALID)/;
        s/bootfail_dev.filep = NULL;/WRITE_ONCE(bootfail_dev.filep, NULL);/'
    cat /port/boot-detector.c
} >"$dst"
grep -q '^unsigned int boot_detector_release(' "$dst"
echo 'obj-y += zircon_boot_detector.o' >>samples/ldk/Makefile
