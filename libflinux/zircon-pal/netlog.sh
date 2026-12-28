#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Retain Huawei's native /proc/net/netlog FIFO, HiSysEvent encoder and
# socket attribution. Never use the sending worker's PID for TCP retries.
set -eu
list=arch/liblinux/scripts/zircon_objs.txt
for option in NET PROC_FS HISYSEVENT HUAWEI_KSTATE HUAWEI_FEATURE_PRINT_PID_NAME; do
    grep -qx "CONFIG_$option=y" .config
done
grep -q '^void pr_netlog(' samples/ldk/netlog.c
grep -q '^void pr_hisysevent(' samples/ldk/netlog.c
grep -q 'pid = inet->sk.sk_socket->pid;' drivers/huawei_platform/power/pid_socket/pid_socket.c
grep -q 'CONFIG_NET).*netlog.o' samples/ldk/Makefile
echo 'samples/ldk/netlog.o' >>"$list"
grep -Fx 'drivers/huawei_platform/power/pid_socket/%' arch/liblinux/scripts/gen_liblinux_6_6_objs.txt >>"$list"
