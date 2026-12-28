// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Canonical node table, sorted by path for binary search. Include only where
// pe_nodes is referenced. Count checked against PE_N_COUNT at compile time.
#include "proc-ext-state.h"
static const struct proc_ext_node pe_nodes[PE_N_COUNT] = {
    {"/proc/cpu", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 0
    {"/proc/cpu/alignment", NULL, NULL, 0, 7, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 1
    {"/proc/data-ready", NULL, NULL, 0, 4294967295, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 2
    {"/proc/devhost", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 3
    {"/proc/devhost/root", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 4
    {"/proc/devhost/root/echub", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 5
    {"/proc/devhost/root/echub/ec_version", NULL, "1.0.0\n", 0, 2147483647, 0100444u, {0u, 0u, 0u}, PE_STATIC, 1, 0, 0}, // 6
    {"/proc/devhost/root/kernel_sg", NULL, "", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 0, 0}, // 7
    {"/proc/devhost/root/ldk_buddy_tracker", NULL, "0\n", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 1, 0}, // 8
    {"/proc/devhost/root/touchscreen", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 9
    {"/proc/devhost/root/touchscreen/tp_capacitance_data", NULL, "", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 16, 0}, // 10
    {"/proc/devhost/root/touchscreen0", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 11
    {"/proc/devhost/root/touchscreen0/tp_capacitance_data", NULL, "", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 17, 0}, // 12
    {"/proc/devhost/root/touchscreen1", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 13
    {"/proc/devhost/root/touchscreen1/tp_capacitance_data", NULL, "", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 18, 0}, // 14
    {"/proc/devhost/root/tty", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 15
    {"/proc/devhost/root/tty/driver", NULL, "serinfo:1.0 driver revision:\n", 0, 2147483647, 0100644u, {0u, 0u, 0u}, PE_BUF, 1, 4, 0}, // 16
    {"/proc/device-tree", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 17
    {"/proc/device-tree/rootparam", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 18
    {"/proc/device-tree/rootparam/hardware_version", NULL, "1.1.16\n", 0, 2147483647, 0100444u, {0u, 0u, 0u}, PE_STATIC, 1, 0, 0}, // 19
    {"/proc/device-tree/rootparam/use_product_hwversion", NULL, "1\n", 0, 2147483647, 0100444u, {0u, 0u, 0u}, PE_STATIC, 1, 0, 0}, // 20
    {"/proc/dsmm", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 21
    {"/proc/dsmm/developer", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 22
    {"/proc/dsmm/developer/dsmm.para.dac", NULL, "persist.security.advsec.unlock.animation.disabled = dsmm_service:dsmm_service:0775\nsecurity.dsl.engtest.state = dsmm_service:dsmm_service:0775\nsecurity.dsl.kext_signing.state = dsmm_service:dsmm_service:0775\nsecurity.dsl.ugc-prompt.state = dsmm_service:dsmm_service:0775\nsecurity.dsl.usbmon.state = dsmm_service:dsmm_service:0775\n", 0, 2147483647, 0100444u, {0u, 0u, 0u}, PE_STATIC, 1, 0, 0}, // 23
    {"/proc/dsmm/dsl", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 24
    {"/proc/dsmm/dsl/dsmm.para.dac", NULL, "persist.security.advsec.unlock.animation.disabled = dsmm_service:dsmm_service:0775\nsecurity.dsl.engtest.state = dsmm_service:dsmm_service:0775\nsecurity.dsl.kext_signing.state = dsmm_service:dsmm_service:0775\nsecurity.dsl.ugc-prompt.state = dsmm_service:dsmm_service:0775\nsecurity.dsl.usbmon.state = dsmm_service:dsmm_service:0775\n", 0, 2147483647, 0100444u, {0u, 0u, 0u}, PE_STATIC, 1, 0, 0}, // 25
    {"/proc/hifidsp", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 26
    {"/proc/hifidsp/hifi", NULL, "0\n", 0, 2147483647, 0100440u, {0u, 0u, 0u}, PE_BUF, 1, 19, 0}, // 27
    {"/proc/hifidsp/hifi_pcm_read", NULL, "", 0, 2147483647, 0100440u, {0u, 0u, 0u}, PE_BUF, 1, 21, 0}, // 28
    {"/proc/hifidsp/hifi_volume_meter", NULL, "0 0\n", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 20, 0}, // 29
    {"/proc/hisi_himntn", NULL, "0\n", 0, 2147483647, 0100644u, {0u, 0u, 0u}, PE_BUF, 1, 5, 0}, // 30
    {"/proc/kernel_sg", NULL, "", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 0, 0}, // 31
    {"/proc/kmsg", "kmsg", "", 0, 2147483647, 0100440u, {0u, 0u, 0u}, PE_VFILE, 1, 0, 0}, // 32
    {"/proc/net/aware", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 33
    {"/proc/net/aware/aware_ctrl", NULL, NULL, 0, 4294967295, 0100660u, {0u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 34
    {"/proc/net/aware/bg_pids", NULL, NULL, 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_LIST, 1, 0, 0}, // 35
    {"/proc/net/aware/bg_uids", NULL, NULL, 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_LIST, 1, 1, 0}, // 36
    {"/proc/net/aware/fg_uids", NULL, NULL, 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_LIST, 1, 2, 0}, // 37
    {"/proc/net/dpa_uid", NULL, NULL, 0, 4294967295, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 38
    {"/proc/net/fib_trie", "net/fib_trie", "Main:\n", 0, 2147483647, 0100444u, {0u, 0u, 0u}, PE_VFILE, 1, 0, 0}, // 39
    {"/proc/net/foreground_uid", NULL, NULL, 0, 4294967295, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 40
    {"/proc/net/nat_trav_iface", NULL, "", 0, 2147483647, 0100644u, {0u, 0u, 0u}, PE_STR, 1, 1, PE_F_IFACE | PE_F_LOCAL}, // 41
    {"/proc/net/tcp", "net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n", 0, 2147483647, 0100444u, {0u, 0u, 0u}, PE_VFILE, 1, 0, 0}, // 42
    {"/proc/net/tcp6", "net/tcp6", "  sl  local_address                         rem_address                           st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n", 0, 2147483647, 0100444u, {0u, 0u, 0u}, PE_VFILE, 1, 0, 0}, // 43
    {"/proc/net/udp", "net/udp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n", 0, 2147483647, 0100444u, {0u, 0u, 0u}, PE_VFILE, 1, 0, 0}, // 44
    {"/proc/net/udp6", "net/udp6", "  sl  local_address                         rem_address                           st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n", 0, 2147483647, 0100444u, {0u, 0u, 0u}, PE_VFILE, 1, 0, 0}, // 45
    {"/proc/net/unix", NULL, NULL, 0, 2147483647, 0100444u, {0u, 0u, 0u}, PE_UNIX, 1, 0, 0}, // 46
    {"/proc/no_watermark", NULL, NULL, 0, 4294967295, 0100200u, {0u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 47
    {"/proc/pressure/cpu", NULL, NULL, 0, 2147483647, 0100644u, {0u, 0u, 0u}, PE_PSI, 1, 0, PE_F_NOLIST}, // 48
    {"/proc/pressure/io", NULL, NULL, 0, 2147483647, 0100644u, {0u, 0u, 0u}, PE_PSI, 1, 0, PE_F_NOLIST}, // 49
    {"/proc/pressure/memory", NULL, NULL, 0, 2147483647, 0100644u, {0u, 0u, 0u}, PE_PSI, 1, 0, PE_F_NOLIST}, // 50
    {"/proc/rdr", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 51
    {"/proc/rdr/stats", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 52
    {"/proc/rdr/stats/boot_time", NULL, NULL, 0, 1125899906842623, 0100644u, {0u, 0u, 0u}, PE_U64, 1, 0, PE_F_LOCAL}, // 53
    {"/proc/sensorhub_logbuff", NULL, "", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 3, 0}, // 54
    {"/proc/slabinfo", "slabinfo", "slabinfo - version: 2.1\n", 0, 2147483647, 0100444u, {0u, 0u, 0u}, PE_VFILE, 1, 0, 0}, // 55
    {"/proc/sys/abi", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 56
    {"/proc/sys/abi/swp", NULL, NULL, 0, 7, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 57
    {"/proc/sys/fs/file-max", NULL, NULL, 1, 2147483647, 0100644u, {1048576u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 58
    {"/proc/sys/fs/inotify/max_user_watches", NULL, NULL, 1, 2147483647, 0100644u, {524288u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 59
    {"/proc/sys/fs/pid_max", NULL, NULL, 64, 32768, 0100644u, {32768u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 60
    {"/proc/sys/kernel/dmesg_restrict", NULL, NULL, 0, 1, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 61
    {"/proc/sys/kernel/hung_task_panic", NULL, NULL, 0, 1, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 62
    {"/proc/sys/kernel/hyperhold", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 63
    {"/proc/sys/kernel/hyperhold/cache_limit", NULL, NULL, 0, 1125899906842623, 0100644u, {0u, 0u, 0u}, PE_U64, 1, 0, PE_F_LOCAL}, // 64
    {"/proc/sys/kernel/hyperhold/enable", NULL, "disable", 0, 2147483647, 0100644u, {0u, 0u, 0u}, PE_STR, 1, 0, PE_F_ENDIS | PE_F_LOCAL}, // 65
    {"/proc/sys/kernel/hyperhold/space_size", NULL, NULL, 0, 1125899906842623, 0100644u, {536870912u, 0u, 0u}, PE_U64, 1, 0, PE_F_LOCAL}, // 66
    {"/proc/sys/kernel/hyperhold/swap_target_size", NULL, NULL, 0, 1125899906842623, 0100644u, {67108864u, 0u, 0u}, PE_U64, 1, 0, PE_F_LOCAL}, // 67
    {"/proc/sys/kernel/jitfort", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 68
    {"/proc/sys/kernel/jitfort/jitfort_mode", NULL, NULL, 0, 7, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 69
    {"/proc/sys/kernel/kptr_restrict", NULL, NULL, 0, 2, 0100644u, {2u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 70
    {"/proc/sys/kernel/panic_on_oops", NULL, NULL, 0, 1, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, 0}, // 71
    {"/proc/sys/kernel/perf_cpu_time_max_percent", NULL, NULL, 0, 100, 0100644u, {25u, 0u, 0u}, PE_U32, 1, 0, 0}, // 72
    {"/proc/sys/kernel/perf_event_max_sample_rate", NULL, NULL, 1, 100000000, 0100644u, {100000u, 0u, 0u}, PE_U32, 1, 0, 0}, // 73
    {"/proc/sys/kernel/perf_event_mlock_kb", NULL, NULL, 1, 2147483647, 0100644u, {516u, 0u, 0u}, PE_U32, 1, 0, 0}, // 74
    {"/proc/sys/kernel/perf_event_paranoid", "sys/kernel/perf_event_paranoid", NULL, -1, 4, 0100644u, {2u, 0u, 0u}, PE_I32, 1, 0, 0}, // 75
    {"/proc/sys/kernel/randomize_va_space", NULL, NULL, 0, 2, 0100644u, {2u, 0u, 0u}, PE_U32, 1, 0, 0}, // 76
    {"/proc/sys/kernel/sched_child_runs_first", NULL, NULL, 0, 1, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, 0}, // 77
    {"/proc/sys/kernel/sched_latency_ns", NULL, NULL, 1, 1000000000, 0100644u, {5000000u, 0u, 0u}, PE_U32, 1, 0, 0}, // 78
    {"/proc/sys/kernel/sched_rt_period_us", NULL, NULL, 1, 1000000, 0100644u, {1000000u, 0u, 0u}, PE_U32, 1, 0, 0}, // 79
    {"/proc/sys/kernel/sched_rt_runtime_us", "sys/kernel/sched_rt_runtime_us", NULL, -1, 1000000, 0100644u, {950000u, 0u, 0u}, PE_I32, 1, 0, 0}, // 80
    {"/proc/sys/kernel/sched_schedstats", NULL, NULL, 0, 1, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, 0}, // 81
    {"/proc/sys/kernel/sched_tunable_scaling", NULL, NULL, 0, 2, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, 0}, // 82
    {"/proc/sys/kernel/sched_wakeup_granularity_ns", NULL, NULL, 0, 1000000000, 0100644u, {1000000u, 0u, 0u}, PE_U32, 1, 0, 0}, // 83
    {"/proc/sys/kernel/shmall", NULL, NULL, 1, 2147483647, 0100644u, {2097152u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 84
    {"/proc/sys/kernel/shmmax", NULL, NULL, 1, 2147483647, 0100644u, {2097152u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 85
    {"/proc/sys/kernel/shmmni", NULL, NULL, 1, 65536, 0100644u, {4096u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 86
    {"/proc/sys/kernel/sysrq", NULL, NULL, 0, 255, 0100644u, {1u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 87
    {"/proc/sys/kernel/user_handle_freezing", NULL, NULL, 0, 1, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 88
    {"/proc/sys/kernel/ws_fault_around", NULL, NULL, 0, 7, 0100644u, {1u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 89
    {"/proc/sys/kernel/xpm", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 90
    {"/proc/sys/kernel/xpm/xpm_mode", NULL, NULL, 0, 15, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 91
    {"/proc/sys/net/core/netdev_max_backlog", NULL, NULL, 1, 2147483647, 0100644u, {1000u, 0u, 0u}, PE_U32, 1, 0, 0}, // 92
    {"/proc/sys/net/core/rmem_default", NULL, NULL, 1, 2147483647, 0100644u, {212992u, 0u, 0u}, PE_U32, 1, 0, 0}, // 93
    {"/proc/sys/net/core/rmem_max", NULL, NULL, 1, 2147483647, 0100644u, {212992u, 0u, 0u}, PE_U32, 1, 0, 0}, // 94
    {"/proc/sys/net/core/rps_sock_flow_entries", NULL, NULL, 0, 2147483647, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, 0}, // 95
    {"/proc/sys/net/core/somaxconn", NULL, NULL, 1, 2147483647, 0100644u, {4096u, 0u, 0u}, PE_U32, 1, 0, 0}, // 96
    {"/proc/sys/net/core/wmem_default", NULL, NULL, 1, 2147483647, 0100644u, {212992u, 0u, 0u}, PE_U32, 1, 0, 0}, // 97
    {"/proc/sys/net/core/wmem_max", NULL, NULL, 1, 2147483647, 0100644u, {212992u, 0u, 0u}, PE_U32, 1, 0, 0}, // 98
    {"/proc/sys/net/core/xfrm_acq_expires", NULL, NULL, 1, 2147483647, 0100644u, {30u, 0u, 0u}, PE_U32, 1, 0, 0}, // 99
    {"/proc/sys/net/ipv4/conf", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 100
    {"/proc/sys/net/ipv4/conf/all", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 101
    {"/proc/sys/net/ipv4/conf/all/accept_redirects", NULL, NULL, 0, 1, 0100644u, {1u, 0u, 0u}, PE_U32, 1, 0, 0}, // 102
    {"/proc/sys/net/ipv4/fwmark_reflect", NULL, NULL, 0, 1, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, 0}, // 103
    {"/proc/sys/net/ipv4/ping_group_range", NULL, NULL, 0, 4294967295, 0100644u, {1u, 0u, 0u}, PE_U32, 2, 0, 0}, // 104
    {"/proc/sys/net/ipv4/tcp_default_init_rwnd", NULL, NULL, 1, 65535, 0100644u, {64u, 0u, 0u}, PE_U32, 1, 0, 0}, // 105
    {"/proc/sys/net/ipv4/tcp_fwmark_accept", NULL, NULL, 0, 1, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, 0}, // 106
    {"/proc/sys/net/ipv4/tcp_limit_output_bytes", NULL, NULL, 0, 2147483647, 0100644u, {131072u, 0u, 0u}, PE_U32, 1, 0, 0}, // 107
    {"/proc/sys/net/ipv4/tcp_pacing_ca_ratio", NULL, NULL, 0, 10000, 0100644u, {120u, 0u, 0u}, PE_U32, 1, 0, 0}, // 108
    {"/proc/sys/net/ipv4/tcp_rmem", NULL, NULL, 1, 2147483647, 0100644u, {4096u, 87380u, 6291456u}, PE_U32, 3, 0, 0}, // 109
    {"/proc/sys/net/ipv4/tcp_wmem", NULL, NULL, 1, 2147483647, 0100644u, {4096u, 16384u, 4194304u}, PE_U32, 3, 0, 0}, // 110
    {"/proc/sys/net/ipv6", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 111
    {"/proc/sys/net/ipv6/conf", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 112
    {"/proc/sys/net/ipv6/conf/all", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 113
    {"/proc/sys/net/ipv6/conf/all/accept_redirects", NULL, NULL, 0, 1, 0100644u, {1u, 0u, 0u}, PE_U32, 1, 0, 0}, // 114
    {"/proc/sys/net/ipv6/fwmark_reflect", NULL, NULL, 0, 1, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, 0}, // 115
    {"/proc/sys/net/netfilter", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 116
    {"/proc/sys/net/netfilter/nf_conntrack_checksum", NULL, NULL, 0, 1, 0100644u, {1u, 0u, 0u}, PE_U32, 1, 0, 0}, // 117
    {"/proc/sys/net/netfilter/nf_conntrack_helper", NULL, NULL, 0, 1, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, 0}, // 118
    {"/proc/sys/net/unix", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 119
    {"/proc/sys/net/unix/max_dgram_qlen", NULL, NULL, 1, 65535, 0100644u, {512u, 0u, 0u}, PE_U32, 1, 0, 0}, // 120
    {"/proc/sys/vm/dirty_background_ratio", NULL, NULL, 0, 100, 0100644u, {10u, 0u, 0u}, PE_U32, 1, 0, 0}, // 121
    {"/proc/sys/vm/dirty_expire_centisecs", NULL, NULL, 0, 2147483647, 0100644u, {3000u, 0u, 0u}, PE_U32, 1, 0, 0}, // 122
    {"/proc/sys/vm/dirty_ratio", NULL, NULL, 0, 100, 0100644u, {20u, 0u, 0u}, PE_U32, 1, 0, 0}, // 123
    {"/proc/sys/vm/dirty_writeback_centisecs", NULL, NULL, 0, 2147483647, 0100644u, {500u, 0u, 0u}, PE_U32, 1, 0, 0}, // 124
    {"/proc/sys/vm/extra_free_kbytes", NULL, NULL, 0, 2147483647, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, 0}, // 125
    {"/proc/sys/vm/kswapd_track_load_policy", NULL, NULL, 0, 7, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, 0}, // 126
    {"/proc/sys/vm/memctrl", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 127
    {"/proc/sys/vm/memctrl/mem_ledger", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 128
    {"/proc/sys/vm/memctrl/mem_ledger/mem_ledger_event", NULL, "0\n", 0, 2147483647, 0100644u, {0u, 0u, 0u}, PE_BUF, 1, 2, 0}, // 129
    {"/proc/sys/vm/memctrl/mem_slice", NULL, NULL, 0, 1125899906842623, 0100644u, {0u, 0u, 0u}, PE_U64, 1, 0, PE_F_LOCAL}, // 130
    {"/proc/sys/vm/min_free_kbytes", NULL, NULL, 1, 2147483647, 0100644u, {16384u, 0u, 0u}, PE_U32, 1, 0, 0}, // 131
    {"/proc/sys/vm/min_free_order_shift", NULL, NULL, 0, 64, 0100644u, {3u, 0u, 0u}, PE_U32, 1, 0, 0}, // 132
    {"/proc/sys/vm/mmap_min_addr", NULL, NULL, 0, 655360, 0100644u, {65536u, 0u, 0u}, PE_U32, 1, 0, 0}, // 133
    {"/proc/sys/vm/overcommit_memory", "sys/vm/overcommit_memory", NULL, 0, 2, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, 0}, // 134
    {"/proc/sys/vm/overcommit_ratio", NULL, NULL, 1, 100, 0100644u, {50u, 0u, 0u}, PE_U32, 1, 0, 0}, // 135
    {"/proc/sys/vm/swappiness", NULL, NULL, 0, 200, 0100644u, {60u, 0u, 0u}, PE_U32, 1, 0, 0}, // 136
    {"/proc/sysrq-trigger", NULL, NULL, 0, 2147483647, 0100200u, {0u, 0u, 0u}, PE_SYSRQ, 1, 0, 0}, // 137
    {"/proc/touchscreen", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 138
    {"/proc/touchscreen/data", NULL, "", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 7, 0}, // 139
    {"/proc/touchscreen/dumpdata", NULL, "", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 8, 0}, // 140
    {"/proc/touchscreen/rawdata", NULL, "", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 9, 0}, // 141
    {"/proc/touchscreen0", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 142
    {"/proc/touchscreen0/data", NULL, "", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 10, 0}, // 143
    {"/proc/touchscreen0/dumpdata", NULL, "", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 11, 0}, // 144
    {"/proc/touchscreen0/rawdata", NULL, "", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 12, 0}, // 145
    {"/proc/touchscreen1", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 146
    {"/proc/touchscreen1/data", NULL, "", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 13, 0}, // 147
    {"/proc/touchscreen1/dumpdata", NULL, "", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 14, 0}, // 148
    {"/proc/touchscreen1/rawdata", NULL, "", 0, 2147483647, 0100660u, {0u, 0u, 0u}, PE_BUF, 1, 15, 0}, // 149
    {"/proc/uid_cputime", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 150
    {"/proc/uid_cputime/remove_uid_range", NULL, NULL, 0, 4294967295, 0100644u, {0u, 0u, 0u}, PE_U32, 2, 0, PE_F_LOCAL}, // 151
    {"/proc/uid_cputime/show_uid_stat", NULL, NULL, 0, 2147483647, 0100444u, {0u, 0u, 0u}, PE_UIDTIME, 1, 0, 0}, // 152
    {"/proc/vmallocinfo", NULL, NULL, 0, 2147483647, 0100444u, {0u, 0u, 0u}, PE_VMA, 1, 0, 0}, // 153
    {"/proc/workqueue_statistics_switch", NULL, NULL, 0, 1, 0100664u, {0u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 154
    {"/sys/block", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 155
    {"/sys/block/mmcblk0", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 156
    {"/sys/block/mmcblk0/device", NULL, NULL, 0, 2147483647, 0040555u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 157
    {"/sys/block/mmcblk0/device/cid", NULL, "00000000000000000000000000000000\n", 0, 2147483647, 0100444u, {0u, 0u, 0u}, PE_CID, 1, 0, 0}, // 158
    {"/sys/kernel/hungtask", NULL, NULL, 0, 2147483647, 0040755u, {0u, 0u, 0u}, PE_DIR, 1, 0, 0}, // 159
    {"/sys/kernel/hungtask/enable", NULL, NULL, 0, 1, 0100644u, {0u, 0u, 0u}, PE_U32, 1, 0, PE_F_LOCAL}, // 160
    {"/sys/kernel/hungtask/monitorlist", NULL, "", 0, 2147483647, 0100600u, {0u, 0u, 0u}, PE_BUF, 1, 6, 0}, // 161
    {"/sys/kernel/hungtask/userlist", NULL, NULL, 0, 2147483647, 0100600u, {0u, 0u, 0u}, PE_EXTERNAL, 1, 0, PE_F_EXT}, // 162
};
_Static_assert(sizeof pe_nodes / sizeof pe_nodes[0] == PE_N_COUNT, "pe node count");
