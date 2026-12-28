// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include "klog-quota-core.h"
// Only public, read-only procfs data. No caller-supplied kernel paths,
// task directories, debug output, keys, kernel addresses or sysrq.
#define FL_VOLUME_PROC 40u
#define FL_VOLUME_PROC_READ 43u
#define FL_VOLUME_PROC_WRITE 44u
#define FL_VOLUME_QUOTACTL 45u
#define FL_PROC_PAGE 4096u
#define PROC_PUBLIC(X) \
    X(CMDLINE, "cmdline") X(CID, "bootdevice/cid") X(BOOTNAME, "bootdevice/name") \
    X(VERSION, "version") X(FILESYSTEMS, "filesystems") X(DEVICES, "devices") \
    X(MISC, "misc") X(CPUINFO, "cpuinfo") X(MEMINFO, "meminfo") \
    X(STAT, "stat") X(UPTIME, "uptime") X(LOADAVG, "loadavg") X(VMSTAT, "vmstat") \
    X(SWAPS, "swaps") X(PARTITIONS, "partitions") X(DISKSTATS, "diskstats") \
    X(OSTYPE, "sys/kernel/ostype") X(OSRELEASE, "sys/kernel/osrelease") \
    X(KVERSION, "sys/kernel/version") X(HOSTNAME, "sys/kernel/hostname") \
    X(DOMAINNAME, "sys/kernel/domainname") X(NGROUPS, "sys/kernel/ngroups_max") \
    X(RANDOM, "sys/kernel/random/boot_id") X(ENTROPY, "sys/kernel/random/entropy_avail") \
    X(UUID, "sys/kernel/random/uuid") X(OVERCOMMIT, "sys/vm/overcommit_memory") \
    X(SWAPPINESS, "sys/vm/swappiness") X(MINFREE, "sys/vm/min_free_kbytes") \
    X(DIRTY, "sys/vm/dirty_ratio") X(DIRTY_BG, "sys/vm/dirty_background_ratio") \
    X(PIPE_MAX, "sys/fs/pipe-max-size") X(INOTIFY_QUEUE, "sys/fs/inotify/max_queued_events") \
    X(INOTIFY_WATCHES, "sys/fs/inotify/max_user_watches") X(INOTIFY_INSTANCES, "sys/fs/inotify/max_user_instances") \
    X(PRESSURE_CPU, "pressure/cpu") X(PRESSURE_IO, "pressure/io") X(PRESSURE_MEMORY, "pressure/memory") \
    X(PROTOCOLS, "net/protocols") X(SOCKSTAT, "net/sockstat") X(SOCKSTAT6, "net/sockstat6") \
    X(NETDEV, "net/dev") X(NETROUTE, "net/route") X(NET6, "net/if_inet6") \
    X(NETARP, "net/arp") X(IPV6ROUTE, "net/ipv6_route") X(SNMP, "net/snmp") \
    X(NETSTAT, "net/netstat") X(IPLOCAL, "sys/net/ipv4/ip_local_port_range") \
    X(SOMAXCONN, "sys/net/core/somaxconn") X(SHMMAX, "sys/kernel/shmmax") \
    X(SHMALL, "sys/kernel/shmall") X(SHMMNI, "sys/kernel/shmmni")
#define FL_P_ENUM(id, path) FL_P_##id,
enum { FL_P_INVALID, PROC_PUBLIC(FL_P_ENUM) FL_P_COUNT };
#undef FL_P_ENUM
#define FL_P_NAME(id, path) [FL_P_##id] = "/proc/" path,
static const char *const fl_proc_paths[FL_P_COUNT + 1] = { PROC_PUBLIC(FL_P_NAME) [FL_P_COUNT] = 0 };
#undef FL_P_NAME
#undef PROC_PUBLIC
