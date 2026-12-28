#pragma once
// Keep fixed device indices independent of the machine CPU count. The
// metadata table is shared once for the entire guest, never per process.
enum { FL_BOOT_DEVICE_MAX = 1024, FL_SYS_CPU_MAX = 512,
       FL_CPU_FIXED = 6, FL_CPU_PER_CORE = 14,
       FL_CPU_ROWS = FL_CPU_FIXED + FL_CPU_PER_CORE * FL_SYS_CPU_MAX,
       FL_USB_META_START = FL_BOOT_DEVICE_MAX + FL_CPU_ROWS,
       FL_ALL_DEVICE_MAX = FL_USB_META_START + 34 };
