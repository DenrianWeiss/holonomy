#!/bin/sh
# The public header lives in the HM userspace include tree in the same archive.
set -eu
mkdir -p include/libkillinfo
tar xOzf /source.tar.gz ./kernel/kernel/hongmeng/hm-verif-kernel/ulibs/include/libkillinfo/kill_info_struct.h >include/libkillinfo/kill_info_struct.h
grep -q 'struct kill_event_info_s' include/libkillinfo/kill_info_struct.h
cat >>drivers/kill_info_detector/Makefile <<'END'

CFLAGS_kill_info_detector.o += -std=gnu11 -include linux/types.h -include linux/mutex.h -include linux/uaccess.h -include linux/ktime.h
END
