// SPDX-License-Identifier: MIT
#pragma once
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

#define FL_VTEST_SOCKET "/dev/socket/fl-virgl"

static inline bool
fl_claim_virpipe(unsigned uid, const char *exe, const char *comm, unsigned *claimed)
{
   if (uid != 1003)
      return false;
   if (strcmp(exe, "/system/bin/render_service") &&
       strcmp(comm, "render_service"))
      return false;
   return !__atomic_exchange_n(claimed, 1, __ATOMIC_ACQ_REL);
}

static inline bool
fl_is_first_rs_screen(void)
{
   static unsigned claimed;
   char exe[128] = {0}, comm[16] = {0};
   if (getuid() != 1003)
      return false;
   ssize_t size = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
   if (size < 0)
      exe[0] = 0;
   (void)prctl(PR_GET_NAME, comm, 0, 0, 0);
   return fl_claim_virpipe(getuid(), exe, comm, &claimed);
}

static inline void
fl_virgl_trace(const char *stage)
{
   char message[160];
   int n = snprintf(message, sizeof(message), "FL_VIRGL pid=%d %s", (int)getpid(), stage);
   int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
   if (fd >= 0) {
      if (n > 0 && n < (int)sizeof(message))
         (void)write(fd, message, n);
      close(fd);
   }
}
