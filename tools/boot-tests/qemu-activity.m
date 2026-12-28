// SPDX-License-Identifier: GPL-2.0-only
#import <Foundation/Foundation.h>
#include <unistd.h>

// Scope the activity to the VM process. The machine may still sleep.
static id activity;
__attribute__((constructor)) static void boot_activity(void) {
    @autoreleasepool {
        if (strcmp(getprogname(), "qemu-system-aarch64") != 0) return;
        activity = [[NSProcessInfo processInfo]
            beginActivityWithOptions:NSActivityUserInitiatedAllowingIdleSystemSleep
            reason:@"Running an interactive Zircon boot test"];
        if (activity) fprintf(stderr, "FL_HOST_ACTIVITY pid=%d\n", getpid());
    }
}
