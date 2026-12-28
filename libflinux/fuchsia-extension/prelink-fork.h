// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Wire prefix shared by the fork snapshot and the early launcher. The first
// five regions contain guest mappings. The two optional slots are empty
// VMARs, reserved before ASLR places the child supervisor and its mappings.
enum {
    FL_FORK_MAPPED = 5,
    FL_FORK_RELRO = FL_FORK_MAPPED,
    FL_FORK_LOADER,
    FL_FORK_REGIONS,
    FL_FIRST_GUARD_HANDLE = 8,
};
#define FL_LOADER_WINDOW (32UL << 20)
