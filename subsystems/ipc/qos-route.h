// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Only the supervisor sees these endpoints. Secondary TIDs are runner-local.
struct qos_remote {
    unsigned target, generation, cmd, sender, uid, capable;
    unsigned tid, binder_owner; // owner pins the sender namespace for secondary TIDs
    int value;
    int64_t deadline;
};
int hub_qos_attach(unsigned, unsigned, zx_handle_t *);
int hub_qos_send(const struct qos_remote *);
