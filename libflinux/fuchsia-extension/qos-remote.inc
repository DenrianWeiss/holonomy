// SPDX-License-Identifier: GPL-2.0-only
// Included with FL_QOS_ROUTING in the integrated runner. Signal endpoints
// retain their original parent-death lifetime and take priority over QoS.
#include "../ipc/qos-route.h"
static int qos_local(unsigned cmd, struct fl_qos_data *op);
static int qos_remote_apply(const struct qos_remote *m) {
    if (m->target != (unsigned)pid || m->generation != fl_session_generation(pid))
        return -ESRCH;
    if (zx_clock_get_monotonic() >= m->deadline)
        return -ETIMEDOUT;
    if (m->tid != m->target) {
        if (m->cmd != FL_QOS_LEGACY_TID || !m->binder_owner ||
            m->binder_owner != fl_session_binder_owner())
            return -ESRCH;
        unsigned slot = fl_thread_slot(m->tid, pid);
        if (!slot || !signals[slot].live)
            return -ESRCH;
    }
    if (!fl_qos_remote_allowed(m->uid, cred.uid, cred.ruid, m->capable))
        return -EPERM;
    struct fl_qos_legacy_arg arg = {(int)m->tid, m->value};
    struct fl_qos_data op;
    int rc = fl_qos_legacy_wire(m->cmd, &arg, &op);
    return rc ? rc : qos_local(m->cmd, &op);
}
static void qos_receive(zx_handle_t rx) {
    struct qos_remote m;
    unsigned bytes = 0, count = 0;
    zx_handle_t reply;
    if (zx_channel_read(rx, 0, &m, &reply, sizeof m, 1, &bytes, &count) || !count)
        return;
    int rc = -EINVAL;
    if (bytes == sizeof m) {
        GATE_LOCK();
        rc = qos_remote_apply(&m);
        GATE_UNLOCK();
    }
    zx_channel_write(reply, 0, &rc, sizeof rc, NULL, 0);
    zx_handle_close(reply);
}
static int qos_request(unsigned cmd, const struct fl_qos_legacy_arg *arg) {
    unsigned target = arg->id, owner = 0;
    if (target >= FL_PID_LIMIT) {
        // A secondary TID is unique only within a supervisor. Never scan
        // unrelated processes or reuse a previous (already returned) sender.
        if (cmd != FL_QOS_LEGACY_TID || target >= FL_TID_LIMIT)
            return -ESRCH;
        target = binder_qos_caller(&owner);
        if (!owner || target == (unsigned)pid)
            return -ESRCH;
    }
    if (target <= 1 || target >= FL_PID_LIMIT || !tasks ||
        !(unsigned)tasks->owner[target] || tasks->proc[target].zombie)
        return -ESRCH;
    struct qos_remote m = {.target=target, .generation=fl_session_generation(target),
        .tid=arg->id, .binder_owner=owner, .cmd=cmd, .sender=pid, .uid=cred.uid, .capable=!!(cred.effective & (1ULL << 23)),
        .value=arg->value, .deadline=zx_deadline_after(500000000)};
    GATE_UNLOCK();
    int rc = hub_qos_send(&m);
    GATE_LOCK();
    return rc;
}
