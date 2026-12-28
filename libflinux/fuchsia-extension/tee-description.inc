// SPDX-License-Identifier: GPL-2.0-only
// A tc_file contains live TEEC session pointers and is itself the agent
// registration key. It must never move when the lowest descriptor closes.
struct guest_tc_description {
    struct fl_tc_file session;
    unsigned descriptors, calls;
};
static void tc_destroy_if_idle(struct guest_tc_description *o) {
    if (!o->descriptors && !o->calls) {
        fl_tc_close(&o->session);
        free(o);
    }
}
static int tc_install(int fd, int privileged, const struct fl_tc_handoff *handoff) {
    struct guest_tc_description *o = calloc(1, sizeof *o);
    if (!o)
        return -ENOMEM;
    int rc = handoff ? fl_tc_import(&o->session, handoff) : fl_tc_open(&o->session, privileged);
    if (rc) {
        free(o);
        return rc;
    }
    o->descriptors = 1;
    handles[fd].tc = o;
    return 0;
}
static void tc_release(int fd) {
    struct guest_tc_description *o = handles[fd].tc;
    handles[fd].tc = NULL;
    if (!o || --o->descriptors)
        return;
    // FL_TC_WAIT may be outside the guest gate. Closing the final number
    // cancels its registration, but cannot free a still-active file.
    fl_agent_cleanup(&o->session);
    tc_destroy_if_idle(o);
}
static long tc_ioctl(int fd, unsigned cmd, uintptr_t arg) {
    struct guest_tc_description *o = handles[fd].tc;
    if (!o)
        return -EBADF;
    ++o->calls;
    long rc = handles[fd].file == &tc_private && cmd != FL_TC_INFO
        ? fl_agent_control(&o->session, cmd, arg, guest_arena(), unlock_guest, lock_guest)
        : fl_tc_ioctl(&o->session, cmd, arg);
    --o->calls;
    tc_destroy_if_idle(o);
    return rc;
}
