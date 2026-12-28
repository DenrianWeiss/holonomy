// SPDX-License-Identifier: GPL-2.0-only
// OpenHarmony hdf_kevent.c and osal_sysevent.c. Observe the backend's
// applied power word, never the requested value, brightness or pixel data.
int fl_hdf_display_state(unsigned *off) {
    if (fl_board_hdf_display_state)
        return fl_board_hdf_display_state(off);
    return guest_fb ? fb_power_word(guest_fb, 8, off) : -ENODEV;
}
static int extra_notify(const struct hk_event *e) {
    struct vi_reply reply;
    zx_handle_t done = 0;
    int rc = hub_kevent(VI_HK_SEND, 0, e, &reply, &done);
    if (rc <= 0)
        return rc;
    guest_wait_unlock();
    rc = zx_object_wait_one(done, ZX_USER_SIGNAL_0, zx_deadline_after(5000000000LL), NULL);
    guest_wait_lock();
    zx_handle_close(done);
    return rc == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : rc ? -EIO : 0;
}
// Resolve through a trusted board manifest. Service subscriptions to
// statically registered VM devices are not driver load/unload requests.
static int extra_module(const char *service, int remove) {
    if (!fl_board_hdf_resolve || !fl_board_hdf_loaded)
        return -ENODEV;
    struct hk_event e = {.cls = HK_MODULE, .id = remove ? HK_REMOVE : HK_INSTALL};
    int rc = fl_board_hdf_resolve(service, e.name, sizeof e.name);
    if (rc)
        return rc;
    if (!hk_valid(&e))
        return -EINVAL;
    int loaded = fl_board_hdf_loaded(e.name);
    if (loaded < 0)
        return loaded;
    if (!!loaded == !remove)
        return remove ? -ENOENT : 0;
    rc = extra_notify(&e);
    if (rc)
        return rc;
    loaded = fl_board_hdf_loaded(e.name);
    return loaded < 0 ? loaded : !!loaded == !remove ? 0 : -ENODEV;
}
static int extra_suspend(unsigned state) {
    if (!fl_board_hdf_suspend && state == 3)
        return -EOPNOTSUPP; // no persistent hibernation image
    struct vi_reply reply;
    zx_handle_t wake = 0;
    int rc = 0;
    if (!fl_board_hdf_suspend) {
        rc = hub_input(VI_HK_IDLE, 0, 0, 0, &reply, &wake);
        if (rc < 0)
            return rc;
    }
    rc = extra_notify(&(struct hk_event){.cls = HK_POWER, .id = HK_SUSPEND});
    if (!rc && fl_board_hdf_suspend) {
        guest_wait_unlock();
        rc = fl_board_hdf_suspend(state);
        guest_wait_lock();
    } else if (!rc) {
        zx_handle_t interrupt;
        rc = fl_poll_begin(0, 0, 0, &interrupt);
        if (!rc) {
            zx_wait_item_t w[] = {{wake, ZX_USER_SIGNAL_0, 0}, {interrupt, ZX_USER_SIGNAL_0, 0}};
            guest_wait_unlock();
            int err = zx_object_wait_many(w, 2, ZX_TIME_INFINITE);
            guest_wait_lock();
            rc = fl_poll_end(err ? -EIO : w[0].pending ? 0 : -EINTR);
        }
    }
    if (wake) {
        hub_input(VI_HK_IDLE, 0, 1, 0, &reply, NULL);
        zx_handle_close(wake);
    }
    int resumed = extra_notify(&(struct hk_event){.cls = HK_POWER, .id = HK_RESUME});
    return rc ? rc : resumed;
}
static int extra_kevent(unsigned id, unsigned cmd, struct extra_wr *w, uintptr_t addr) {
    struct vi_reply vi;
    if (cmd >= 0x6203)
        return hub_input(VI_HDF_LISTEN, id, cmd & 255, 0, &vi, NULL);
    if (cmd == 0x6201) {
        struct hk_event e = {0};
        if (w->cmd != 1)
            return -EOPNOTSUPP;
        if (w->wsize != sizeof e.token)
            return -EINVAL;
        if (__arch_copy_from_user(&e.token, (void *)w->input, sizeof e.token))
            return -EFAULT;
        return hub_kevent(VI_HK_ACK, id, &e, &vi, NULL);
    }
    int rc = hub_input(VI_HDF_PEEK, id, 0, 0, &vi, NULL);
    if (rc)
        return rc;
    struct extra_reply r = {0};
    extra_buf(&r, &vi.kevent, offsetof(struct hk_event, name));
    if (vi.kevent.name[0])
        extra_buf(&r, vi.kevent.name, strlen(vi.kevent.name) + 1);
    else
        extra_word(&r, 0);
    if (w->rsize < r.used) {
        w->rsize = r.used;
        rc = -208;
    } else {
        if (copyout(w->output, r.data, r.used) < 0)
            return -EFAULT;
        w->consumed = r.used;
        w->cmd = HK_ID;
    }
    if (copyout(addr, w, sizeof *w) < 0)
        return -EFAULT;
    return rc ? rc : hub_input(VI_HDF_COMMIT, id, 0, 0, &vi, NULL);
}
