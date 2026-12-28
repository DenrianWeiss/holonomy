// SPDX-License-Identifier: GPL-2.0-only
// drivers/staging/hievent/hievent_driver.c. The internal 4-byte header
// counts towards read's return value, but is not prepended to the payload.
struct bbox_hievent_header { uint16_t len, header_size; };
static void bbox_ring_copy(struct bbox_state *s, size_t pos, void *buf, size_t n, int write) {
    size_t cap = sizeof s->ring;
    pos %= cap;
    size_t first = n < cap - pos ? n : cap - pos;
    if (write) {
        memcpy(s->ring + pos, buf, first);
        memcpy(s->ring, (char *)buf + first, n - first);
    } else {
        memcpy(buf, s->ring + pos, first);
        memcpy((char *)buf + first, s->ring, n - first);
    }
}
static void bbox_drop(struct bbox_state *s, size_t count) {
    s->head = (s->head + count) % sizeof s->ring;
    s->used -= count;
    if (!s->used)
        zx_object_signal(dp_notify, ZX_USER_SIGNAL_3, 0);
}
static long bbox_writev(unsigned fd, uintptr_t arg, size_t count) {
    if (!(file_status(fd) & 3))
        return -EBADF;
    if (fl_board_bbox_ioctl)
        return fl_board_bbox_writev ? fl_board_bbox_writev(description(fd), arg, count) : -EOPNOTSUPP;
    if (!dp_state)
        return -ENODEV;
    struct { uintptr_t base; size_t len; } vec[2];
    uint32_t code;
    if (count != 2)
        return -EINVAL;
    if (__arch_copy_from_user(vec, (void *)arg, sizeof vec))
        return -EFAULT;
    if (vec[0].len != sizeof code || __arch_copy_from_user(&code, (void *)vec[0].base, sizeof code) ||
        code != 0x7bcdabcd)
        return -EINVAL;
    struct bbox_hievent_header h = {vec[1].len, sizeof h};
    unsigned char payload[BBOX_RING - sizeof h];
    if (vec[1].len > sizeof payload)
        return -ENOMEM;
    if (h.len < 4 || __arch_copy_from_user(payload, (void *)vec[1].base, h.len))
        return -EIO;
    DP_GUARD();
    struct bbox_state *s = &dp_state->bbox;
    while (s->used && s->used + h.len + sizeof h >= sizeof s->ring) {
        struct bbox_hievent_header old;
        bbox_ring_copy(s, s->head, &old, sizeof old, 0);
        bbox_drop(s, old.len + sizeof old);
    }
    bbox_ring_copy(s, s->head + s->used, &h, sizeof h, 1);
    bbox_ring_copy(s, s->head + s->used + sizeof h, payload, h.len, 1);
    s->used += h.len + sizeof h;
    zx_object_signal(dp_notify, 0, ZX_USER_SIGNAL_3);
    return sizeof code + h.len;
}
static long bbox_read(unsigned fd, uintptr_t arg, size_t len) {
    if ((file_status(fd) & 3) == 1)
        return -EBADF;
    if (fl_board_bbox_ioctl)
        return fl_board_bbox_read ? fl_board_bbox_read(description(fd), arg, len) : -EOPNOTSUPP;
    if (!dp_state)
        return -ENODEV;
    for (;;) {
        {
            DP_GUARD();
            struct bbox_state *s = &dp_state->bbox;
            if (s->used) {
                struct bbox_hievent_header h;
                bbox_ring_copy(s, s->head, &h, sizeof h, 0);
                if (len < h.len + sizeof h) {
                    bbox_drop(s, s->used);
                    return -ENOMEM;
                }
                unsigned char data[BBOX_RING - sizeof h];
                bbox_ring_copy(s, s->head + sizeof h, data, h.len, 0);
                if (copyout(arg, data, h.len) < 0)
                    return -EFAULT;
                bbox_drop(s, sizeof h + h.len);
                return sizeof h + h.len;
            }
        }
        if (file_status(fd) & 0x800)
            return -EAGAIN;
        if (fl_poll_interrupted())
            return -EINTR;
        guest_wait_unlock();
        zx_status_t status = zx_object_wait_one(dp_notify, ZX_USER_SIGNAL_3,
                                               zx_clock_get_monotonic() + 100000000LL, NULL);
        guest_wait_lock();
        if (!bbox_node(handles[fd].file))
            return -EBADF;
        if (status != ZX_OK && status != ZX_ERR_TIMED_OUT)
            return -EIO;
    }
}
