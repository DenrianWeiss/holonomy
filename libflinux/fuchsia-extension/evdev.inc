// SPDX-License-Identifier: GPL-2.0-only
// ARM64 evdev UAPI. Capability masks are derived from VirtIO config space.
static long evdev_copy(uintptr_t to, const void *data, size_t size, size_t limit) {
    return copyout(to, data, size < limit ? size : limit);
}
static long evdev_ioctl(int fd, unsigned cmd, uintptr_t arg) {
    struct vi_reply r;
    unsigned id = handles[fd].kind;
    unsigned num = cmd & 255, size = (cmd >> 16) & 16383;
    switch (cmd) {
    case 0x40044590: return hub_input(VI_GRAB, id, !!arg, 0, &r, NULL);
    case 0x40044591: return arg ? -EINVAL : hub_input(VI_REVOKE, id, 0, 0, &r, NULL);
    case 0x400445a0: {
        unsigned clock;
        if (__arch_copy_from_user(&clock, (void *)arg, sizeof clock))
            return -EFAULT;
        return clock > 7 ? -EINVAL : hub_input(VI_CLOCK, id, clock, 0, &r, NULL);
    }
    default: break;
    }
    if ((cmd & 0xc000ff00) != 0x80004500)
        return -ENOTTY;
    int rc = hub_input(VI_CAPS, id, 0, 0, &r, NULL);
    if (rc)
        return rc;
    struct vi_caps *c = &r.caps;
    // Bitmap ioctls use whole unsigned long words on AArch64.
    uint64_t bits = 0;
    switch (num) {
    case 1: {
        unsigned version = 0x10001;
        return size != 4 ? -EINVAL : copyout(arg, &version, 4) < 0 ? -EFAULT : 0;
    }
    case 2:
        return size != 8 ? -EINVAL : copyout(arg, c->id, 8) < 0 ? -EFAULT : 0;
    case 6: return evdev_copy(arg, c->name, strlen(c->name) + 1, size);
    case 7: {
        char phys[40];
        int n = snprintf(phys, sizeof phys, "virtio-mmio.%u/input%d", c->source, input_device(by_fd(fd))-1);
        return evdev_copy(arg, phys, (size_t)n + 1, size);
    }
    case 8: return -ENOENT;
    case 9: bits = c->properties; break;
    case 0x0a: {
        if (size < 4)
            return -EINVAL;
        uint32_t code;
        if (__arch_copy_from_user(&code, (void *)arg, sizeof code))
            return -EFAULT;
        int32_t values[VI_MT_SLOTS];
        unsigned count = (size - 4) / 4;
        if (count > VI_MT_SLOTS)
            count = VI_MT_SLOTS;
        int n = vi_mt_values(c, code, values, count);
        if (n < 0)
            return n;
        return !n || copyout(arg + 4, values, (unsigned)n * 4) >= 0 ? 0 : -EFAULT;
    }
    case 0x18: return evdev_copy(arg, c->pressed, sizeof c->pressed, size);
    case 0x19: case 0x1a: case 0x1b: break;
    case 0x20: bits = c->types; break;
    case 0x21: return evdev_copy(arg, c->keys, sizeof c->keys, size);
    case 0x22: memcpy(&bits, c->rel, sizeof c->rel); break;
    case 0x23: memcpy(&bits, c->abs, sizeof c->abs); break;
    case 0x24: case 0x25: case 0x31: case 0x32: case 0x35: break;
    default:
        if (num < 0x40 || num > 0x7f)
            return -EINVAL;
        num -= 0x40;
        if (!(c->abs[num/8] & (1u << (num%8))))
            return -EINVAL;
        return evdev_copy(arg, c->axes + num, sizeof *c->axes, size) < 0 ? -EFAULT : 0;
    }
    return evdev_copy(arg, &bits, sizeof bits, size);
}
static long evdev_io(long nr, int fd, const uint64_t *x) {
    if (extra_input_index(by_fd(fd)))
        return -ENOSYS;
    switch (nr) {
    case FL_read: {
        if ((handles[description(fd)].flags & 3) == 1)
            return -EBADF;
        if (!x[2])
            return 0;
        size_t n = x[2] / sizeof(struct vi_event);
        if (!n)
            return -EINVAL;
        if (n > VI_BATCH)
            n = VI_BATCH;
        struct vi_reply reply;
        for (;;) {
            int count = hub_input(VI_READ, handles[fd].kind, n, 0, &reply, NULL);
            if (count != -EAGAIN) {
                if (count < 0)
                    return count;
                if ((unsigned)count > n)
                    return -EIO;
                return copyout(x[1], reply.events, count * sizeof *reply.events);
            }
            int rc = wait_event_counter(fd, 0, 1);
            if (rc)
                return rc;
        }
    }
    case FL_ioctl: return evdev_ioctl(fd, x[1], x[2]);
    case FL_write: case FL_writev: return -EOPNOTSUPP;
    case FL_pread64: case FL_pwrite64: case FL_preadv: case FL_pwritev: case FL_lseek:
        return -ESPIPE;
    default: return -ENOSYS;
    }
}
