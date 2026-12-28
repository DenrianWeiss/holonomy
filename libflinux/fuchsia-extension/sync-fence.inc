// SPDX-License-Identifier: GPL-2.0-only
long fl_event_sync_ioctl(int fd, unsigned long cmd, uintptr_t arg) {
    if (cmd == FL_SYNC_IOC_FILE_INFO) {
        struct fl_sync_file_info in, out;
        if (__arch_copy_from_user(&in, (void *)arg, sizeof in))
            return -EFAULT;
        struct event_state *st = handles[description(fd)].event_state;
        if (!st)
            return -EBADF;
        memset(&out, 0, sizeof out);
        out.status = atomic_load(&st->count) ? 1 : 0;
        out.num_fences = 1;
        out.sync_fence_info = in.sync_fence_info;
        memcpy(out.name, "sw_sync_fence", sizeof "sw_sync_fence");
        if (in.num_fences && in.sync_fence_info) {
            struct fl_sync_fence_info item;
            memset(&item, 0, sizeof item);
            item.status = out.status;
            item.timestamp_ns = (uint64_t)zx_clock_get_monotonic();
            memcpy(item.driver_name, "sw_sync", sizeof "sw_sync");
            if (copyout((uintptr_t)in.sync_fence_info, &item, sizeof item) < 0)
                return -14;
        }
        return copyout(arg, &out, sizeof out) < 0 ? -14 : 0;
    }
    if (cmd == FL_SYNC_IOC_MERGE) {
        struct fl_sync_merge_data m;
        if (__arch_copy_from_user(&m, (void *)arg, sizeof m))
            return -EFAULT;
        if (by_fd(m.fd2) != &event_node)
            return -EINVAL;
        int ready1 = fl_fence_acquire_ready(fd), ready2 = fl_fence_acquire_ready(m.fd2);
        if (ready1 < 0 || ready2 < 0)
            return -EBADF;
        uint64_t pt = 0;
        int merged = fl_fence_eventfd_create(ready1 && ready2 ? 1 : 0, &pt);
        if (merged < 0)
            return merged;
        m.fence = merged;
        m.flags = m.pad = 0;
        if (copyout(arg, &m, sizeof m) < 0) {
            close_fd(merged);
            return -14;
        }
        return 0;
    }
    return -ENOTTY;
}
