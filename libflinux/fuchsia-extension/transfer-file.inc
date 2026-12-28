// GATE_LOCK spans descriptor resolution through offset publication. The
// read-only bootfs mapping includes sparse zero pages and remains valid
// across pager faults. Pass it directly to Zircon, never a guest pointer.
// Defined by bootfs-io.inc later in files.c. Share the ROM eligibility,
// package exclusions and unsupported-hint fallback with ordinary reads.
static void rom_copy_prefetch(const struct file *, size_t, size_t);

static size_t transfer_bootfs(zx_handle_t output, size_t offset, const struct file *from,
                              size_t src, size_t count) {
    const unsigned char *data = from->data + src;
    const size_t chunk = 256u << 10;
    const int timed = count >= chunk;
    int64_t hint_ns = 0, write_ns = 0, peak_ns = 0;
    unsigned writes = 0, retries = 0;
    size_t done = 0;
    int split = 0;
    while (done < count) {
        size_t n = count - done;
        if (n > chunk)
            n = chunk;
        int64_t start = timed ? zx_clock_get_monotonic() : 0;
        if (split) {
            n = guest_io_chunk((uintptr_t)(data + done), n);
            n = guest_io_chunk(offset + done, n);
            ++retries;
        } else {
            // Warm only the validated span we are about to write. A hint
            // never advances either offset or proves any byte readable.
            rom_copy_prefetch(from, src + done, n);
        }
        int64_t ready = timed && !split ? zx_clock_get_monotonic() : start;
        int status = zx_vmo_write(output, data + done, offset + done, n);
        ++writes;
        if (timed) {
            int64_t elapsed = zx_clock_get_monotonic() - ready;
            hint_ns += ready - start;
            write_ns += elapsed;
            if (elapsed > peak_ns)
                peak_ns = elapsed;
        }
        if (status) {
            // Zircon has no bytes-written out parameter. Replay the failed
            // extent up to each source and destination page boundary to
            // recover a readable prefix even for unaligned offsets.
            if (split || (guest_io_chunk((uintptr_t)(data + done), n) == n &&
                          guest_io_chunk(offset + done, n) == n))
                break;
            split = 1;
            continue;
        }
        done += n;
    }
    if (timed) {
        static unsigned samples;
        unsigned seq = ++samples;
        if (count >= (8u << 20) || split || done < count || !(seq & (seq - 1))) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            char msg[224];
            snprintf(msg, sizeof msg,
                     "FL_TRANSFER_ROM pid=%u src=%zu bytes=%zu done=%zu writes=%u retries=%u "
                     "hint_us=%lld write_us=%lld peak_us=%lld seq=%u\n",
                     pid, src, count, done, writes, retries, hint_ns / 1000LL,
                     write_ns / 1000LL, peak_ns / 1000LL, seq);
            zx_debug_write(msg, strlen(msg));
        }
    }
    return done;
}

// A writable or aliased source must still be read through its VMO.
static size_t transfer_workspace(zx_handle_t input, size_t src, zx_handle_t output, size_t dst, size_t count) {
    unsigned char page[4096];
    size_t done = 0;
    while (done < count) {
        size_t n = count - done;
        if (n > sizeof page)
            n = sizeof page;
        if (zx_vmo_read(input, page, src + done, n) || zx_vmo_write(output, page, dst + done, n))
            break;
        done += n;
    }
    return done;
}

static long transfer_file(long nr, uint64_t *x) {
    int range = nr == FL_copy_file_range;
    int in = range ? x[0] : x[1], out = range ? x[2] : x[0];
    uintptr_t src = range ? x[1] : x[2], dst = range ? x[3] : 0;
    size_t count = range ? x[4] : x[3];
    const struct file *from = by_fd(in), *to = by_fd(out);
    if (!from || !to)
        return -9;
    size_t a = desc_pos_load(in), b = desc_pos_load(out);
    if ((src && __arch_copy_from_user(&a, (const void *)src, sizeof a)) ||
        (dst && __arch_copy_from_user(&b, (const void *)dst, sizeof b)))
        return -14;
    if (range && (unsigned)x[5])
        return -22;
    // Native liblinux VFS descriptors use -EXDEV on copy_file_range so cp
    // falls back to ordinary read/write rather than failing on -EINVAL.
    if (from == &linux_slot || to == &linux_slot)
        return range ? -EXDEV : -EOPNOTSUPP;
    if ((from->mode >> 12) != 8 || (to->mode >> 12) != 8)
        return range && ((from->mode >> 12) == 4 || (to->mode >> 12) == 4) ? -21 : -22;
    // Linux 6.6 generic_file_rw_checks reports O_APPEND on copy_file_range as EBADF.
    if ((handles[description(in)].flags & 3) == 1 || !(handles[description(out)].flags & 3) ||
        (handles[description(out)].flags & 0x400))
        return -9;
    if (!range && (handles[description(out)].flags & 0x400))
        return -22;
    struct file *target = mutable_node(to);
    if (!target)
        return range ? -EXDEV : -30;
    if (*to->path && !storage_child(to->path) && !in_mount(to->path, "/tmp") &&
        !general_tmpfs_child(to->path))
        return -30;
    zx_handle_t input = backing(from);
    if (!input) {
        uintptr_t delta = (uintptr_t)from - (uintptr_t)files;
        if (delta % sizeof *files || delta / sizeof *files >= file_count ||
            (from->size && !from->data))
            return range ? -EXDEV : -22;
    }
    if ((long)a < 0 || (long)b < 0)
        return -22;
    if (a + count < a || b + count < b)
        return range ? -75 : -22; // -EOVERFLOW on wrapped offsets
    ws_shared_refresh((struct file *)from);
    ws_shared_refresh(target);
    if (a >= from->size || !count)
        return 0;
    if (count > from->size - a)
        count = from->size - a;
    if (count > 0x7ffff000UL) // Linux MAX_RW_COUNT for the 4 KiB guest ABI.
        count = 0x7ffff000UL;
    const size_t limit = INT64_MAX; // allow_resize accounts actual workspace pages
    if (b >= limit)
        return -27;
    if (count > limit - b)
        count = limit - b;
    if (from == to && (a < b ? b - a : a - b) < count)
        return -22;
    if (!allow_resize(target, b + count))
        return -28;
#ifdef FL_CORE_IMAGES
    // A pin may have been installed since open. Protect sealed destinations
    // and resolve handles only after retiring an unsealed cached snapshot.
    int rc = install_write_open(target);
    if (rc)
        return rc;
#endif
    zx_handle_t output = backing(target);
    if (from == target)
        input = output;
    size_t old = target->size;
    if (b + count > old && zx_vmo_set_size(output, b + count))
        return -12;
    size_t done = input ? transfer_workspace(input, a, output, b, count)
                        : transfer_bootfs(output, b, from, a, count);
    if (done < count && b + count > old)
        zx_vmo_set_size(output, done && b + done > old ? b + done : old);
    if (!done)
        return -5;
    a += done;
    b += done;
    if (target->size < b)
        workspace_size(target, b);
    if (!src)
        desc_pos_store(in, a);
    if (!dst)
        desc_pos_store(out, b);
    notify_change(from, I_ACCESS, 0);
    notify_change(to, I_MODIFY, 0);
    if ((src && copyout(src, &a, sizeof a) < 0) || (dst && copyout(dst, &b, sizeof b) < 0))
        return -14;
    return done;
}
