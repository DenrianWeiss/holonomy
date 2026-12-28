// SPDX-License-Identifier: GPL-2.0-only
// Mirrors ksys_read/ksys_pread64 and Starnix FileObject::read_op: read
// and lseek serialize the shared description offset, pread has a private
// position. A warmed ROM node outlives close/reuse, including notification.
// Return zero to keep other descriptors on their native/PAL path.
// Positive values are archive size bands for the guest gate profiler.
// The caller holds exactly one guest gate reference on entry and return.
// node is a permanent immutable ROM row (boot_package_fd checked guest_rom_file),
// so node and node->data stay valid across an unlocked user copy even if a
// sibling closes/reuses fd. Removing the per-read volume_prefetch (which dropped
// and reacquired the gate and issued a block-VMO ZX_VMO_OP_PREFETCH syscall for
// data already mapped at node->data) avoids gate handoff and pager lock churn.
static long package_copy(const struct file *node, size_t pos, uintptr_t dst, size_t n) {
    if (n >= 16384 && volume_package_read(node, pos, n, dst))
        return (long)n;
    return copyout(dst, node->data + pos, n);
}
static long package_scatter(const struct file *node, size_t pos, const struct vector *v,
                            size_t count, size_t n) {
    size_t done = 0;
    for (size_t i = 0; i < count && done < n; ++i) {
        size_t k = v[i].len < n - done ? v[i].len : n - done;
        if (k && package_copy(node, pos + done, v[i].ptr, k) < 0)
            return done ? (long)done : -EFAULT;
        done += k;
    }
    return (long)done;
}
// Fetch immutable bytes outside the process gate, without exposing a
// speculative offset or touching the caller's buffers. The gate protects
// slot ownership and follows the leader across dup/close. Only the reader
// touches its staging bytes. A closed last alias leaves no local cursor.
enum { PACKAGE_STAGES = 8, PACKAGE_STAGE_BYTES = 1024 * 1024 };
// Small ZIP reads often return to the same header after seeking to the
// descriptor. Only cache immutable ROM bytes. All lookup and publication
// happen under the gate, never while a staging buffer is being populated.
// Two ways retain a ZIP header and descriptor separated by a multiple
// of the set span. A 32 KiB window also retains stdio reads crossing
// the old 16 KiB boundary. Keep the number of slots for concurrent HAPs.
enum { ZIP_BLOCK = 32768, ZIP_SLOTS = 32, ZIP_SETS = ZIP_SLOTS / 2 };
static unsigned char zip_victim[ZIP_SETS];
static struct {
    const struct file *node;
    size_t offset;
    unsigned char data[ZIP_BLOCK];
} zip_blocks[ZIP_SLOTS];
// stdio expands 30-byte ZIP headers and 16-byte data descriptors to
// buffered reads. A block boundary can fall anywhere in either read.
// Index by the nominal block, but let a fill start at a page boundary
// inside it. Only its immediate predecessor can overlap the next block.
static unsigned zip_set(const struct file *node, size_t pos) {
    return ((pos / ZIP_BLOCK) ^ ((uintptr_t)node >> 5)) % ZIP_SETS;
}
static const unsigned char *zip_lookup(const struct file *node, size_t pos, size_t n) {
    for (unsigned k = 0; k < 2 && pos >= k * ZIP_BLOCK; ++k) {
        unsigned set = zip_set(node, pos - k * ZIP_BLOCK);
        for (unsigned way = 0; way < 2; ++way) {
            unsigned i = set * 2 + way;
            size_t start = zip_blocks[i].offset;
            // The caller already clips n at the immutable node's EOF.
            if (zip_blocks[i].node == node && pos >= start && pos - start <= ZIP_BLOCK - n) {
                zip_victim[set] = way ^ 1u;
                return zip_blocks[i].data + (pos - start);
            }
        }
    }
    return NULL;
}
static unsigned zip_hits, zip_misses;
static unsigned package_busy, package_lead[PACKAGE_STAGES];
static unsigned char package_data[PACKAGE_STAGES][PACKAGE_STAGE_BYTES];
static inline void package_retarget(unsigned old, unsigned next) {
    for (unsigned bits = package_busy; bits; bits &= bits - 1) {
        unsigned i = __builtin_ctz(bits);
        if (package_lead[i] == old)
            package_lead[i] = next;
    }
}
// Commit the actual delivered count once per syscall, including all iovecs. The guest
// gate protects dup within a process, the position guard also covers Binder
// peers. Do not wait to reacquire the guest gate while holding that guard.
static long package_read_span(const struct file *node, unsigned fd, int at,
                              uint64_t offset, const struct vector *v,
                              size_t count, size_t bytes) {
    if (at && (int64_t)offset < 0)
        return -EINVAL;
    if (!at)
        file_pos_lock(fd);
    size_t pos = at ? offset : desc_pos_load(fd);
    size_t n = pos < node->size ? node->size - pos : 0;
    if (n > bytes)
        n = bytes;
    if (!n || !node->data) {
        if (!at)
            file_pos_unlock(fd);
        return n ? -ENOSYS : 0;
    }
    // A hit needs neither a staging slot nor a gate handoff. Read-only
    // pread and Binder-shared descriptions can consume the same bytes.
    int cache = node->size > PACKAGE_STAGE_BYTES && n < ZIP_BLOCK;
    const unsigned char *hit = cache ? zip_lookup(node, pos, n) : NULL;
    if (hit) {
        ++zip_hits;
        long rc = scatter_io(v, count, hit, n);
        if (!at) {
            if (rc > 0)
                desc_pos_store(fd, pos + (size_t)rc);
            file_pos_unlock(fd);
        }
        return rc;
    }
    // Cross-process descriptions retain their shared guard. A competing
    // local seek/read can run during staging. Recheck before any copyout
    // and use the locked path on conflict, so retries are bounded.
    unsigned free_slots = ~package_busy & ((1u << PACKAGE_STAGES) - 1);
    // Positioned ZIP directory reads have no cursor to guard. Populate
    // the same immutable cache for pread/preadv, including shared fds.
    // Never consult the descriptor after unlocking for positioned IO.
    if (n <= PACKAGE_STAGE_BYTES && free_slots &&
        (at ? cache && (pos & 4095) + n <= ZIP_BLOCK : !desc_file_pos_state(fd))) {
        size_t start = pos & ~(size_t)4095;
        if (pos - start + n > ZIP_BLOCK)
            cache = 0;
        unsigned i = __builtin_ctz(free_slots);
        package_busy |= 1u << i;
        package_lead[i] = at ? MAXFD : description(fd);
        if (!at)
            file_pos_unlock(fd);
        unlock_guest();
        unsigned char *buf = package_data[i];
        size_t from = cache ? start : pos;
        size_t len = cache ? node->size - start : n;
        if (cache && len > ZIP_BLOCK)
            len = ZIP_BLOCK;
        if (len < 16384 || !volume_package_read(node, from, len, (uintptr_t)buf))
            memcpy(buf, node->data + from, len);
        lock_guest();
        if (cache) {
            ++zip_misses;
            // Another reader can have filled a way during unlocked I/O.
            // Replace the duplicate in place instead of evicting its peer.
            unsigned set = zip_set(node, start);
            unsigned slot = set * 2 + zip_victim[set];
            for (unsigned j = set * 2; j < set * 2 + 2; ++j)
                if (zip_blocks[j].node == node && zip_blocks[j].offset == start)
                    slot = j;
            zip_victim[set] = (slot & 1u) ^ 1u;
            memcpy(zip_blocks[slot].data, buf, len);
            zip_blocks[slot].node = node;
            zip_blocks[slot].offset = start;
            buf += pos - start;
        }
        fd = package_lead[i];
        package_busy &= ~(1u << i);
        if (at || fd == MAXFD)
            return scatter_io(v, count, buf, n);
        file_pos_lock(fd);
        size_t current = desc_pos_load(fd);
        if (pos == current) {
            long rc = scatter_io(v, count, buf, n);
            if (rc > 0)
                desc_pos_store(fd, pos + (size_t)rc);
            file_pos_unlock(fd);
            return rc;
        }
        pos = current;
        n = pos < node->size ? node->size - pos : 0;
        if (n > bytes)
            n = bytes;
        if (!n) {
            file_pos_unlock(fd);
            return 0;
        }
    }
    if (n < 16384) {
        if (at)
            unlock_guest();
        long rc = scatter_io(v, count, node->data + pos, n);
        if (at)
            lock_guest();
        if (!at) {
            if (rc > 0)
                desc_pos_store(fd, pos + (size_t)rc);
            file_pos_unlock(fd);
        }
        return rc;
    }
    // A speculative position can leak through SEEK_CUR or be restored by
    // a concurrent seek to the same value after a partial copy. Keep both
    // locks until commit for sequential I/O. Positioned I/O has no cursor.
    if (at)
        unlock_guest();
    long rc = package_scatter(node, pos, v, count, n);
    if (at) {
        lock_guest();
    } else {
        if (rc > 0)
            desc_pos_store(fd, pos + (size_t)rc);
        file_pos_unlock(fd);
    }
    return rc;
}

static long pk32_rom_package_read(const struct file *node, unsigned fd, long nr,
                                  const uint64_t *x) {
    size_t size = x[2] > 0x7ffff000UL ? 0x7ffff000UL : x[2];
    struct vector one = {x[1], size};
    return package_read_span(node, fd, nr == FL_pread64, x[3], &one, 1, size);
}

int guest_package_io_locked(long nr, const uint64_t *x, long *result) {
    if (nr == FL_preadv2) {
        if (x[5])
            return 0; // caller handles RWF_* validation and semantics
        nr = x[3] == UINT64_MAX ? FL_readv : FL_preadv;
    }
    int vector = nr == FL_readv || nr == FL_preadv;
    if ((!vector && nr != FL_lseek && nr != FL_read && nr != FL_pread64) || x[0] >= MAXFD)
        return 0;
    unsigned fd = (unsigned)x[0];
    const struct file *node = by_fd(fd);
    if (!boot_package_fd(node, fd) || path_fd_restricted(nr, x))
        return 0;
    static unsigned reads, seeks, positioned, vectors, short_reads;
    static uint64_t bytes;
    long rc;
    if (nr == FL_lseek) {
        uint64_t args[3] = {fd, x[1], (unsigned)x[2]};
        rc = file_data_seek(node, fd, args);
        ++seeks;
    } else {
        int at = nr == FL_pread64 || nr == FL_preadv;
        if (at && (int64_t)x[3] < 0) {
            rc = -EINVAL;
        } else if (vector) {
            struct io_vectors list __attribute__((cleanup(drop_io_vectors))) = {0};
            rc = import_io_vectors(&list, x[1], x[2]);
            if (!rc)
                rc = package_read_span(node, fd, at, x[3], list.v, x[2], list.bytes);
            ++vectors;
        } else {
            rc = pk32_rom_package_read(node, fd, nr, x);
        }
        if (rc > 0) {
            bytes += (uint64_t)rc;
            if (rc <= 256)
                ++short_reads;
            if (notify_list || (fl_fanotify_mask() & I_ACCESS))
                notify_change(node, I_ACCESS, 0);
        }
#ifdef FL_PLAYER_ZIP_TRACE
        if (at)
            player_zip_sample(node, x[3], rc);
#endif
        positioned += at;
        ++reads;
        if (!(reads & (reads - 1)) || !(reads % 65536)) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            char msg[224];
            snprintf(msg, sizeof msg, "FL_PACKAGE_IO pid=%u reads=%u pread=%u seek=%u vec=%u small=%u bytes=%llu ms=%lld hit=%u miss=%u\n",
                     pid, reads, positioned, seeks, vectors, short_reads, (unsigned long long)bytes,
                     (long long)(zx_clock_get_monotonic() / 1000000), zip_hits, zip_misses);
            zx_debug_write(msg, strlen(msg));
        }
    }
    *result = rc;
    return node->size <= 1024 * 1024 ? 1 : node->size <= 8 * 1024 * 1024 ? 2 : 3;
}
