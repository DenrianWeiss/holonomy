// SPDX-License-Identifier: GPL-2.0-only
// Linux 6.6 mm/memfd.c, mm/shmem.c. A named, unlinked inode is distinct
// from a workspace path. Only its data VMO may enter a guest address space.
// A second supervisor-only VMO carries the inherited open description.
#include <errno.h>
enum {
    MF_CLOEXEC = 1, MF_ALLOW = 2, MF_HUGE = 4, MF_NOEXEC = 8, MF_EXEC = 16,
    MF_SEAL = 1, MF_SHRINK = 2, MF_GROW = 4, MF_WRITE = 8, MF_FUTURE = 16, MF_X = 32
};
struct memfd_state {
    atomic_uint busy;
    unsigned seals, uid, gid;
    _Atomic unsigned flags, mode;
    _Atomic size_t pos, size;
    zx_koid_t ino;
    char name[272]; // "/memfd:" + NAME_MAX - strlen("memfd:") + " (deleted)" + NUL
};
struct guest_memfd {
    struct file file;
    struct memfd_state *state;
    zx_handle_t data, metadata;
    unsigned refs;
};
static int memfd_lock(struct memfd_state *s) {
    // The runner gate already serializes local threads. Across fork, serialize
    // seal changes with the actual map/write, not just their validation.
    if (!atomic_exchange_explicit(&s->busy, 1, memory_order_acquire))
        return 0;
    zx_time_t until = zx_deadline_after(1000000000);
    do {
        zx_nanosleep(zx_deadline_after(50000));
        if (!atomic_exchange_explicit(&s->busy, 1, memory_order_acquire))
            return 0;
    } while (zx_clock_get_monotonic() < until);
    return -EAGAIN; // a killed sibling must not hang the supervisor
}
static void memfd_unlock(struct memfd_state *s) {
    atomic_store_explicit(&s->busy, 0, memory_order_release);
}
static void memfd_put(struct guest_memfd *m) {
    if (!m || --m->refs)
        return;
    zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)m->state, 4096);
    zx_handle_close(m->metadata);
    zx_handle_close(m->data);
    free(m);
}
static void memfd_attach(unsigned fd, struct guest_memfd *m, unsigned cloexec) {
    ++m->refs;
    handles[fd].memfd = m;
    handles[fd].flags = m->state->flags;
    handles[fd].cloexec = cloexec;
    fd_set_file(fd, &m->file);
}
// Consume handles only on success. Fork supplies the same pair for each
// description leader. Aliases are reconstructed after their leader.
static int memfd_bind(unsigned fd, zx_handle_t data, zx_handle_t meta, unsigned cloexec,
                      const char *name, unsigned flags) {
    zx_info_handle_basic_t info;
    uint64_t bytes;
    if (zx_object_get_info(data, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        info.type != ZX_OBJ_TYPE_VMO || zx_vmo_get_size(meta, &bytes) || bytes != 4096)
        return -EINVAL;
    struct guest_memfd *m = calloc(1, sizeof *m);
    if (!m)
        return -ENOMEM;
    uintptr_t addr;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE |
                     ZX_VM_REQUIRE_NON_RESIZABLE, 0, meta, 0, 4096, &addr)) {
        free(m);
        return -ENOMEM;
    }
    struct memfd_state *s = (void *)addr;
    if (name) {
        unsigned pid;
        guest_ids(&pid, &s->uid, &s->gid);
        s->ino = info.koid;
        s->flags = 2 | 0x8000; // O_RDWR | O_LARGEFILE (internal flags)
        s->mode = flags & MF_NOEXEC ? 0100666 : 0100777;
        s->seals = flags & MF_NOEXEC ? MF_X : flags & MF_ALLOW ? 0 : MF_SEAL;
        snprintf(s->name, sizeof s->name, "/memfd:%s (deleted)", name);
    } else if (s->ino != info.koid || s->name[sizeof s->name - 1] ||
               strncmp(s->name, "/memfd:", 7) || s->mode >> 12 != 8) {
        zx_vmar_unmap(zx_vmar_root_self(), addr, 4096);
        free(m);
        return -EINVAL;
    }
    m->data = data;
    m->metadata = meta;
    m->state = s;
    m->file = (struct file){s->name, NULL, s->size, s->mode};
    memfd_attach(fd, m, cloexec);
    return 0;
}
static long memfd_new(uintptr_t ptr, unsigned flags) {
    if (flags & ~(31u | (flags & MF_HUGE ? 0xfc000000u : 0)) ||
        ((flags & MF_NOEXEC) && (flags & MF_EXEC)))
        return -EINVAL;
    char name[250];
    int rc = strncpy_from_user_nofault(name, (const void *)ptr, sizeof name);
    if (rc)
        return rc == -ENAMETOOLONG ? -EINVAL : rc;
    if (flags & MF_HUGE)
        return -ENODEV; // no hugetlbfs in this PAL
    unsigned fd = 0;
    while (fd < 3 && descriptor_occupied(fd))
        ++fd;
    fd = fd_find(fd, 0);
    if (fd >= guest_nofile_limit())
        return -EMFILE;
    zx_handle_t data, meta;
    if (zx_vmo_create(0, ZX_VMO_RESIZABLE, &data))
        return -ENOMEM;
    if (zx_vmo_create(4096, 0, &meta)) {
        zx_handle_close(data);
        return -ENOMEM;
    }
    rc = memfd_bind(fd, data, meta, flags & MF_CLOEXEC, name, flags);
    if (rc) {
        zx_handle_close(data);
        zx_handle_close(meta);
        return rc;
    }
    return fd;
}
static int memfd_seal(struct guest_memfd *m, unsigned add) {
    struct memfd_state *s = m->state;
    if (add & ~63u)
        return -EINVAL;
    if (s->seals & MF_SEAL)
        return -EPERM;
    if ((add & MF_X) && (s->mode & 0111))
        add |= MF_WRITE | MF_FUTURE | MF_GROW | MF_SHRINK;
    if ((add & MF_WRITE) && !(s->seals & MF_WRITE)) {
        // Every unsealed MAP_SHARED of this O_RDWR description is MAYWRITE
        // (including initially read-only mappings). Private COW children
        // have their own mapping count. Count live views across processes.
        zx_info_vmo_t info;
        if (zx_object_get_info(m->data, ZX_INFO_VMO, &info, sizeof info, NULL, NULL))
            return -EIO;
        if (info.num_mappings)
            return -EBUSY;
    }
    s->seals |= add;
    return 0;
}
static int memfd_resize(struct guest_memfd *m, size_t length) {
    struct memfd_state *s = m->state;
    size_t old = s->size;
    if (length > INT64_MAX)
        return -EINVAL;
    if (length == old)
        return 0;
    if (s->seals & (length < old ? MF_SHRINK : MF_GROW))
        return -EPERM;
    if (zx_vmo_set_size(m->data, length))
        return -ENOMEM;
    s->size = m->file.size = length;
    // A raw mapping may have dirtied page padding past EOF. Truncation
    // must not expose those bytes when the last page is extended again.
    size_t edge = old < length ? old : length;
    if ((edge & 4095) && zx_vmo_op_range(m->data, ZX_VMO_OP_ZERO, edge,
                                       4096 - (edge & 4095), NULL, 0))
        return -EIO;
    return 0;
}
static long memfd_io(struct guest_memfd *m, long nr, const uint64_t *x) {
    struct memfd_state *s = m->state;
    int write = nr == FL_write || nr == FL_pwrite64;
    int sequential = nr == FL_write || nr == FL_read;
    size_t pos = sequential ? s->pos : x[3], len = x[2];
    if (pos > INT64_MAX)
        return -EINVAL;
    if (!len)
        return 0;
    if (len > 0x7ffff000)
        len = 0x7ffff000;
    if (write) {
        if (s->seals & (MF_WRITE | MF_FUTURE))
            return -EPERM;
        if (s->flags & 0x400)
            pos = s->size;
        if (pos == INT64_MAX)
            return -EFBIG;
        if (len > INT64_MAX - pos)
            len = INT64_MAX - pos;
        if ((s->seals & MF_GROW) && pos + len > s->size)
            return -EPERM;
    } else {
        if (pos >= s->size)
            return 0;
        if (len > s->size - pos)
            len = s->size - pos;
    }
    if (x[1] > UINTPTR_MAX - len)
        return -EFAULT;
    unsigned char buf[4096];
    size_t done = 0;
    int rc = 0;
    while (done < len) {
        size_t n = len - done < sizeof buf ? len - done : sizeof buf;
        void *ptr = (void *)(x[1] + done);
        if (write) {
            if (__arch_copy_from_user(buf, ptr, n)) {
                rc = -EFAULT;
                break;
            }
            size_t old = s->size;
            if (pos + n > old && (rc = memfd_resize(m, pos + n)))
                break;
            if (zx_vmo_write(m->data, buf, pos, n)) {
                if (old < s->size)
                    memfd_resize(m, old);
                rc = -EIO;
                break;
            }
        } else if (zx_vmo_read(m->data, buf, pos, n)) {
            rc = -EIO;
            break;
        } else if (__arch_copy_to_user(ptr, buf, n)) {
            rc = -EFAULT;
            break;
        }
        done += n;
        pos += n;
    }
    if (sequential && done)
        s->pos = pos;
    return done ? (long)done : rc;
}
static long memfd_operation(struct guest_memfd *m, long nr, const uint64_t *x) {
    struct memfd_state *s = m->state;
    switch (nr) {
    case FL_fcntl:
        switch (x[1]) {
        case 3: return s->flags;
        case 4:
            s->flags = (s->flags & ~0xc00u) | (x[2] & 0xc00);
            return 0;
        case 1033: return memfd_seal(m, x[2]);
        case 1034: return s->seals;
        default: return -ENOSYS;
        }
    case FL_ftruncate:
        return memfd_resize(m, x[1]);
    case FL_fchmod: {
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        if ((uid && uid != s->uid) || ((s->seals & MF_X) && ((s->mode ^ x[1]) & 0111)))
            return -EPERM;
        s->mode = m->file.mode = 0100000 | (x[1] & 0777);
        return 0;
    }
    case FL_fchown:
        return -EPERM;
    case FL_fallocate: {
        uint64_t off = x[2], len = x[3];
        if (!len || len > INT64_MAX || off > INT64_MAX)
            return -EINVAL;
        if (len > INT64_MAX - off)
            return -EFBIG;
        if (x[1] > 1 && x[1] != 3)
            return -EOPNOTSUPP;
        if (x[1] == 3) {
            if (s->seals & (MF_WRITE | MF_FUTURE))
                return -EPERM;
            if (off >= s->size)
                return 0;
            if (len > s->size - off)
                len = s->size - off;
            return zx_vmo_op_range(m->data, ZX_VMO_OP_ZERO, off, len, NULL, 0) ? -EIO : 0;
        }
        if (x[1] && off + len > s->size)
            return -EOPNOTSUPP;
        size_t old = s->size;
        if (off + len > old) {
            int rc = memfd_resize(m, off + len);
            if (rc)
                return rc;
        }
        if (zx_vmo_op_range(m->data, ZX_VMO_OP_COMMIT, off & ~4095UL,
                            ((off + len + 4095) & ~4095UL) - (off & ~4095UL), NULL, 0)) {
            if (old != s->size)
                memfd_resize(m, old);
            return -ENOSPC;
        }
        return 0;
    }
    case FL_fsync: case FL_fdatasync:
        atomic_thread_fence(memory_order_seq_cst);
        return 0;
    case FL_lseek: {
        uint64_t whence = x[2];
        int64_t off = (int64_t)x[1], next = 0;
        if (whence == 3 || whence == 4) {
            if (off < 0 || (uint64_t)off >= s->size)
                return -ENXIO;
            next = whence == 3 ? off : (int64_t)s->size;
        } else {
            if (whence > 2)
                return -EINVAL;
            int64_t base = whence == 2 ? (int64_t)s->size : whence ? (int64_t)s->pos : 0;
            if (__builtin_add_overflow(base, off, &next) || next < 0)
                return -EINVAL;
        }
        return s->pos = (size_t)next;
    }
    case FL_read: case FL_write: case FL_pread64: case FL_pwrite64:
        return memfd_io(m, nr, x);
    default:
        return -ENOSYS;
    }
}
static long memfd_call(unsigned fd, long nr, const uint64_t *x) {
    struct guest_memfd *m = handles[fd].memfd;
    struct memfd_state *s = m->state;
    int err = memfd_lock(s);
    if (err)
        return err;
    long result = memfd_operation(m, nr, x);
    handles[description(fd)].pos = s->pos;
    handles[description(fd)].flags = s->flags;
    m->file.size = s->size;
    m->file.mode = s->mode;
    memfd_unlock(s);
    return result;
}
static int memfd_view(struct guest_memfd *m, unsigned prot, unsigned type,
                      uint64_t off, uint64_t size, zx_handle_t *view) {
    struct memfd_state *s = m->state;
    if (!type || off > INT64_MAX - size)
        return -EINVAL;
    if ((prot & ZX_VM_PERM_EXECUTE) && !(s->mode & 0111))
        return -EACCES;
    if (type == 2) {
        if (zx_vmo_create_child(m->data, ZX_VMO_CHILD_SNAPSHOT, off, size, view))
            return -ENOMEM;
    } else {
        zx_rights_t rights = ZX_RIGHT_SAME_RIGHTS;
        if (s->seals & (MF_WRITE | MF_FUTURE)) {
            if (prot & ZX_VM_PERM_WRITE)
                return -EPERM;
            // A later mprotect cannot grant write or regain it after fork.
            rights = ZX_RIGHT_READ | ZX_RIGHT_MAP | ZX_RIGHT_DUPLICATE |
                     ZX_RIGHT_TRANSFER | ZX_RIGHT_INSPECT;
        }
        if (zx_handle_duplicate(m->data, rights, view))
            return -ENOMEM;
    }
    if ((prot & ZX_VM_PERM_EXECUTE) &&
        zx_vmo_replace_as_executable(*view, ZX_HANDLE_INVALID, view))
        return -EACCES;
    return 0;
}
int guest_memfd(long fd) {
    return (unsigned long)fd < MAXFD && handles[fd].memfd;
}
int memfd_map_begin(long fd, unsigned prot, unsigned type, uint64_t offset,
                    uint64_t size, uint32_t *view) {
    struct guest_memfd *m = handles[fd].memfd;
    int rc = memfd_lock(m->state);
    if (rc)
        return rc;
    rc = memfd_view(m, prot, type, offset, size, view);
    if (rc)
        memfd_unlock(m->state);
    return rc;
}
void memfd_map_end(long fd) {
    memfd_unlock(handles[fd].memfd->state);
}
