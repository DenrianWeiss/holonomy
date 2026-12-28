// SPDX-License-Identifier: GPL-2.0-only
// Named FIFO byte-stream core shared through a mapped VMO across processes.
// Pure C11 atomics; all ring/open/close state lives in the first 4 KiB page of
// the VMO, payload in sparsely backed pages after it. Default capacity is 64 KiB.
// Lock critical sections only touch local ring/buffers, never guest pointers
// and never sleep, so cross-process spin safety holds even under gate drops.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdatomic.h>

#define FL_FIFO_MAGIC 0x464c4649u // "FLFI"
#define FL_FIFO_RING_CAP 65536u
#define FL_FIFO_HDR_BYTES 4096u
#define FL_FIFO_MAX_CAP (1024u * 1024u) // Linux default pipe-max-size
#define FL_FIFO_VMO_BYTES (FL_FIFO_HDR_BYTES + FL_FIFO_MAX_CAP)
#define FL_FIFO_CHUNK 4096u     // Linux PIPE_BUF on arm64
#define FL_FIFO_NONBLOCK 0x800u // O_NONBLOCK on arm64

enum { FL_FIFO_EINTR = 4, FL_FIFO_EAGAIN = 11, FL_FIFO_EBADF = 9, FL_FIFO_ENXIO = 6,
       FL_FIFO_EPIPE = 32, FL_FIFO_EINVAL = 22 };

struct fl_fifo_ring {
    _Atomic uint32_t magic;
    _Atomic uint32_t lock;
    _Atomic int32_t seq;
    _Atomic uint32_t readers;
    _Atomic uint32_t writers;
    _Atomic uint32_t r_total;
    _Atomic uint32_t w_total;
    _Atomic uint32_t head;
    _Atomic uint32_t tail;
    _Atomic uint32_t count;
    _Atomic uint32_t capacity;
    _Atomic uint32_t pad[52];
};
_Static_assert(sizeof(struct fl_fifo_ring) <= FL_FIFO_HDR_BYTES, "FIFO header fits one page");

// Callback contract: callbacks may drop and must re-acquire the caller's guest
// gate before returning. ctx is caller-owned and opaque to the core.
struct fl_fifo_ops {
    // Sleep until seq changes or bounded timeout; caller loops on predicates.
    void (*wait_seq)(void *ctx, struct fl_fifo_ring *r, uint32_t seq);
    // Wake remote futex sleepers and local poll subscribers after state change.
    void (*wake_seq)(void *ctx, struct fl_fifo_ring *r);
    // Emit SIGPIPE to the current guest process on write with zero readers.
    void (*sigpipe)(void *ctx);
};

static inline void fl_fifo_spin_lock(struct fl_fifo_ring *r) {
    for (;;) {
        if (!atomic_exchange_explicit(&r->lock, 1u, memory_order_acquire)) {
            atomic_thread_fence(memory_order_acquire);
            return;
        }
        for (volatile unsigned pause = 0; pause < 64; ++pause) {
        }
    }
}

static inline void fl_fifo_spin_unlock(struct fl_fifo_ring *r) {
    atomic_thread_fence(memory_order_release);
    atomic_store_explicit(&r->lock, 0u, memory_order_release);
}

static inline unsigned char *fl_fifo_bytes(struct fl_fifo_ring *r) {
    return (unsigned char *)r + FL_FIFO_HDR_BYTES;
}

static inline void fl_fifo_core_init(struct fl_fifo_ring *r) {
    memset(r, 0, sizeof *r);
    atomic_store_explicit(&r->capacity, FL_FIFO_RING_CAP, memory_order_relaxed);
    atomic_store_explicit(&r->seq, 1, memory_order_relaxed);
    atomic_store_explicit(&r->magic, FL_FIFO_MAGIC, memory_order_release);
}

// fmode is Linux access-derived mode bits: 1 readable, 2 writable, 3 both.
static inline unsigned fl_fifo_fmode(unsigned open_flags) {
    unsigned acc = open_flags & 3u;
    return (acc != 1u ? 1u : 0u) | (acc != 0u ? 2u : 0u);
}

// On success returns 0 and sets *fmode_out (caller must pair with
// fl_fifo_core_close exactly once when the last description alias closes).
static inline int fl_fifo_core_open(struct fl_fifo_ring *r, const struct fl_fifo_ops *ops,
                                   void *ctx, unsigned flags, unsigned *fmode_out) {
    unsigned acc = flags & 3u;
    if (acc == 3u)
        return -FL_FIFO_EINVAL;
    int nonblock = !!(flags & FL_FIFO_NONBLOCK);
    unsigned fm = fl_fifo_fmode(flags);
    *fmode_out = fm;

    fl_fifo_spin_lock(r);
    if (nonblock) {
        if (acc == 1u && !r->readers) { // O_WRONLY without a reader
            fl_fifo_spin_unlock(r);
            return -FL_FIFO_ENXIO;
        }
        r->readers += (fm & 1u) ? 1u : 0u;
        r->writers += (fm & 2u) ? 1u : 0u;
        r->r_total += (fm & 1u) ? 1u : 0u;
        r->w_total += (fm & 2u) ? 1u : 0u;
        r->seq++;
        fl_fifo_spin_unlock(r);
        if (ops && ops->wake_seq)
            ops->wake_seq(ctx, r);
        return 0;
    }

    if (acc == 0u) { // O_RDONLY: reserve reader, rendezvous until a writer opens
        uint32_t initial_w;
        r->readers++;
        r->r_total++;
        initial_w = r->w_total;
        while (!r->writers && r->w_total == initial_w) {
            uint32_t seq = (uint32_t)atomic_load_explicit(&r->seq, memory_order_relaxed);
            fl_fifo_spin_unlock(r);
            if (ops && ops->wait_seq)
                ops->wait_seq(ctx, r, seq);
            fl_fifo_spin_lock(r);
        }
        r->seq++;
    } else if (acc == 1u) { // O_WRONLY: reserve writer, rendezvous until a reader opens
        uint32_t initial_r;
        r->writers++;
        r->w_total++;
        initial_r = r->r_total;
        while (!r->readers && r->r_total == initial_r) {
            uint32_t seq = (uint32_t)atomic_load_explicit(&r->seq, memory_order_relaxed);
            fl_fifo_spin_unlock(r);
            if (ops && ops->wait_seq)
                ops->wait_seq(ctx, r, seq);
            fl_fifo_spin_lock(r);
        }
        r->seq++;
    } else { // O_RDWR: Linux nonblocking self-connected open
        r->readers++;
        r->writers++;
        r->r_total++;
        r->w_total++;
        r->seq++;
    }
    fl_fifo_spin_unlock(r);
    if (ops && ops->wake_seq)
        ops->wake_seq(ctx, r);
    return 0;
}

static inline void fl_fifo_core_close(struct fl_fifo_ring *r, const struct fl_fifo_ops *ops,
                                      void *ctx, unsigned fmode) {
    fl_fifo_spin_lock(r);
    if ((fmode & 1u) && r->readers)
        r->readers--;
    if ((fmode & 2u) && r->writers)
        r->writers--;
    if (!r->readers && !r->writers) {
        r->head = r->tail = r->count = 0;
        r->capacity = FL_FIFO_RING_CAP;
    }
    r->seq++;
    fl_fifo_spin_unlock(r);
    if (ops && ops->wake_seq)
        ops->wake_seq(ctx, r);
}

// Separate the admission limit from the storage modulus. This permits
// in-place F_SETPIPE_SZ even with a wrapped live stream, without relocating a
// VMO mapped by other supervisors or allocating a temporary buffer.
static inline long fl_fifo_resize(struct fl_fifo_ring *r, const struct fl_fifo_ops *ops,
                                  void *ctx, uint64_t requested) {
    if (requested > (1u << 31))
        return -22;
    if (requested > FL_FIFO_MAX_CAP)
        return -1; // EPERM above the guest's pipe-max-size limit
    uint32_t next = FL_FIFO_CHUNK;
    while (next < requested)
        next <<= 1;
    fl_fifo_spin_lock(r);
    if (next < r->count) {
        fl_fifo_spin_unlock(r);
        return -16; // EBUSY
    }
    r->capacity = next;
    ++r->seq;
    fl_fifo_spin_unlock(r);
    if (ops && ops->wake_seq)
        ops->wake_seq(ctx, r);
    return next;
}

// Linux pipe_poll semantics. Includes POLLRDNORM/POLLWRNORM like pipe drivers.
static inline unsigned fl_fifo_core_mask(struct fl_fifo_ring *r, unsigned fmode) {
    fl_fifo_spin_lock(r);
    uint32_t count = r->count, cap = r->capacity ? r->capacity : FL_FIFO_RING_CAP;
    unsigned m = 0;
    if (fmode & 1u) {
        if (count > 0)
            m |= 1u | 64u;  // POLLIN | POLLRDNORM
        if (!r->writers)
            m |= 16u;       // POLLHUP
    }
    if (fmode & 2u) {
        if (cap - count > 0)
            m |= 4u | 256u; // POLLOUT | POLLWRNORM
        if (!r->readers)
            m |= 8u;        // POLLERR (broken pipe write target)
    }
    fl_fifo_spin_unlock(r);
    return m;
}

// Reads up to n bytes (n <= buf capacity, buf is runner stack memory) into buf.
// Returns positive bytes, 0 on EOF (no writers and empty ring), or -EAGAIN.
static inline long fl_fifo_core_read_chunk(struct fl_fifo_ring *r, const struct fl_fifo_ops *ops,
                                          void *ctx, unsigned char *buf, size_t n, int nonblock) {
    if (!n)
        return 0;
    fl_fifo_spin_lock(r);
    for (;;) {
        if (r->count) {
            uint32_t cap = FL_FIFO_MAX_CAP;
            size_t k = n < r->count ? n : r->count;
            uint32_t contig = cap - r->tail;
            if (k > contig)
                k = contig;
            memcpy(buf, fl_fifo_bytes(r) + r->tail, k);
            r->tail = (r->tail + k) % cap;
            r->count -= (uint32_t)k;
            if (!r->count)
                r->head = r->tail = 0; // reuse committed pages for small bursts
            r->seq++;
            fl_fifo_spin_unlock(r);
            if (ops && ops->wake_seq)
                ops->wake_seq(ctx, r);
            return (long)k;
        }
        if (!r->writers) {
            fl_fifo_spin_unlock(r);
            return 0;
        }
        if (nonblock) {
            fl_fifo_spin_unlock(r);
            return -FL_FIFO_EAGAIN;
        }
        uint32_t seq = (uint32_t)atomic_load_explicit(&r->seq, memory_order_relaxed);
        fl_fifo_spin_unlock(r);
        if (ops && ops->wait_seq)
            ops->wait_seq(ctx, r, seq);
        fl_fifo_spin_lock(r);
    }
}

// Writes k bytes from runner stack chunk (k <= 4096). When all_or_none is set
// (len <= PIPE_BUF), either writes all k bytes or none (-EAGAIN nonblock, waits
// for room blocking). On zero readers emits SIGPIPE via ops and returns -EPIPE.
static inline long fl_fifo_core_write_chunk(struct fl_fifo_ring *r, const struct fl_fifo_ops *ops,
                                           void *ctx, const unsigned char *buf, size_t k,
                                           int all_or_none, int nonblock) {
    if (!k)
        return 0;
    fl_fifo_spin_lock(r);
    for (;;) {
        if (!r->readers) {
            fl_fifo_spin_unlock(r);
            if (ops && ops->sigpipe)
                ops->sigpipe(ctx);
            return -FL_FIFO_EPIPE;
        }
        uint32_t cap = r->capacity ? r->capacity : FL_FIFO_RING_CAP;
        size_t space = cap - r->count;
        cap = FL_FIFO_MAX_CAP;
        if (space >= k || (!all_or_none && space > 0)) {
            size_t w = space < k ? space : k;
            uint32_t off = r->head;
            size_t first = w < (size_t)(cap - off) ? w : (size_t)(cap - off);
            memcpy(fl_fifo_bytes(r) + off, buf, first);
            if (w > first)
                memcpy(fl_fifo_bytes(r), buf + first, w - first);
            r->head = (off + (uint32_t)w) % cap;
            r->count += (uint32_t)w;
            r->seq++;
            fl_fifo_spin_unlock(r);
            if (ops && ops->wake_seq)
                ops->wake_seq(ctx, r);
            return (long)w;
        }
        if (nonblock) {
            fl_fifo_spin_unlock(r);
            return -FL_FIFO_EAGAIN;
        }
        uint32_t seq = (uint32_t)atomic_load_explicit(&r->seq, memory_order_relaxed);
        fl_fifo_spin_unlock(r);
        if (ops && ops->wait_seq)
            ops->wait_seq(ctx, r, seq);
        fl_fifo_spin_lock(r);
    }
}
