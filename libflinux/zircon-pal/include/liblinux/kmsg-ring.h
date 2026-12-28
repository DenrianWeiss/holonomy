// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>
#include <string.h>

#define FL_KMSG_SLOTS 2048
#define FL_KMSG_TEXT_CAP 1024
#define FL_KMSG_FORMAT_MAX 4095
#define FL_KMSG_VMO_SLOT 51
#define FL_KMSG_EVENT_SLOT 52
#define FL_KMSG_CONT_LEVEL (-3)
#define FL_KMSG_DEFAULT_PRIO 6u

#define FL_KMSG_EBADF 9
#define FL_KMSG_EAGAIN 11
#define FL_KMSG_EFAULT 14
#define FL_KMSG_EINVAL 22
#define FL_KMSG_ESPIPE 29
#define FL_KMSG_EPIPE 32

struct fl_kmsg_slot {
    uint64_t seq, ts_ns;
    uint32_t len;
    uint8_t prio, cont;
    uint16_t pad;
    char text[FL_KMSG_TEXT_CAP];
};

struct fl_kmsg_ring {
    _Atomic uint32_t lock;
    _Atomic uint64_t write_seq;
    _Atomic uint64_t oldest_seq;
    struct fl_kmsg_slot slots[FL_KMSG_SLOTS];
};

static inline void fl_kmsg_ring_init(struct fl_kmsg_ring *r) {
    atomic_init(&r->lock, 0);
    atomic_init(&r->write_seq, 1);
    atomic_init(&r->oldest_seq, 1);
}

static inline uint64_t fl_kmsg_ring_oldest(const struct fl_kmsg_ring *r) {
    return atomic_load_explicit(&r->oldest_seq, memory_order_acquire);
}

static inline uint64_t fl_kmsg_ring_next(const struct fl_kmsg_ring *r) {
    uint64_t next = atomic_load_explicit(&r->write_seq, memory_order_acquire);
    uint64_t oldest = atomic_load_explicit(&r->oldest_seq, memory_order_acquire);
    return next < oldest ? oldest : next;
}

static inline int fl_kmsg_ring_append(struct fl_kmsg_ring *r, unsigned prio, int cont,
                                      uint64_t ts_ns, const char *text, size_t len,
                                      int trylock_only) {
    if (!r || (!text && len))
        return -1;
    while (len && (!text[len - 1] || text[len - 1] == '\n' || text[len - 1] == '\r'))
        --len;
    if (len > FL_KMSG_TEXT_CAP - 1)
        len = FL_KMSG_TEXT_CAP - 1;
    uint32_t expected = 0;
    if (trylock_only) {
        if (!atomic_compare_exchange_strong_explicit(&r->lock, &expected, 1,
                                                     memory_order_acquire, memory_order_relaxed))
            return -1;
    } else {
        while (!atomic_compare_exchange_weak_explicit(&r->lock, &expected, 1,
                                                      memory_order_acquire, memory_order_relaxed))
            expected = 0;
    }
    uint64_t seq = atomic_load_explicit(&r->write_seq, memory_order_relaxed);
    struct fl_kmsg_slot *slot = &r->slots[seq % FL_KMSG_SLOTS];
    __atomic_store_n(&slot->seq, 0, __ATOMIC_SEQ_CST);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    slot->ts_ns = ts_ns;
    slot->len = (uint32_t)len;
    slot->prio = (uint8_t)prio;
    slot->cont = (uint8_t)(cont ? 1 : 0);
    slot->pad = 0;
    if (len)
        memcpy(slot->text, text, len);
    slot->text[len] = 0;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    __atomic_store_n(&slot->seq, seq, __ATOMIC_RELEASE);
    uint64_t next = seq + 1;
    uint64_t min_oldest = next > FL_KMSG_SLOTS ? next - FL_KMSG_SLOTS : 1;
    uint64_t cur_oldest = atomic_load_explicit(&r->oldest_seq, memory_order_relaxed);
    if (min_oldest > cur_oldest)
        atomic_store_explicit(&r->oldest_seq, min_oldest, memory_order_relaxed);
    atomic_store_explicit(&r->write_seq, next, memory_order_release);
    atomic_store_explicit(&r->lock, 0, memory_order_release);
    return 0;
}

static inline int fl_kmsg_ring_peek(const struct fl_kmsg_ring *r, uint64_t seq,
                                    struct fl_kmsg_slot *out) {
    uint64_t oldest = atomic_load_explicit(&r->oldest_seq, memory_order_acquire);
    uint64_t write = atomic_load_explicit(&r->write_seq, memory_order_acquire);
    if (seq < oldest)
        return -32;
    if (seq >= write)
        return 0;
    const struct fl_kmsg_slot *slot = &r->slots[seq % FL_KMSG_SLOTS];
    for (unsigned i = 0; i < 4; ++i) {
        uint64_t s0 = __atomic_load_n(&slot->seq, __ATOMIC_ACQUIRE);
        if (s0 == seq) {
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            memcpy(out, slot, sizeof *out);
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            uint64_t s1 = __atomic_load_n(&slot->seq, __ATOMIC_ACQUIRE);
            if (s1 == seq) {
                if (seq < atomic_load_explicit(&r->oldest_seq, memory_order_acquire))
                    return -32;
                return 1;
            }
        }
        if (seq < atomic_load_explicit(&r->oldest_seq, memory_order_acquire))
            return -32;
    }
    return -32;
}

static inline size_t fl_kmsg_put_u64(char *dst, uint64_t v) {
    char tmp[20];
    size_t n = 0;
    do {
        tmp[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    for (size_t i = 0; i < n; ++i)
        dst[i] = tmp[n - 1 - i];
    return n;
}

static inline size_t fl_kmsg_ring_format(const struct fl_kmsg_slot *slot,
                                         char out[FL_KMSG_FORMAT_MAX]) {
    size_t pos = 0;
    pos += fl_kmsg_put_u64(out + pos, slot->prio);
    out[pos++] = ',';
    pos += fl_kmsg_put_u64(out + pos, slot->seq);
    out[pos++] = ',';
    pos += fl_kmsg_put_u64(out + pos, slot->ts_ns / 1000);
    out[pos++] = ',';
    out[pos++] = slot->cont ? 'c' : '-';
    out[pos++] = ';';
    size_t len = slot->len;
    if (len > FL_KMSG_TEXT_CAP - 1)
        len = FL_KMSG_TEXT_CAP - 1;
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)slot->text[i];
        if (c < 0x20 || c >= 0x7f || c == '\\') {
            if (pos + 4 + 2 > FL_KMSG_FORMAT_MAX)
                break;
            out[pos++] = '\\';
            out[pos++] = 'x';
            out[pos++] = hex[c >> 4];
            out[pos++] = hex[c & 15];
        } else {
            if (pos + 1 + 2 > FL_KMSG_FORMAT_MAX)
                break;
            out[pos++] = (char)c;
        }
    }
    out[pos++] = '\n';
    out[pos] = 0;
    return pos;
}

static inline unsigned fl_kmsg_parse_user(const char *buf, size_t len, size_t *skip) {
    *skip = 0;
    if (!buf || len < 3 || buf[0] != '<')
        return FL_KMSG_DEFAULT_PRIO;
    size_t i = 1;
    uint32_t val = 0;
    while (i < len && i <= 8 && buf[i] >= '0' && buf[i] <= '9') {
        val = val * 10u + (uint32_t)(buf[i] - '0');
        ++i;
    }
    if (i == 1 || i >= len || buf[i] != '>')
        return FL_KMSG_DEFAULT_PRIO;
    *skip = i + 1;
    return val & 0xffu;
}

static inline unsigned fl_kmsg_kernel_prio(int level, unsigned prev_prio, int *cont) {
    if (level == FL_KMSG_CONT_LEVEL) {
        *cont = 1;
        return prev_prio;
    }
    *cont = 0;
    if (level >= 0 && level <= 7)
        return (unsigned)level;
    return prev_prio;
}

static inline long fl_kmsg_read_step(struct fl_kmsg_ring *r, uint64_t *cursor, unsigned flags,
                                     size_t cap, char out[FL_KMSG_FORMAT_MAX]) {
    if ((flags & 3) == 1)
        return -FL_KMSG_EBADF;
    if (!r)
        return -FL_KMSG_EAGAIN;
    uint64_t oldest = fl_kmsg_ring_oldest(r);
    if (*cursor < oldest) {
        *cursor = oldest;
        return -FL_KMSG_EPIPE;
    }
    struct fl_kmsg_slot slot;
    int pr = fl_kmsg_ring_peek(r, *cursor, &slot);
    if (pr < 0) {
        *cursor = fl_kmsg_ring_oldest(r);
        return -FL_KMSG_EPIPE;
    }
    if (pr == 0)
        return -FL_KMSG_EAGAIN;
    size_t n = fl_kmsg_ring_format(&slot, out);
    ++*cursor;
    if (!cap || cap < n)
        return -FL_KMSG_EINVAL;
    return (long)n;
}

static inline long fl_kmsg_lseek_step(struct fl_kmsg_ring *r, uint64_t *cursor,
                                      int64_t offset, uint64_t whence) {
    if (offset != 0)
        return -FL_KMSG_ESPIPE;
    switch (whence) {
    case 0:
    case 3:
        *cursor = r ? fl_kmsg_ring_oldest(r) : 0;
        return 0;
    case 2:
        *cursor = r ? fl_kmsg_ring_next(r) : 0;
        return 0;
    case 4:
        return -FL_KMSG_EINVAL;
    default:
        return -FL_KMSG_ESPIPE;
    }
}
