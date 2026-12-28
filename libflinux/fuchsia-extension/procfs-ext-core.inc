// SPDX-License-Identifier: GPL-2.0-only
// Pure procfs/sysctl state logic shared by runner glue and host unit tests.
// No Zircon handles or runner globals are used in this file.
// Linux AArch64 errno numbers (independent of host libc).
#include <stdio.h>
#include <string.h>
#include "proc-ext-table.h"

static inline int pe_isspace(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

static inline int pe_find_index(const char *path) {
    int lo = 0, hi = PE_N_COUNT - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        int c = strcmp(path, pe_nodes[mid].path);
        if (!c)
            return mid;
        if (c < 0)
            hi = mid - 1;
        else
            lo = mid + 1;
    }
    return -1;
}

static inline const struct proc_ext_node *pe_find_node(const char *path) {
    int i = pe_find_index(path);
    return i < 0 ? NULL : &pe_nodes[i];
}

static inline void pe_meta_get(const struct proc_ext_state *st, unsigned idx,
                               unsigned *mode, unsigned *uid, unsigned *gid) {
    uint64_t o = atomic_load_explicit(&st->owner[idx], memory_order_acquire);
    *uid = o ? (unsigned)((uint32_t)(o & 0xffffffffu) - 1u) : 0;
    *gid = o ? (unsigned)((uint32_t)(o >> 32) - 1u) : 0;
    uint32_t m = atomic_load_explicit(&st->mode[idx], memory_order_acquire);
    *mode = m ? m : pe_nodes[idx].mode;
}

static inline int pe_meta_change(struct proc_ext_state *st, unsigned idx, int is_chmod,
                                 unsigned first, unsigned second,
                                 unsigned cuid, uint64_t ccaps) {
    if (idx >= PE_N_COUNT)
        return -22;
    const struct proc_ext_node *nd = &pe_nodes[idx];
    if (is_chmod) {
        if (cuid != 0 && !(ccaps & (1ULL << 3))) { // CAP_FOWNER
            unsigned mode, uid, gid;
            pe_meta_get(st, idx, &mode, &uid, &gid);
            if (cuid != uid)
                return -1;
        }
        uint32_t full = (nd->mode & 0170000u) | (first & 07777u);
        atomic_store_explicit(&st->mode[idx], full, memory_order_release);
        return 0;
    }
    // CAP_CHOWN or root. Linux init and root service children run with uid 0.
    if (cuid != 0 && !(ccaps & 1ULL))
        return -1;
    uint64_t old = atomic_load_explicit(&st->owner[idx], memory_order_acquire);
    for (;;) {
        unsigned uid = 0, gid = 0;
        if (old) {
            uid = (unsigned)((uint32_t)(old & 0xffffffffu) - 1u);
            gid = (unsigned)((uint32_t)(old >> 32) - 1u);
        } else {
            uid = 0;
            gid = 0;
        }
        if (first != UINT32_MAX)
            uid = first;
        if (second != UINT32_MAX)
            gid = second;
        uint64_t next = ((uint64_t)(uint32_t)(gid + 1u) << 32) | (uint32_t)(uid + 1u);
        if (atomic_compare_exchange_weak_explicit(&st->owner[idx], &old, next,
                                                  memory_order_acq_rel, memory_order_acquire))
            return 0;
    }
}

// Returns number of tokens (0..max_toks), or -1 if more than max_toks or n too large.
static inline int pe_spans(const char *buf, size_t n, const char **tp, size_t *tl, unsigned max_toks) {
    if (n > 4096)
        return -1;
    const char *p = buf, *end = buf + n;
    unsigned count = 0;
    for (;;) {
        while (p < end && pe_isspace(*p))
            ++p;
        if (p == end)
            return (int)count;
        if (count >= max_toks)
            return -1;
        const char *t = p;
        while (p < end && !pe_isspace(*p))
            ++p;
        tp[count] = t;
        tl[count] = (size_t)(p - t);
        ++count;
    }
}

static inline int pe_parse_u64_span(const char *s, size_t n, uint64_t *out) {
    if (!n)
        return -1;
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned d = (unsigned char)s[i] - '0';
        if (d > 9 || v > (UINT64_MAX - d) / 10)
            return -1;
        v = v * 10 + d;
    }
    *out = v;
    return 0;
}

static inline int pe_parse_i64_span(const char *s, size_t n, int64_t *out) {
    if (!n)
        return -1;
    int neg = 0;
    if (*s == '-' || *s == '+') {
        neg = *s == '-';
        ++s;
        --n;
    }
    uint64_t v = 0;
    if (!n || pe_parse_u64_span(s, n, &v))
        return -1;
    if (v > (uint64_t)INT64_MAX + (neg ? 1u : 0u))
        return -1;
    *out = neg ? (int64_t)(0u - v) : (int64_t)v;
    return 0;
}

static inline void pe_scalar_get(const struct proc_ext_state *st, unsigned idx, uint64_t out[3]) {
    const struct proc_ext_node *nd = &pe_nodes[idx];
    unsigned nvals = nd->kind == PE_U32 ? nd->nvals : 1;
    for (unsigned attempt = 0; attempt < 64; ++attempt) {
        uint64_t s1 = atomic_load_explicit(&st->scalar_seq, memory_order_acquire);
        if (s1 & 1)
            continue;
        uint64_t tmp[3] = {0};
        if (atomic_load_explicit(&st->dirty[idx], memory_order_acquire)) {
            for (unsigned i = 0; i < nvals; ++i)
                tmp[i] = atomic_load_explicit(&st->val[idx][i], memory_order_acquire);
        } else {
            for (unsigned i = 0; i < nvals; ++i)
                tmp[i] = nd->def[i];
        }
        atomic_thread_fence(memory_order_acquire);
        uint64_t s2 = atomic_load_explicit(&st->scalar_seq, memory_order_acquire);
        if (s1 == s2) {
            for (unsigned i = 0; i < 3; ++i)
                out[i] = tmp[i];
            return;
        }
    }
    for (unsigned i = 0; i < nvals; ++i)
        out[i] = nd->def[i];
}

// Case-insensitive "on" -> 1 / "off" -> 0 for hungtask enable compatibility.
static inline int pe_onoff_span(const char *s, size_t n) {
    if (n == 2 && (s[0] == 'o' || s[0] == 'O') && (s[1] == 'n' || s[1] == 'N'))
        return 1;
    if (n == 3 && (s[0] == 'o' || s[0] == 'O') && (s[1] == 'f' || s[1] == 'F') &&
        (s[2] == 'f' || s[2] == 'F'))
        return 0;
    return -1;
}

// Scalar validation into temporary values; commit happens only on full success.
static inline int pe_parse_scalar_values(const struct proc_ext_node *nd,
                                         const char *buf, size_t n, uint64_t vals[3]) {
    const char *tp[4] = {0};
    size_t tl[4] = {0};
    unsigned want = nd->kind == PE_U32 ? nd->nvals : 1;
    int tc = pe_spans(buf, n, tp, tl, 4);
    if (tc != (int)want || n > 512)
        return -22;
    vals[0] = vals[1] = vals[2] = 0;
    int onoff_ok = nd->kind == PE_U32 && nd->nvals == 1 &&
                   !strcmp(nd->path, "/sys/kernel/hungtask/enable");
    for (unsigned i = 0; i < want; ++i) {
        if (nd->kind == PE_I32) {
            int64_t v = 0;
            if (pe_parse_i64_span(tp[i], tl[i], &v) || v < nd->lo || v > nd->hi)
                return -22;
            vals[i] = (uint64_t)v;
        } else {
            if (onoff_ok) {
                int b = pe_onoff_span(tp[i], tl[i]);
                if (b >= 0) {
                    vals[i] = (uint64_t)b;
                    continue;
                }
            }
            uint64_t v = 0;
            if (pe_parse_u64_span(tp[i], tl[i], &v) || (int64_t)v < nd->lo || v > (uint64_t)nd->hi)
                return -22;
            vals[i] = v;
        }
    }
    return 0;
}

static inline int pe_scalar_commit(struct proc_ext_state *st, unsigned idx, const uint64_t vals[3]) {
    unsigned nvals = pe_nodes[idx].kind == PE_U32 ? pe_nodes[idx].nvals : 1;
    uint64_t seq = atomic_load_explicit(&st->scalar_seq, memory_order_acquire);
    for (;;) {
        if (seq & 1) {
            seq = atomic_load_explicit(&st->scalar_seq, memory_order_acquire);
            continue;
        }
        if (atomic_compare_exchange_weak_explicit(&st->scalar_seq, &seq, seq + 1,
                                                  memory_order_acq_rel, memory_order_acquire))
            break;
    }
    for (unsigned i = 0; i < nvals; ++i)
        atomic_store_explicit(&st->val[idx][i], vals[i], memory_order_relaxed);
    atomic_store_explicit(&st->dirty[idx], 1, memory_order_release);
    atomic_thread_fence(memory_order_release);
    atomic_store_explicit(&st->scalar_seq, seq + 2, memory_order_release);
    return 0;
}

static inline size_t pe_str_snapshot(const struct proc_ext_state *st, unsigned slot,
                                     char out[PE_STR_CAP], const char *def_str) {
    for (unsigned attempt = 0; attempt < 64; ++attempt) {
        uint64_t s1 = atomic_load_explicit(&st->str_seq[slot], memory_order_acquire);
        if (s1 & 1)
            continue;
        uint32_t meta = atomic_load_explicit(&st->str_meta[slot], memory_order_acquire);
        size_t len = meta >> 1;
        if (len >= PE_STR_CAP)
            len = PE_STR_CAP - 1;
        uint64_t words[PE_STR_CAP / 8];
        for (unsigned i = 0; i < PE_STR_CAP / 8; ++i)
            words[i] = atomic_load_explicit(&st->str_words[slot][i], memory_order_acquire);
        atomic_thread_fence(memory_order_acquire);
        uint64_t s2 = atomic_load_explicit(&st->str_seq[slot], memory_order_acquire);
        if (s1 == s2) {
            memset(out, 0, PE_STR_CAP);
            if (meta & 1) {
                memcpy(out, words, len);
                return len;
            }
            size_t dlen = def_str ? strlen(def_str) : 0;
            if (dlen >= PE_STR_CAP)
                dlen = PE_STR_CAP - 1;
            if (def_str)
                memcpy(out, def_str, dlen);
            return dlen;
        }
    }
    return 0;
}

static inline void pe_str_commit(struct proc_ext_state *st, unsigned slot, const char *s, size_t len) {
    uint64_t words[PE_STR_CAP / 8] = {0};
    memcpy(words, s, len);
    uint64_t seq = atomic_load_explicit(&st->str_seq[slot], memory_order_acquire);
    for (;;) {
        if (seq & 1) {
            seq = atomic_load_explicit(&st->str_seq[slot], memory_order_acquire);
            continue;
        }
        if (atomic_compare_exchange_weak_explicit(&st->str_seq[slot], &seq, seq + 1,
                                                  memory_order_acq_rel, memory_order_acquire))
            break;
    }
    for (unsigned i = 0; i < PE_STR_CAP / 8; ++i)
        atomic_store_explicit(&st->str_words[slot][i], words[i], memory_order_relaxed);
    atomic_store_explicit(&st->str_meta[slot], (uint32_t)((len << 1) | 1u), memory_order_release);
    atomic_thread_fence(memory_order_release);
    atomic_store_explicit(&st->str_seq[slot], seq + 2, memory_order_release);
}

static inline size_t pe_buf_snapshot(const struct proc_ext_state *st, unsigned slot, char *out,
                                     size_t cap, const char *def_str) {
    for (unsigned attempt = 0; attempt < 64; ++attempt) {
        uint64_t s1 = atomic_load_explicit(&st->buf_seq[slot], memory_order_acquire);
        if (s1 & 1)
            continue;
        uint32_t meta = atomic_load_explicit(&st->buf_meta[slot], memory_order_acquire);
        size_t len = meta >> 1;
        if (len > PE_BUF_CAP)
            len = PE_BUF_CAP;
        uint64_t words[PE_BUF_CAP / 8];
        for (unsigned i = 0; i < PE_BUF_CAP / 8; ++i)
            words[i] = atomic_load_explicit(&st->buf_words[slot][i], memory_order_acquire);
        atomic_thread_fence(memory_order_acquire);
        uint64_t s2 = atomic_load_explicit(&st->buf_seq[slot], memory_order_acquire);
        if (s1 == s2) {
            size_t have = meta & 1 ? len : 0;
            if (!(meta & 1)) {
                have = def_str ? strlen(def_str) : 0;
                if (have > PE_BUF_CAP)
                    have = PE_BUF_CAP;
                if (def_str && have <= cap)
                    memcpy(out, def_str, have);
            } else if (have && have <= cap) {
                memcpy(out, words, have);
            }
            return have <= cap ? have : cap;
        }
    }
    return 0;
}

static inline size_t pe_buf_len(const struct proc_ext_state *st, unsigned slot, const char *def_str) {
    uint32_t meta = atomic_load_explicit(&st->buf_meta[slot], memory_order_acquire);
    if (meta & 1) {
        size_t len = meta >> 1;
        return len <= PE_BUF_CAP ? len : PE_BUF_CAP;
    }
    size_t n = def_str ? strlen(def_str) : 0;
    return n <= PE_BUF_CAP ? n : PE_BUF_CAP;
}

// Clear or reset buffer at O_TRUNC open (Linux procfs stream semantics).
static inline void pe_buf_truncate(struct proc_ext_state *st, unsigned idx) {
    const struct proc_ext_node *nd = &pe_nodes[idx];
    unsigned slot = nd->slot;
    uint64_t seq = atomic_load_explicit(&st->buf_seq[slot], memory_order_acquire);
    for (;;) {
        if (seq & 1) {
            seq = atomic_load_explicit(&st->buf_seq[slot], memory_order_acquire);
            continue;
        }
        if (atomic_compare_exchange_weak_explicit(&st->buf_seq[slot], &seq, seq + 1,
                                                  memory_order_acq_rel, memory_order_acquire))
            break;
    }
    atomic_store_explicit(&st->buf_meta[slot], 1u, memory_order_release); // written, length 0
    atomic_thread_fence(memory_order_release);
    atomic_store_explicit(&st->buf_seq[slot], seq + 2, memory_order_release);
}

// Local node write; returns 0 on success (or negative Linux errno) and does not
// mutate state on validation failure.
static inline int pe_node_write_local(struct proc_ext_state *st, unsigned idx,
                                      const char *buf, size_t n, uint64_t off) {
    if (idx >= PE_N_COUNT)
        return -2;
    const struct proc_ext_node *nd = &pe_nodes[idx];
    if (nd->kind == PE_BUF) {
        if (off > PE_BUF_CAP || n > PE_BUF_CAP - off)
            return -27;
        if (!n)
            return 0;
        size_t cur = pe_buf_len(st, nd->slot, nd->def_str);
        if (off > cur)
            return -22;
        char tmp[PE_BUF_CAP];
        pe_buf_snapshot(st, nd->slot, tmp, sizeof tmp, nd->def_str);
        memcpy(tmp + off, buf, n);
        size_t new_len = off == 0 ? n : (cur > (size_t)off + n ? cur : (size_t)off + n);
        uint64_t words[PE_BUF_CAP / 8] = {0};
        memcpy(words, tmp, new_len);
        uint64_t seq = atomic_load_explicit(&st->buf_seq[nd->slot], memory_order_acquire);
        for (;;) {
            if (seq & 1) {
                seq = atomic_load_explicit(&st->buf_seq[nd->slot], memory_order_acquire);
                continue;
            }
            if (atomic_compare_exchange_weak_explicit(&st->buf_seq[nd->slot], &seq, seq + 1,
                                                      memory_order_acq_rel, memory_order_acquire))
                break;
        }
        for (unsigned i = 0; i < PE_BUF_CAP / 8; ++i)
            atomic_store_explicit(&st->buf_words[nd->slot][i], words[i], memory_order_relaxed);
        atomic_store_explicit(&st->buf_meta[nd->slot], (uint32_t)((new_len << 1) | 1u), memory_order_release);
        atomic_thread_fence(memory_order_release);
        atomic_store_explicit(&st->buf_seq[nd->slot], seq + 2, memory_order_release);
        return 0;
    }
    if (off)
        return -22;
    if (!n)
        return 0;
    if (nd->kind == PE_U32 || nd->kind == PE_I32 || nd->kind == PE_U64) {
        uint64_t vals[3];
        int rc = pe_parse_scalar_values(nd, buf, n, vals);
        return rc ? rc : pe_scalar_commit(st, idx, vals);
    }
    if (nd->kind == PE_LIST) {
        if (n > 4096)
            return -22;
        const char *tp[PE_LIST_MAX];
        size_t tl[PE_LIST_MAX];
        int tc = pe_spans(buf, n, tp, tl, PE_LIST_MAX);
        if (tc < 0)
            return -28;
        uint32_t ids[PE_LIST_MAX];
        for (int i = 0; i < tc; ++i) {
            uint64_t v = 0;
            if (pe_parse_u64_span(tp[i], tl[i], &v) || v > UINT32_MAX)
                return -22;
            ids[i] = (uint32_t)v;
        }
        unsigned slot = nd->slot;
        uint32_t seq = atomic_load_explicit(&st->list_seq[slot], memory_order_acquire);
        for (;;) {
            if (seq & 1) {
                seq = atomic_load_explicit(&st->list_seq[slot], memory_order_acquire);
                continue;
            }
            if (atomic_compare_exchange_weak_explicit(&st->list_seq[slot], &seq, seq + 1,
                                                      memory_order_acq_rel, memory_order_acquire))
                break;
        }
        for (int i = 0; i < tc; ++i)
            atomic_store_explicit(&st->list_val[slot][i], ids[i], memory_order_relaxed);
        atomic_store_explicit(&st->list_count[slot], (uint32_t)tc, memory_order_release);
        atomic_thread_fence(memory_order_release);
        atomic_store_explicit(&st->list_seq[slot], seq + 2, memory_order_release);
        return 0;
    }
    if (nd->kind == PE_STR) {
        size_t b = 0, e = n;
        while (b < e && pe_isspace(buf[b]))
            ++b;
        while (e > b && pe_isspace(buf[e - 1]))
            --e;
        const char *s = buf + b;
        size_t len = e - b;
        char canon[PE_STR_CAP];
        if (nd->flags & PE_F_ENDIS) {
            if ((len == 6 && !memcmp(s, "enable", 6)) || (len == 1 && s[0] == '1')) {
                memcpy(canon, "enable", 6);
                len = 6;
            } else if ((len == 7 && !memcmp(s, "disable", 7)) || (len == 1 && s[0] == '0')) {
                memcpy(canon, "disable", 7);
                len = 7;
            } else {
                return -22;
            }
        } else if (nd->flags & PE_F_IFACE) {
            if (len > 15)
                return -22;
            if ((len == 1 && s[0] == '.') || (len == 2 && s[0] == '.' && s[1] == '.'))
                return -22;
            for (size_t i = 0; i < len; ++i) {
                unsigned char c = (unsigned char)s[i];
                int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                         (c >= '0' && c <= '9') || c == '_' || c == '.' || c == ':' || c == '-';
                if (!ok)
                    return -22;
            }
            memcpy(canon, s, len);
        } else {
            if (len >= PE_STR_CAP)
                return -22;
            for (size_t i = 0; i < len; ++i) {
                unsigned char c = (unsigned char)s[i];
                if (c < 0x20 || c == 0x7f)
                    return -22;
            }
            memcpy(canon, s, len);
        }
        pe_str_commit(st, nd->slot, canon, len);
        return 0;
    }
    return -95;
}

static inline long pe_snapshot_local(const struct proc_ext_state *st, unsigned idx,
                                     char *out, size_t cap) {
    const struct proc_ext_node *nd = &pe_nodes[idx];
    int n = -75;
    if (nd->kind == PE_U32) {
        uint64_t v[3];
        pe_scalar_get(st, idx, v);
        if (nd->nvals == 1)
            n = snprintf(out, cap, "%u\n", (unsigned)v[0]);
        else if (nd->nvals == 2)
            n = snprintf(out, cap, "%u %u\n", (unsigned)v[0], (unsigned)v[1]);
        else
            n = snprintf(out, cap, "%u %u %u\n", (unsigned)v[0], (unsigned)v[1], (unsigned)v[2]);
        return n >= 0 && (size_t)n < cap ? n : -75;
    }
    if (nd->kind == PE_I32) {
        uint64_t v[3];
        pe_scalar_get(st, idx, v);
        n = snprintf(out, cap, "%lld\n", (long long)(int64_t)v[0]);
        return n >= 0 && (size_t)n < cap ? n : -75;
    }
    if (nd->kind == PE_U64) {
        uint64_t v[3];
        pe_scalar_get(st, idx, v);
        n = snprintf(out, cap, "%llu\n", (unsigned long long)v[0]);
        return n >= 0 && (size_t)n < cap ? n : -75;
    }
    if (nd->kind == PE_LIST) {
        unsigned slot = nd->slot, cnt = 0;
        uint32_t ids[PE_LIST_MAX];
        for (unsigned attempt = 0; attempt < 64; ++attempt) {
            uint32_t s1 = atomic_load_explicit(&st->list_seq[slot], memory_order_acquire);
            if (s1 & 1)
                continue;
            unsigned c = atomic_load_explicit(&st->list_count[slot], memory_order_acquire);
            if (c > PE_LIST_MAX)
                c = PE_LIST_MAX;
            for (unsigned i = 0; i < c; ++i)
                ids[i] = atomic_load_explicit(&st->list_val[slot][i], memory_order_acquire);
            atomic_thread_fence(memory_order_acquire);
            uint32_t s2 = atomic_load_explicit(&st->list_seq[slot], memory_order_acquire);
            if (s1 == s2) {
                cnt = c;
                break;
            }
            cnt = c;
        }
        size_t used = 0;
        for (unsigned i = 0; i < cnt; ++i) {
            char item[16];
            int m = snprintf(item, sizeof item, "%s%u", i ? " " : "", (unsigned)ids[i]);
            if (m < 0 || used + (size_t)m + 2 > cap)
                return -75;
            memcpy(out + used, item, (size_t)m);
            used += (size_t)m;
        }
        if (cnt) {
            if (used + 2 > cap)
                return -75;
            out[used++] = '\n';
        }
        return (long)used;
    }
    if (nd->kind == PE_STR) {
        char tmp[PE_STR_CAP];
        pe_str_snapshot(st, nd->slot, tmp, nd->def_str);
        n = snprintf(out, cap, "%s\n", tmp);
        return n >= 0 && (size_t)n < cap ? n : -75;
    }
    if (nd->kind == PE_BUF)
        return (long)pe_buf_snapshot(st, nd->slot, out, cap, nd->def_str);
    if (nd->kind == PE_STATIC) {
        const char *d = nd->def_str ? nd->def_str : "";
        size_t len = strlen(d);
        if (len > cap)
            return -75;
        memcpy(out, d, len);
        return (long)len;
    }
    return -95;
}

// Linux sysrq-trigger supports one command character per write. Safe commands
// map to real actions in the runner; dangerous/host actions are refused.
static inline int pe_sysrq_parse(const char *buf, size_t n, unsigned char *key) {
    size_t i = 0;
    while (i < n && pe_isspace(buf[i]))
        ++i;
    if (i == n)
        return -22;
    char c = buf[i++];
    while (i < n && pe_isspace(buf[i]))
        ++i;
    if (i != n)
        return -22;
    *key = (unsigned char)c;
    return 0;
}

enum {
    PE_SYSRQ_MEM = 1,
    PE_SYSRQ_TASKS = 2,
    PE_SYSRQ_HELP = 3,
    PE_SYSRQ_SYNC = 4,
    PE_SYSRQ_OTHER = 5
};

// Accept every ASCII sysrq command letter/digit without VM-killing side effects;
// h/m/t run real diagnostic dumps, s and other keys are logged and accounted.
static inline int pe_sysrq_action(unsigned char key) {
    unsigned char k = key;
    if (k >= 'A' && k <= 'Z')
        k = (unsigned char)(k + ('a' - 'A'));
    switch (k) {
    case 'm': return PE_SYSRQ_MEM;
    case 't': return PE_SYSRQ_TASKS;
    case 'h': return PE_SYSRQ_HELP;
    case 's': return PE_SYSRQ_SYNC;
    default:
        if ((k >= 'a' && k <= 'z') || (k >= '0' && k <= '9'))
            return PE_SYSRQ_OTHER;
        return -22;
    }
}

// Build Linux fib_trie-format text from /proc/net/route rows (hex u32 fields
// in little-endian byte order). Used when liblinux fib_trie is unavailable.
static inline long pe_fib_trie_from_routes(const char *routes, size_t len, char *out, size_t cap) {
    size_t used = 0;
    if (cap < 16)
        return -75;
    memcpy(out, "Main:\n", 6);
    used = 6;
    size_t pos = 0;
    unsigned lines = 0;
    while (pos < len && lines < 4096) {
        const char *nl = memchr(routes + pos, '\n', len - pos);
        size_t llen = nl ? (size_t)(nl - (routes + pos)) : len - pos;
        if (llen >= 250)
            llen = 249;
        char line[256], iface[16] = {0};
        memcpy(line, routes + pos, llen);
        line[llen] = 0;
        pos += llen + (nl ? 1 : 0);
        ++lines;
        unsigned dest = 0, gw = 0, flags = 0, refcnt = 0, use = 0, metric = 0, mask = 0;
        int n = sscanf(line, "%15s %x %x %x %u %u %u %x", iface, &dest, &gw, &flags, &refcnt, &use,
                       &metric, &mask);
        if (n != 8 || !strcmp(iface, "Iface") || !(flags & 1))
            continue;
        unsigned b0 = dest & 0xff, b1 = (dest >> 8) & 0xff, b2 = (dest >> 16) & 0xff, b3 = (dest >> 24) & 0xff;
        unsigned prefix = (unsigned)__builtin_popcount(mask);
        char row[96];
        int rn = snprintf(row, sizeof row, "  |-- %u.%u.%u.%u\n     /%u universe UNICAST\n",
                          b0, b1, b2, b3, prefix);
        if (rn < 0 || used + (size_t)rn >= cap)
            return -75;
        memcpy(out + used, row, (size_t)rn);
        used += (size_t)rn;
    }
    return (long)used;
}

struct pe_uid_row {
    uint32_t uid, pad;
    uint64_t u, s;
};

static inline long pe_uid_cputime_format(const struct pe_uid_row *samples, size_t count,
                                         char *out, size_t cap) {
    struct pe_uid_row agg[128];
    unsigned nagg = 0;
    for (size_t i = 0; i < count; ++i) {
        unsigned j = 0;
        while (j < nagg && agg[j].uid != samples[i].uid)
            ++j;
        if (j < nagg) {
            agg[j].u += samples[i].u;
            agg[j].s += samples[i].s;
        } else if (nagg < sizeof agg / sizeof agg[0]) {
            agg[nagg++] = samples[i];
        }
    }
    for (unsigned i = 1; i < nagg; ++i) {
        struct pe_uid_row key = agg[i];
        unsigned j = i;
        while (j > 0 && agg[j - 1].uid > key.uid) {
            agg[j] = agg[j - 1];
            --j;
        }
        agg[j] = key;
    }
    size_t used = 0;
    for (unsigned i = 0; i < nagg; ++i) {
        if (used >= cap)
            return -75;
        int n = snprintf(out + used, cap - used, "%u %llu %llu\n", (unsigned)agg[i].uid,
                         (unsigned long long)agg[i].u, (unsigned long long)agg[i].s);
        if (n < 0 || (size_t)n >= cap - used)
            return -75;
        used += (size_t)n;
    }
    return (long)used;
}
