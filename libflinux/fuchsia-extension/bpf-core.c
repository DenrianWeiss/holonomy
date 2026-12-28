// SPDX-License-Identifier: GPL-2.0-only
#ifndef BPF_CORE_C_INCLUDED
#define BPF_CORE_C_INCLUDED
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "bpf-core.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include <time.h>

#define BPF_F_ACCESS_ALL (BPF_F_RDONLY | BPF_F_WRONLY | BPF_F_RDONLY_PROG | BPF_F_WRONLY_PROG)
#define BPF_CREATE_ATTR_BYTES (offsetof(bpf_attr_t, map_create.map_extra) + 8)

static uint64_t align8_u64(uint64_t n) { return (n + 7ULL) & ~7ULL; }

static int type_is_array(uint32_t t) {
    return t == BPF_MAP_TYPE_ARRAY || t == BPF_MAP_TYPE_PERCPU_ARRAY ||
           t == BPF_MAP_TYPE_ARRAY_OF_MAPS || t == BPF_MAP_TYPE_PROG_ARRAY;
}
static int type_is_hash(uint32_t t) {
    return t == BPF_MAP_TYPE_HASH || t == BPF_MAP_TYPE_PERCPU_HASH ||
           t == BPF_MAP_TYPE_LRU_HASH || t == BPF_MAP_TYPE_LRU_PERCPU_HASH ||
           t == BPF_MAP_TYPE_HASH_OF_MAPS;
}
static int type_is_percpu(uint32_t t) {
    return t == BPF_MAP_TYPE_PERCPU_HASH || t == BPF_MAP_TYPE_PERCPU_ARRAY ||
           t == BPF_MAP_TYPE_LRU_PERCPU_HASH;
}
static int type_is_lru(uint32_t t) {
    return t == BPF_MAP_TYPE_LRU_HASH || t == BPF_MAP_TYPE_LRU_PERCPU_HASH;
}
static int type_is_qs(uint32_t t) {
    return t == BPF_MAP_TYPE_QUEUE || t == BPF_MAP_TYPE_STACK;
}
static int type_is_map_fd_val(uint32_t t) {
    return t == BPF_MAP_TYPE_ARRAY_OF_MAPS || t == BPF_MAP_TYPE_HASH_OF_MAPS;
}

int bpf_validate_obj_name(const char name[BPF_OBJ_NAME_LEN]) {
    if (!name)
        return -BPF_ERR_EINVAL;
    const char *nul = (const char *)memchr(name, 0, BPF_OBJ_NAME_LEN);
    if (!nul)
        return -BPF_ERR_EINVAL;
    for (const char *p = name; p < nul; ++p) {
        unsigned char c = (unsigned char)*p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '.'))
            return -BPF_ERR_EINVAL;
    }
    return 0;
}

int bpf_map_compute_layout(const void *create_attr, uint32_t nr_cpus, bpf_map_layout_t *out) {
    bpf_attr_t tmp;
    memset(&tmp, 0, sizeof tmp);
    if (!create_attr || !out)
        return -BPF_ERR_EINVAL;
    memcpy(tmp.raw, create_attr, BPF_CREATE_ATTR_BYTES);
    if (!nr_cpus || nr_cpus > BPF_MAP_NR_CPUS_MAX)
        nr_cpus = BPF_MAP_NR_CPUS_MAX;
    uint32_t t = tmp.map_create.map_type, ks = tmp.map_create.key_size;
    uint32_t vs = tmp.map_create.value_size, me = tmp.map_create.max_entries;
    uint32_t mf = tmp.map_create.map_flags, access = mf & BPF_F_ACCESS_ALL;
    if ((access & BPF_F_RDONLY) && (access & BPF_F_WRONLY))
        return -BPF_ERR_EINVAL;
    if ((access & BPF_F_RDONLY_PROG) && (access & BPF_F_WRONLY_PROG))
        return -BPF_ERR_EINVAL;
    int rc = bpf_validate_obj_name(tmp.map_create.map_name);
    if (rc)
        return rc;
    if (tmp.map_create.map_extra || tmp.map_create.map_ifindex || tmp.map_create.btf_fd ||
        tmp.map_create.btf_key_type_id || tmp.map_create.btf_value_type_id ||
        tmp.map_create.btf_vmlinux_value_type_id)
        return -BPF_ERR_EINVAL;
    if ((mf & BPF_F_NUMA_NODE) && tmp.map_create.numa_node != 0)
        return -BPF_ERR_EINVAL;

    uint32_t allowed = 0;
    if (type_is_array(t)) {
        if (ks != 4 || !vs || !me)
            return -BPF_ERR_EINVAL;
        allowed = BPF_F_NUMA_NODE | BPF_F_ACCESS_ALL |
                  (t == BPF_MAP_TYPE_ARRAY ? BPF_F_MMAPABLE : 0);
    } else if (type_is_hash(t)) {
        if (!ks || ks > BPF_MAX_KEY_SIZE || !vs || !me)
            return -BPF_ERR_EINVAL;
        allowed = BPF_F_NO_PREALLOC | BPF_F_NO_COMMON_LRU | BPF_F_NUMA_NODE |
                  BPF_F_ACCESS_ALL | BPF_F_ZERO_SEED;
        if ((mf & BPF_F_NO_COMMON_LRU) && !type_is_lru(t))
            return -BPF_ERR_EINVAL;
        if (type_is_lru(t) && (mf & BPF_F_NO_PREALLOC))
            return -BPF_ERR_EOPNOTSUPP;
    } else if (type_is_qs(t)) {
        if (ks != 0 || !vs || !me)
            return -BPF_ERR_EINVAL;
        allowed = BPF_F_NUMA_NODE | BPF_F_ACCESS_ALL;
    } else if (t == BPF_MAP_TYPE_RINGBUF) {
        if (ks != 0 || vs != 0 || !me || (me & (me - 1)) || (me % 4096U))
            return -BPF_ERR_EINVAL;
        allowed = BPF_F_NUMA_NODE;
    } else {
        return -BPF_ERR_EINVAL;
    }
    if (mf & ~allowed)
        return -BPF_ERR_EINVAL;
    if ((t == BPF_MAP_TYPE_PROG_ARRAY || type_is_map_fd_val(t)) && vs != sizeof(uint32_t))
        return -BPF_ERR_EINVAL;
    if (vs > BPF_MAX_VALUE_SIZE || me > BPF_MAX_ENTRIES)
        return -BPF_ERR_E2BIG;
    if (type_is_percpu(t) && (mf & BPF_F_NUMA_NODE))
        return -BPF_ERR_EINVAL;
    if (type_is_percpu(t) && align8_u64(vs) > BPF_MAX_VALUE_SIZE)
        return -BPF_ERR_E2BIG;

    uint32_t stride = (uint32_t)align8_u64(vs);
    uint32_t percpu = type_is_percpu(t);
    uint32_t ncpus = percpu ? nr_cpus : 1U;
    bpf_map_layout_t l;
    memset(&l, 0, sizeof l);
    if (type_is_qs(t)) {
        l.ring_cap = (uint64_t)me + 1ULL;
        l.key_stride = 0;
        l.slot_data_stride = stride;
        l.val_area_stride = stride;
        l.data_off = BPF_MAP_HDR_AREA;
        l.total_bytes = l.data_off + l.ring_cap * (uint64_t)stride;
    } else if (t == BPF_MAP_TYPE_RINGBUF) {
        l.ring_cap = me;
        l.data_off = BPF_MAP_HDR_AREA;
        l.total_bytes = l.data_off + me;
    } else {
        uint64_t buckets = 0, slots = 0;
        uint32_t n_buckets = 0;
        if (type_is_hash(t)) {
            uint32_t nb = 1;
            while (nb < me && nb < (1U << 17))
                nb <<= 1;
            n_buckets = nb;
            buckets = (uint64_t)n_buckets * sizeof(int32_t);
            slots = (uint64_t)me * sizeof(bpf_map_slot);
        }
        l.key_stride = align8_u64(ks);
        l.val_area_stride = (uint64_t)stride * ncpus;
        l.slot_data_stride = l.key_stride + l.val_area_stride;
        l.buckets_off = buckets ? BPF_MAP_HDR_AREA : 0;
        l.slots_off = buckets ? BPF_MAP_HDR_AREA + buckets : 0;
        l.data_off = BPF_MAP_HDR_AREA + buckets + slots;
        l.ring_cap = me;
        l.total_bytes = l.data_off + (uint64_t)me * l.slot_data_stride;
    }
    l.total_bytes = align8_u64(l.total_bytes);
    if (l.total_bytes > BPF_MAX_MAP_BYTES)
        return -BPF_ERR_E2BIG;
    *out = l;
    return 0;
}

int bpf_map_check_create_bytes(const void *create_attr, uint32_t nr_cpus, uint64_t *bytes_out) {
    bpf_map_layout_t l;
    int rc = bpf_map_compute_layout(create_attr, nr_cpus, &l);
    if (rc)
        return rc;
    if (bytes_out)
        *bytes_out = l.total_bytes;
    return 0;
}

static bpf_map_hdr *mh(bpf_map_view *v) { return (bpf_map_hdr *)v->base; }
static const bpf_map_hdr *mhc(const bpf_map_view *v) { return (const bpf_map_hdr *)v->base; }
static int32_t *buckets(bpf_map_view *v) { return (int32_t *)(v->base + mh(v)->buckets_off); }
static bpf_map_slot *slots(bpf_map_view *v) { return (bpf_map_slot *)(v->base + mh(v)->slots_off); }

static uint8_t *slot_key_ptr(bpf_map_view *v, uint32_t i) {
    return v->base + mh(v)->data_off + (uint64_t)i * mh(v)->slot_data_stride;
}
static uint8_t *slot_val_ptr(bpf_map_view *v, uint32_t i) {
    return slot_key_ptr(v, i) + mh(v)->key_stride;
}
static uint8_t *qs_elem_ptr(bpf_map_view *v, uint32_t i) {
    return v->base + mh(v)->data_off + (uint64_t)i * mh(v)->value_stride;
}

static void map_lock(bpf_map_hdr *h) {
    uint32_t expected = 0;
    while (!__atomic_compare_exchange_n(&h->lock, &expected, 1U, 1, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        expected = 0;
    }
}
static void map_unlock(bpf_map_hdr *h) {
    __atomic_store_n(&h->lock, 0U, __ATOMIC_RELEASE);
}

int bpf_map_hdr_init(uint8_t *mem, uint64_t mem_size, const void *create_attr, uint32_t id, uint32_t nr_cpus) {
    if (!mem || !create_attr || !nr_cpus || nr_cpus > BPF_MAP_NR_CPUS_MAX)
        return -BPF_ERR_EINVAL;
    bpf_attr_t tmp;
    memset(&tmp, 0, sizeof tmp);
    memcpy(tmp.raw, create_attr, BPF_CREATE_ATTR_BYTES);
    bpf_map_layout_t l;
    int rc = bpf_map_compute_layout(&tmp.map_create, nr_cpus, &l);
    if (rc)
        return rc;
    if (mem_size < l.total_bytes)
        return -BPF_ERR_ENOMEM;
    memset(mem, 0, l.total_bytes);
    bpf_map_hdr *h = (bpf_map_hdr *)mem;
    h->magic = BPF_MAP_MAGIC;
    h->version = BPF_MAP_LAYOUT_VERSION;
    h->obj_kind = BPF_OBJ_KIND_MAP;
    h->map_type = tmp.map_create.map_type;
    h->key_size = tmp.map_create.key_size;
    h->value_size = tmp.map_create.value_size;
    h->value_stride = (uint32_t)align8_u64(tmp.map_create.value_size);
    h->max_entries = tmp.map_create.max_entries;
    h->map_flags = tmp.map_create.map_flags;
    h->nr_cpus = nr_cpus;
    h->is_percpu = type_is_percpu(h->map_type);
    h->is_lru = type_is_lru(h->map_type);
    h->buckets_off = l.buckets_off;
    h->slots_off = l.slots_off;
    h->data_off = l.data_off;
    h->total_bytes = l.total_bytes;
    h->slot_data_stride = l.slot_data_stride;
    h->key_stride = l.key_stride;
    h->ring_cap = (uint32_t)l.ring_cap;
    h->per_cpu_bytes = h->is_percpu ? (uint32_t)((uint64_t)h->value_stride * nr_cpus) : h->value_stride;
    h->open_refs = 1;
    h->pin_refs = 0;
    h->lru_head = h->lru_tail = -1;
    h->free_head = h->free_tail = -1;
    h->id = id;
    memcpy(h->map_name, tmp.map_create.map_name, 16);

    if (!type_is_hash(h->map_type))
        return 0;

    bpf_map_slot *s = (bpf_map_slot *)(mem + h->slots_off);
    uint32_t nb = 1;
    while (nb < h->max_entries && nb < (1U << 17))
        nb <<= 1;
    h->n_buckets = nb;
    int32_t *b = (int32_t *)(mem + h->buckets_off);
    for (uint32_t i = 0; i < nb; ++i)
        b[i] = -1;
    for (uint32_t i = 0; i < h->max_entries; ++i) {
        s[i].used = 0;
        s[i].hash = 0;
        s[i].next_hash = -1;
        s[i].lru_prev = -1;
        s[i].lru_next = (i + 1 < h->max_entries) ? (int32_t)(i + 1) : -1;
        if (!i)
            h->free_head = 0;
        h->free_tail = (int32_t)i;
    }
    return 0;
}

int bpf_map_hdr_check(const void *mem, uint64_t mem_size, bpf_map_view *view_out) {
    if (!mem || mem_size < BPF_MAP_HDR_AREA || !view_out)
        return -BPF_ERR_EINVAL;
    const bpf_map_hdr *h = (const bpf_map_hdr *)mem;
    if (h->magic != BPF_MAP_MAGIC || h->version != BPF_MAP_LAYOUT_VERSION ||
        h->obj_kind != BPF_OBJ_KIND_MAP || h->total_bytes > mem_size ||
        h->data_off < BPF_MAP_HDR_AREA || h->data_off > h->total_bytes ||
        !h->nr_cpus || h->nr_cpus > BPF_MAP_NR_CPUS_MAX)
        return -BPF_ERR_EINVAL;
    view_out->base = (uint8_t *)mem;
    return 0;
}

uint32_t bpf_map_syscall_value_bytes(const bpf_map_view *v) {
    const bpf_map_hdr *h = mhc(v);
    return h->is_percpu ? (uint32_t)((uint64_t)h->value_stride * h->nr_cpus) : h->value_size;
}
uint32_t bpf_map_prog_value_bytes(const bpf_map_view *v) {
    return mhc(v)->value_size;
}

static uint32_t hash_key(const bpf_map_hdr *h, const void *key) {
    const uint8_t *p = (const uint8_t *)key;
    uint32_t hash = (h->map_flags & BPF_F_ZERO_SEED) ? 2166136261U : (2166136261U ^ (h->id * 0x9e3779b9U + 0x85ebca6bU));
    for (uint32_t i = 0; i < h->key_size; ++i) {
        hash ^= p[i];
        hash *= 16777619U;
    }
    return hash ? hash : 1U;
}

static void value_write(const bpf_map_hdr *h, uint8_t *dst, const uint8_t *src, int syscall_layout) {
    uint32_t vs = h->value_size, stride = h->value_stride;
    if (!h->is_percpu) {
        memcpy(dst, src, vs);
        if (stride > vs)
            memset(dst + vs, 0, stride - vs);
        return;
    }
    uint32_t n = syscall_layout ? h->nr_cpus : 1U;
    for (uint32_t c = 0; c < n; ++c) {
        memcpy(dst + (uint64_t)c * stride, src + (uint64_t)c * stride, vs);
        if (stride > vs)
            memset(dst + (uint64_t)c * stride + vs, 0, stride - vs);
    }
}

static void value_read(const bpf_map_hdr *h, uint8_t *dst, const uint8_t *src, int syscall_layout) {
    uint32_t vs = h->value_size, stride = h->value_stride;
    if (!h->is_percpu) {
        memcpy(dst, src, vs);
        return;
    }
    uint32_t n = syscall_layout ? h->nr_cpus : 1U;
    for (uint32_t c = 0; c < n; ++c) {
        memcpy(dst + (uint64_t)c * stride, src + (uint64_t)c * stride, vs);
        if (syscall_layout && stride > vs)
            memset(dst + (uint64_t)c * stride + vs, 0, stride - vs);
    }
}

static int hash_find(bpf_map_view *v, const void *key, uint32_t *bucket_out) {
    bpf_map_hdr *h = mh(v);
    uint32_t hash = hash_key(h, key), b = hash & (h->n_buckets - 1);
    if (bucket_out)
        *bucket_out = b;
    int32_t idx = buckets(v)[b];
    bpf_map_slot *s = slots(v);
    while (idx >= 0) {
        if (s[idx].hash == hash && !memcmp(slot_key_ptr(v, (uint32_t)idx), key, h->key_size)) {
            return idx;
        }
        idx = s[idx].next_hash;
    }
    return -1;
}

static void lru_unlink(bpf_map_hdr *h, bpf_map_slot *s, uint32_t i) {
    int32_t prev = s[i].lru_prev, next = s[i].lru_next;
    if (prev >= 0)
        s[prev].lru_next = next;
    else
        h->lru_head = next;
    if (next >= 0)
        s[next].lru_prev = prev;
    else
        h->lru_tail = prev;
    s[i].lru_prev = s[i].lru_next = -1;
}

static void lru_push_tail(bpf_map_hdr *h, bpf_map_slot *s, uint32_t i) {
    s[i].lru_prev = h->lru_tail;
    s[i].lru_next = -1;
    if (h->lru_tail >= 0)
        s[h->lru_tail].lru_next = (int32_t)i;
    else
        h->lru_head = (int32_t)i;
    h->lru_tail = (int32_t)i;
}

static void lru_touch(bpf_map_hdr *h, bpf_map_slot *s, uint32_t i) {
    if (!h->is_lru || h->lru_tail == (int32_t)i)
        return;
    lru_unlink(h, s, i);
    lru_push_tail(h, s, i);
}

static int32_t slot_alloc_free(bpf_map_hdr *h, bpf_map_slot *s) {
    int32_t idx = h->free_head;
    if (idx < 0)
        return -1;
    h->free_head = s[idx].lru_next;
    if (h->free_head < 0)
        h->free_tail = -1;
    s[idx].used = 1;
    s[idx].next_hash = s[idx].lru_prev = s[idx].lru_next = -1;
    return idx;
}

static void slot_release_free(bpf_map_hdr *h, bpf_map_slot *s, uint32_t i) {
    s[i].used = 0;
    s[i].next_hash = -1;
    s[i].lru_prev = s[i].lru_next = -1;
    if (h->free_tail >= 0)
        s[h->free_tail].lru_next = (int32_t)i;
    else
        h->free_head = (int32_t)i;
    h->free_tail = (int32_t)i;
}

static void hash_remove_idx(bpf_map_view *v, uint32_t i, int bucket_known, uint32_t b_known) {
    bpf_map_hdr *h = mh(v);
    bpf_map_slot *s = slots(v);
    uint32_t b = bucket_known ? (b_known & (h->n_buckets - 1)) : (hash_key(h, slot_key_ptr(v, i)) & (h->n_buckets - 1));
    int32_t *link = &buckets(v)[b];
    while (*link >= 0 && *link != (int32_t)i)
        link = &s[*link].next_hash;
    if (*link == (int32_t)i)
        *link = s[i].next_hash;
    if (h->is_lru)
        lru_unlink(h, s, i);
    slot_release_free(h, s, i);
    if (h->count)
        h->count--;
}

int bpf_map_push_elem(bpf_map_view *v, const void *val, uint64_t flags) {
    if (!v || !val)
        return -BPF_ERR_EINVAL;
    bpf_map_hdr *h = mh(v);
    if (!type_is_qs(h->map_type))
        return -BPF_ERR_EINVAL;
    if (h->frozen)
        return -BPF_ERR_EPERM;
    if ((flags & BPF_NOEXIST) || flags > BPF_EXIST)
        return -BPF_ERR_EINVAL;
    map_lock(h);
    uint32_t cap = h->ring_cap, head = h->qs_head, tail = h->qs_tail;
    uint32_t next = (head + 1U) % cap;
    if (next == tail) {
        if (flags != BPF_EXIST) {
            map_unlock(h);
            return -BPF_ERR_E2BIG;
        }
        tail = (tail + 1U) % cap;
        h->qs_tail = tail;
    } else {
        h->count++;
    }
    memcpy(qs_elem_ptr(v, head), val, h->value_size);
    h->qs_head = next;
    map_unlock(h);
    return 0;
}

static int qs_get(bpf_map_view *v, void *val_out, int pop) {
    bpf_map_hdr *h = mh(v);
    if (!val_out)
        return -BPF_ERR_EINVAL;
    map_lock(h);
    if (h->qs_head == h->qs_tail) {
        map_unlock(h);
        return -BPF_ERR_ENOENT;
    }
    uint32_t idx = h->map_type == BPF_MAP_TYPE_STACK
                       ? ((h->qs_head + h->ring_cap - 1U) % h->ring_cap)
                       : h->qs_tail;
    memcpy(val_out, qs_elem_ptr(v, idx), h->value_size);
    if (pop) {
        if (h->map_type == BPF_MAP_TYPE_STACK)
            h->qs_head = idx;
        else
            h->qs_tail = (h->qs_tail + 1U) % h->ring_cap;
        if (h->count)
            h->count--;
    }
    map_unlock(h);
    return 0;
}

int bpf_map_pop_elem(bpf_map_view *v, void *val_out) {
    if (!v || !type_is_qs(mhc(v)->map_type))
        return -BPF_ERR_EINVAL;
    if (mh(v)->frozen)
        return -BPF_ERR_EPERM;
    return qs_get(v, val_out, 1);
}

int bpf_map_peek_elem(bpf_map_view *v, void *val_out) {
    if (!v || !type_is_qs(mhc(v)->map_type))
        return -BPF_ERR_EINVAL;
    return qs_get(v, val_out, 0);
}

void *bpf_map_lookup_ptr(bpf_map_view *v, const void *key) {
    if (!v)
        return NULL;
    bpf_map_hdr *h = mh(v);
    void *result = NULL;
    map_lock(h);
    if (type_is_array(h->map_type)) {
        uint32_t index = 0;
        if (!key) {
            map_unlock(h);
            return NULL;
        }
        memcpy(&index, key, sizeof index);
        if (index < h->max_entries)
            result = slot_val_ptr(v, index);
    } else if (type_is_hash(h->map_type)) {
        if (!key) {
            map_unlock(h);
            return NULL;
        }
        int32_t i = hash_find(v, key, NULL);
        if (i >= 0) {
            lru_touch(h, slots(v), (uint32_t)i);
            result = slot_val_ptr(v, (uint32_t)i);
        }
    }
    map_unlock(h);
    return result;
}

uint8_t *bpf_map_first_value_base(bpf_map_view *v) {
    if (!v || !mhc(v)->max_entries)
        return NULL;
    return slot_val_ptr(v, 0);
}

int bpf_map_lookup(bpf_map_view *v, const void *key, void *val_out, uint64_t flags) {
    if (!v || !val_out)
        return -BPF_ERR_EINVAL;
    bpf_map_hdr *h = mh(v);
    if (h->map_type == BPF_MAP_TYPE_RINGBUF)
        return -BPF_ERR_EOPNOTSUPP;
    if (flags != 0)
        return -BPF_ERR_EINVAL;
    if (type_is_qs(h->map_type))
        return qs_get(v, val_out, 0);
    if (type_is_array(h->map_type)) {
        if (!key)
            return -BPF_ERR_EFAULT;
        uint32_t index = 0;
        memcpy(&index, key, sizeof index);
        if (index >= h->max_entries)
            return -BPF_ERR_ENOENT;
        map_lock(h);
        value_read(h, (uint8_t *)val_out, slot_val_ptr(v, index), 1);
        map_unlock(h);
        return 0;
    }
    if (!key)
        return -BPF_ERR_EFAULT;
    map_lock(h);
    int32_t i = hash_find(v, key, NULL);
    if (i < 0) {
        map_unlock(h);
        return -BPF_ERR_ENOENT;
    }
    lru_touch(h, slots(v), (uint32_t)i);
    value_read(h, (uint8_t *)val_out, slot_val_ptr(v, (uint32_t)i), 1);
    map_unlock(h);
    return 0;
}

static int hash_update_common(bpf_map_view *v, const void *key, const void *val, uint64_t flags, int prog_side) {
    bpf_map_hdr *h = mh(v);
    if (!key || !val)
        return -BPF_ERR_EINVAL;
    if (flags & ~(uint64_t)7U)
        return -BPF_ERR_EINVAL;
    uint64_t op = flags & 3U;
    if (op > BPF_EXIST || (flags & BPF_F_LOCK))
        return -BPF_ERR_EINVAL;
    map_lock(h);
    bpf_map_slot *s = slots(v);
    uint32_t bucket = 0;
    uint32_t hash = hash_key(h, key);
    int32_t idx = hash_find(v, key, &bucket);
    if (idx >= 0) {
        if (op == BPF_NOEXIST) {
            map_unlock(h);
            return -BPF_ERR_EEXIST;
        }
        value_write(h, slot_val_ptr(v, (uint32_t)idx), (const uint8_t *)val, !prog_side);
        lru_touch(h, s, (uint32_t)idx);
        map_unlock(h);
        return 0;
    }
    if (op == BPF_EXIST) {
        map_unlock(h);
        return -BPF_ERR_ENOENT;
    }
    int32_t new_idx = slot_alloc_free(h, s);
    if (new_idx < 0 && h->is_lru) {
        int32_t victim = h->lru_head;
        if (victim >= 0) {
            hash_remove_idx(v, (uint32_t)victim, 0, 0);
            new_idx = slot_alloc_free(h, s);
        }
    }
    if (new_idx < 0) {
        map_unlock(h);
        return -BPF_ERR_E2BIG;
    }
    memcpy(slot_key_ptr(v, (uint32_t)new_idx), key, h->key_size);
    value_write(h, slot_val_ptr(v, (uint32_t)new_idx), (const uint8_t *)val, !prog_side);
    s[new_idx].hash = hash;
    s[new_idx].next_hash = buckets(v)[bucket];
    buckets(v)[bucket] = new_idx;
    if (h->is_lru)
        lru_push_tail(h, s, (uint32_t)new_idx);
    h->count++;
    map_unlock(h);
    return 0;
}

int bpf_map_update(bpf_map_view *v, const void *key, const void *val, uint64_t flags) {
    if (!v)
        return -BPF_ERR_EINVAL;
    bpf_map_hdr *h = mh(v);
    if (h->frozen)
        return -BPF_ERR_EPERM;
    if (h->map_type == BPF_MAP_TYPE_RINGBUF)
        return -BPF_ERR_EOPNOTSUPP;
    if (type_is_qs(h->map_type))
        return bpf_map_push_elem(v, val, flags);
    if (type_is_array(h->map_type)) {
        if (!key || !val)
            return -BPF_ERR_EINVAL;
        if ((flags & ~(uint64_t)BPF_F_LOCK) > BPF_EXIST || (flags & BPF_F_LOCK))
            return -BPF_ERR_EINVAL;
        uint32_t index = 0;
        memcpy(&index, key, sizeof index);
        if (index >= h->max_entries)
            return -BPF_ERR_E2BIG;
        if (flags & BPF_NOEXIST)
            return -BPF_ERR_EEXIST;
        map_lock(h);
        value_write(h, slot_val_ptr(v, index), (const uint8_t *)val, 1);
        map_unlock(h);
        return 0;
    }
    return hash_update_common(v, key, val, flags, 0);
}

int bpf_map_update_prog(bpf_map_view *v, const void *key, const void *val, uint64_t flags) {
    if (!v)
        return -BPF_ERR_EINVAL;
    bpf_map_hdr *h = mh(v);
    if (h->frozen || (h->map_flags & BPF_F_RDONLY_PROG))
        return -BPF_ERR_EPERM;
    if (h->map_type == BPF_MAP_TYPE_RINGBUF)
        return -BPF_ERR_EOPNOTSUPP;
    if (type_is_qs(h->map_type))
        return bpf_map_push_elem(v, val, flags);
    if (type_is_array(h->map_type)) {
        if (!key || !val)
            return -BPF_ERR_EINVAL;
        if ((flags & ~(uint64_t)BPF_F_LOCK) > BPF_EXIST || (flags & BPF_F_LOCK))
            return -BPF_ERR_EINVAL;
        uint32_t index = 0;
        memcpy(&index, key, sizeof index);
        if (index >= h->max_entries)
            return -BPF_ERR_E2BIG;
        if (flags & BPF_NOEXIST)
            return -BPF_ERR_EEXIST;
        map_lock(h);
        memcpy(slot_val_ptr(v, index), val, h->value_size);
        map_unlock(h);
        return 0;
    }
    return hash_update_common(v, key, val, flags, 1);
}

int bpf_map_delete_prog(bpf_map_view *v, const void *key) {
    if (!v || !key)
        return -BPF_ERR_EINVAL;
    bpf_map_hdr *h = mh(v);
    if (h->frozen || (h->map_flags & BPF_F_RDONLY_PROG))
        return -BPF_ERR_EPERM;
    if (h->map_type == BPF_MAP_TYPE_RINGBUF)
        return -BPF_ERR_EOPNOTSUPP;
    if (type_is_qs(h->map_type) || type_is_array(h->map_type))
        return -BPF_ERR_EINVAL;
    map_lock(h);
    uint32_t bucket = 0;
    int32_t i = hash_find(v, key, &bucket);
    if (i < 0) {
        map_unlock(h);
        return -BPF_ERR_ENOENT;
    }
    hash_remove_idx(v, (uint32_t)i, 1, bucket);
    map_unlock(h);
    return 0;
}

int bpf_map_delete(bpf_map_view *v, const void *key, uint64_t flags) {
    if (!v || !key)
        return -BPF_ERR_EINVAL;
    bpf_map_hdr *h = mh(v);
    if (h->frozen)
        return -BPF_ERR_EPERM;
    if (h->map_type == BPF_MAP_TYPE_RINGBUF)
        return -BPF_ERR_EOPNOTSUPP;
    if (flags != 0)
        return -BPF_ERR_EINVAL;
    if (type_is_qs(h->map_type) || type_is_array(h->map_type))
        return -BPF_ERR_EINVAL;
    return bpf_map_delete_prog(v, key);
}

int bpf_map_lookup_and_delete(bpf_map_view *v, const void *key, void *val_out, uint64_t flags) {
    if (!v || !val_out)
        return -BPF_ERR_EINVAL;
    bpf_map_hdr *h = mh(v);
    if (h->frozen)
        return -BPF_ERR_EPERM;
    if (flags != 0)
        return -BPF_ERR_EINVAL;
    if (type_is_qs(h->map_type))
        return qs_get(v, val_out, 1);
    if (type_is_array(h->map_type) || h->map_type == BPF_MAP_TYPE_RINGBUF)
        return -BPF_ERR_EOPNOTSUPP;
    if (!key)
        return -BPF_ERR_EINVAL;
    map_lock(h);
    uint32_t bucket = 0;
    int32_t i = hash_find(v, key, &bucket);
    if (i < 0) {
        map_unlock(h);
        return -BPF_ERR_ENOENT;
    }
    value_read(h, (uint8_t *)val_out, slot_val_ptr(v, (uint32_t)i), 1);
    hash_remove_idx(v, (uint32_t)i, 1, bucket);
    map_unlock(h);
    return 0;
}

int bpf_map_get_next_key(bpf_map_view *v, const void *key, void *next_key) {
    if (!v || !next_key)
        return -BPF_ERR_EINVAL;
    bpf_map_hdr *h = mh(v);
    if (h->map_type == BPF_MAP_TYPE_RINGBUF)
        return -BPF_ERR_EOPNOTSUPP;
    if (type_is_qs(h->map_type))
        return -BPF_ERR_EINVAL;
    if (type_is_array(h->map_type)) {
        uint32_t index = UINT32_MAX;
        if (key)
            memcpy(&index, key, sizeof index);
        if (index >= h->max_entries) {
            uint32_t first = 0;
            memcpy(next_key, &first, sizeof first);
            return 0;
        }
        if (index == h->max_entries - 1)
            return -BPF_ERR_ENOENT;
        uint32_t next = index + 1U;
        memcpy(next_key, &next, sizeof next);
        return 0;
    }
    map_lock(h);
    if (!key) {
        int32_t *b = buckets(v);
        for (uint32_t i = 0; i < h->n_buckets; ++i) {
            if (b[i] >= 0) {
                memcpy(next_key, slot_key_ptr(v, (uint32_t)b[i]), h->key_size);
                map_unlock(h);
                return 0;
            }
        }
        map_unlock(h);
        return -BPF_ERR_ENOENT;
    }
    uint32_t bucket = 0;
    int32_t i = hash_find(v, key, &bucket);
    if (i < 0) {
        map_unlock(h);
        return -BPF_ERR_ENOENT;
    }
    int32_t next_idx = slots(v)[i].next_hash;
    if (next_idx < 0) {
        int32_t *b = buckets(v);
        for (uint32_t j = bucket + 1; j < h->n_buckets && next_idx < 0; ++j)
            next_idx = b[j];
    }
    if (next_idx < 0) {
        map_unlock(h);
        return -BPF_ERR_ENOENT;
    }
    memcpy(next_key, slot_key_ptr(v, (uint32_t)next_idx), h->key_size);
    map_unlock(h);
    return 0;
}

int bpf_map_freeze(bpf_map_view *v) {
    if (!v)
        return -BPF_ERR_EINVAL;
    bpf_map_hdr *h = mh(v);
    map_lock(h);
    if (h->frozen) {
        map_unlock(h);
        return -BPF_ERR_EBUSY;
    }
    h->frozen = 1;
    map_unlock(h);
    return 0;
}

int bpf_map_batch_update(bpf_map_view *v, const uint8_t *keys, const uint8_t *values,
                         uint32_t max_count, uint64_t elem_flags, uint32_t *done_out) {
    if (!v || !done_out || (max_count && (!keys || !values)))
        return -BPF_ERR_EINVAL;
    *done_out = 0;
    if (!max_count)
        return 0;
    bpf_map_hdr *h = mh(v);
    uint32_t vs = bpf_map_syscall_value_bytes(v), ks = h->key_size;
    for (uint32_t done = 0; done < max_count; ++done) {
        int rc = bpf_map_update(v, keys + (uint64_t)done * ks,
                                values + (uint64_t)done * vs, elem_flags);
        if (rc) {
            *done_out = done;
            return rc;
        }
    }
    *done_out = max_count;
    return 0;
}

int bpf_map_batch_delete(bpf_map_view *v, const uint8_t *keys, uint32_t max_count, uint32_t *done_out) {
    if (!v || !done_out || (max_count && !keys))
        return -BPF_ERR_EINVAL;
    *done_out = 0;
    if (!max_count)
        return 0;
    uint32_t ks = mh(v)->key_size;
    for (uint32_t done = 0; done < max_count; ++done) {
        int rc = bpf_map_delete(v, keys + (uint64_t)done * ks, 0);
        if (rc) {
            *done_out = done;
            return rc;
        }
    }
    *done_out = max_count;
    return 0;
}

int bpf_map_batch_lookup(bpf_map_view *v, const uint8_t *in_batch_key, uint8_t *out_last_key,
                         uint8_t *keys_out, uint8_t *values_out, uint32_t max_count,
                         uint32_t *done_out, int delete_after_lookup) {
    if (!v || !done_out || (max_count && (!keys_out || !values_out)))
        return -BPF_ERR_EINVAL;
    *done_out = 0;
    if (!max_count)
        return 0;
    bpf_map_hdr *h = mh(v);
    uint32_t ks = h->key_size, vs = bpf_map_syscall_value_bytes(v);
    if (type_is_qs(h->map_type) || h->map_type == BPF_MAP_TYPE_RINGBUF)
        return -BPF_ERR_EOPNOTSUPP;
    if (delete_after_lookup && h->frozen)
        return -BPF_ERR_EPERM;

    map_lock(h);
    uint32_t cp = 0;
    int err = 0;
    uint8_t last[512];
    if (ks > sizeof last) {
        map_unlock(h);
        return -BPF_ERR_EINVAL;
    }
    if (type_is_array(h->map_type)) {
        uint32_t idx = 0;
        if (in_batch_key) {
            uint32_t start = 0;
            memcpy(&start, in_batch_key, sizeof start);
            idx = start + 1U;
        }
        for (; idx < h->max_entries && cp < max_count; ++idx) {
            if (values_out)
                value_read(h, values_out + (uint64_t)cp * vs, slot_val_ptr(v, idx), 1);
            memcpy(last, slot_key_ptr(v, idx), ks);
            if (keys_out)
                memcpy(keys_out + (uint64_t)cp * ks, slot_key_ptr(v, idx), ks);
            cp++;
        }
        if (cp < max_count)
            err = -BPF_ERR_ENOENT;
    } else {
        bpf_map_slot *s = slots(v);
        int32_t *b = buckets(v);
        uint32_t cur_b = 0, found_b = 0;
        int32_t idx = -1;
        int have_cursor = 0;
        if (in_batch_key) {
            int32_t found = hash_find(v, in_batch_key, &found_b);
            if (found >= 0) {
                idx = s[found].next_hash;
                have_cursor = 1;
            }
        }
        if (idx < 0) {
            uint32_t first_b = have_cursor ? found_b + 1 : 0;
            for (uint32_t j = first_b; j < h->n_buckets && idx < 0; ++j)
                idx = b[j];
        }
        if (idx >= 0)
            cur_b = s[idx].hash & (h->n_buckets - 1);

        while (idx >= 0 && cp < max_count) {
            int32_t next_idx = s[idx].next_hash;
            if (next_idx < 0) {
                for (uint32_t j = cur_b + 1; j < h->n_buckets && next_idx < 0; ++j)
                    next_idx = b[j];
            }
            if (values_out)
                value_read(h, values_out + (uint64_t)cp * vs, slot_val_ptr(v, (uint32_t)idx), 1);
            memcpy(last, slot_key_ptr(v, (uint32_t)idx), ks);
            if (keys_out)
                memcpy(keys_out + (uint64_t)cp * ks, slot_key_ptr(v, (uint32_t)idx), ks);
            if (delete_after_lookup)
                hash_remove_idx(v, (uint32_t)idx, 1, cur_b);
            else
                lru_touch(h, s, (uint32_t)idx);
            idx = next_idx;
            if (idx >= 0)
                cur_b = s[idx].hash & (h->n_buckets - 1);
            cp++;
        }
        if (cp < max_count && idx < 0)
            err = -BPF_ERR_ENOENT;
    }
    if (cp && out_last_key)
        memcpy(out_last_key, last, ks);
    *done_out = cp;
    map_unlock(h);
    return err;
}

static uint8_t *rb_hdr_at(bpf_map_view *v, uint64_t pos) {
    bpf_map_hdr *h = mh(v);
    uint32_t off = (uint32_t)(pos % h->ring_cap);
    return v->base + h->data_off + off;
}

uint32_t bpf_ringbuf_avail(const bpf_map_view *v) {
    const bpf_map_hdr *h = mhc(v);
    uint64_t used = h->rb_prod - h->rb_cons;
    return used > h->ring_cap ? h->ring_cap : (uint32_t)used;
}

void *bpf_ringbuf_reserve(bpf_map_view *v, uint32_t len) {
    if (!v)
        return NULL;
    bpf_map_hdr *h = mh(v);
    if (h->map_type != BPF_MAP_TYPE_RINGBUF || h->frozen || len > (1U << 29))
        return NULL;
    uint64_t need = align8_u64(8ULL + len);
    if (need > h->ring_cap)
        return NULL;
    map_lock(h);
    uint64_t used = h->rb_prod - h->rb_cons;
    if (used > h->ring_cap || used + need > h->ring_cap) {
        map_unlock(h);
        return NULL;
    }
    uint32_t off = (uint32_t)(h->rb_prod % h->ring_cap);
    uint64_t wrap_bytes = (off + need > h->ring_cap) ? (h->ring_cap - off) : 0ULL;
    if (used + need + wrap_bytes > h->ring_cap) {
        map_unlock(h);
        return NULL;
    }
    if (wrap_bytes) {
        uint32_t *wh = (uint32_t *)rb_hdr_at(v, h->rb_prod);
        wh[0] = BPF_RINGBUF_DISCARD_BIT | (uint32_t)(wrap_bytes - 8ULL);
        wh[1] = 0;
        h->rb_prod += wrap_bytes;
    }
    uint32_t *rh = (uint32_t *)rb_hdr_at(v, h->rb_prod);
    rh[0] = len | BPF_RINGBUF_BUSY_BIT;
    rh[1] = 0;
    void *payload = (uint8_t *)rh + 8;
    h->rb_prod += need;
    map_unlock(h);
    return payload;
}

int bpf_ringbuf_output(bpf_map_view *v, const void *data, uint32_t len) {
    if (!v || (len && !data))
        return -BPF_ERR_EINVAL;
    void *p = bpf_ringbuf_reserve(v, len);
    if (!p)
        return -BPF_ERR_E2BIG;
    if (len)
        memcpy(p, data, len);
    return bpf_ringbuf_submit_ptr(v, p, 0);
}

int bpf_ringbuf_submit_ptr(bpf_map_view *v, void *ptr, int discard) {
    if (!v || !ptr)
        return -BPF_ERR_EINVAL;
    bpf_map_hdr *h = mh(v);
    if (h->map_type != BPF_MAP_TYPE_RINGBUF)
        return -BPF_ERR_EINVAL;
    uint8_t *start = v->base + h->data_off, *end = start + h->ring_cap;
    if ((uint8_t *)ptr < start + 8 || (uint8_t *)ptr >= end)
        return -BPF_ERR_EINVAL;
    map_lock(h);
    uint32_t *rh = (uint32_t *)((uint8_t *)ptr - 8);
    if (!(rh[0] & BPF_RINGBUF_BUSY_BIT)) {
        map_unlock(h);
        return -BPF_ERR_EINVAL;
    }
    if (discard)
        rh[0] |= BPF_RINGBUF_DISCARD_BIT;
    rh[0] &= ~BPF_RINGBUF_BUSY_BIT;
    map_unlock(h);
    return 0;
}

uint32_t bpf_ringbuf_consume_next(bpf_map_view *v, void *out, uint32_t out_cap) {
    if (!v)
        return 0;
    bpf_map_hdr *h = mh(v);
    if (h->map_type != BPF_MAP_TYPE_RINGBUF)
        return 0;
    map_lock(h);
    uint32_t result = 0;
    while (h->rb_prod > h->rb_cons) {
        uint32_t *rh = (uint32_t *)rb_hdr_at(v, h->rb_cons);
        uint32_t flags_len = rh[0];
        if (flags_len & BPF_RINGBUF_BUSY_BIT)
            break;
        uint32_t len = flags_len & ~(BPF_RINGBUF_BUSY_BIT | BPF_RINGBUF_DISCARD_BIT);
        uint64_t stride = align8_u64(8ULL + len);
        if (!stride || stride > h->ring_cap) {
            h->rb_cons = h->rb_prod;
            break;
        }
        if ((flags_len & BPF_RINGBUF_DISCARD_BIT) || !len) {
            h->rb_cons += stride;
            continue;
        }
        if (out) {
            uint32_t copy = len < out_cap ? len : out_cap;
            memcpy(out, (uint8_t *)rh + 8, copy);
            result = len;
            h->rb_cons += stride;
            break;
        }
        h->rb_cons += stride;
        result = len;
        break;
    }
    map_unlock(h);
    return result;
}

// bpffs pin/directory namespace.
static int node_alloc(bpf_pin_ns *ns) {
    for (uint32_t i = 1; i < BPF_PIN_MAX_NODES; ++i) {
        if (!ns->nodes[i].used) {
            memset(&ns->nodes[i], 0, sizeof ns->nodes[i]);
            ns->nodes[i].used = 1;
            ns->nodes[i].first_child = -1;
            ns->nodes[i].next_sibling = -1;
            ns->nodes[i].parent = -1;
            ns->count++;
            return (int)i;
        }
    }
    return -BPF_ERR_ENOSPC;
}

int bpf_pin_ns_init(bpf_pin_ns *ns, unsigned root_mode) {
    if (!ns)
        return -BPF_ERR_EINVAL;
    memset(ns, 0, sizeof *ns);
    bpf_pin_node *r = &ns->nodes[0];
    r->used = 1;
    r->is_dir = 1;
    r->parent = -1;
    r->first_child = -1;
    r->next_sibling = -1;
    r->mode = BPF_PIN_MODE_DIR_BASE | BPF_PIN_S_ISVTX | (root_mode & 07777U);
    if (!(r->mode & 0777U))
        r->mode |= 0755U;
    r->nlink = 2;
    r->ino = 1;
    ns->next_ino = 2;
    ns->count = 1;
    return 0;
}

static int path_parts(const char *in, char parts[][BPF_PIN_NAME_MAX], int max_parts, char *norm, size_t norm_sz) {
    if (!in || in[0] != '/')
        return -BPF_ERR_EINVAL;
    int n = 0;
    size_t w = 0;
    norm[w++] = '/';
    norm[w] = 0;
    const char *p = in + 1;
    while (*p) {
        while (*p == '/')
            ++p;
        if (!*p)
            break;
        size_t len = 0;
        while (p[len] && p[len] != '/')
            len++;
        if (len >= BPF_PIN_NAME_MAX)
            return -BPF_ERR_ENAMETOOLONG;
        if (len == 2 && p[0] == '.' && p[1] == '.') {
            if (n > 0)
                --n;
        } else if (!(len == 1 && p[0] == '.')) {
            if (n >= max_parts)
                return -BPF_ERR_ENAMETOOLONG;
            memcpy(parts[n], p, len);
            parts[n][len] = 0;
            ++n;
            if (w > 1) {
                if (w + 1 >= norm_sz)
                    return -BPF_ERR_ENAMETOOLONG;
                norm[w++] = '/';
            }
            if (w + len >= norm_sz)
                return -BPF_ERR_ENAMETOOLONG;
            memcpy(norm + w, p, len);
            w += len;
            norm[w] = 0;
        }
        p += len;
    }
    return n;
}

int bpf_pin_path_normalize(const char *in, char *out, size_t outsz) {
    if (!in || !out || !outsz)
        return -BPF_ERR_EINVAL;
    char parts[64][BPF_PIN_NAME_MAX], norm[1024];
    int n = path_parts(in, parts, 64, norm, sizeof norm);
    if (n < 0)
        return n;
    if (strlen(norm) + 1 > outsz)
        return -BPF_ERR_ENAMETOOLONG;
    strcpy(out, norm);
    return 0;
}

static int child_find(const bpf_pin_ns *ns, int dir_idx, const char *name) {
    if (dir_idx < 0 || dir_idx >= (int)BPF_PIN_MAX_NODES || !ns->nodes[dir_idx].used)
        return -BPF_ERR_ENOENT;
    int idx = ns->nodes[dir_idx].first_child;
    while (idx >= 0) {
        if (ns->nodes[idx].used && !strcmp(ns->nodes[idx].name, name))
            return idx;
        idx = ns->nodes[idx].next_sibling;
    }
    return -BPF_ERR_ENOENT;
}

static int walk_dir(const bpf_pin_ns *ns, char parts[][BPF_PIN_NAME_MAX], int count) {
    int cur = 0;
    for (int i = 0; i < count; ++i) {
        if (!ns->nodes[cur].is_dir)
            return -BPF_ERR_ENOTDIR;
        int next = child_find(ns, cur, parts[i]);
        if (next < 0)
            return next;
        cur = next;
    }
    if (!ns->nodes[cur].is_dir)
        return -BPF_ERR_ENOTDIR;
    return cur;
}

static void link_child(bpf_pin_ns *ns, int parent_idx, int child_idx) {
    bpf_pin_node *p = &ns->nodes[parent_idx], *c = &ns->nodes[child_idx];
    c->parent = parent_idx;
    c->next_sibling = -1;
    if (p->first_child < 0) {
        p->first_child = child_idx;
    } else {
        int last = p->first_child;
        while (ns->nodes[last].next_sibling >= 0)
            last = ns->nodes[last].next_sibling;
        ns->nodes[last].next_sibling = child_idx;
    }
    if (p->is_dir)
        p->nlink++;
}

static int unlink_from_parent(bpf_pin_ns *ns, int idx) {
    bpf_pin_node *c = &ns->nodes[idx];
    int pidx = c->parent;
    if (pidx < 0)
        return -BPF_ERR_EINVAL;
    bpf_pin_node *p = &ns->nodes[pidx];
    int *link = &p->first_child;
    while (*link >= 0 && *link != idx)
        link = &ns->nodes[*link].next_sibling;
    if (*link != idx)
        return -BPF_ERR_ENOENT;
    *link = c->next_sibling;
    if (p->nlink > 2 && c->is_dir)
        p->nlink--;
    c->used = 0;
    c->first_child = -1;
    ns->count--;
    return 0;
}

int bpf_pin_stat(const bpf_pin_ns *ns, const char *path, bpf_pin_node *out, int *node_index_out) {
    if (!ns || !path)
        return -BPF_ERR_EINVAL;
    char parts[64][BPF_PIN_NAME_MAX], norm[1024];
    int n = path_parts(path, parts, 64, norm, sizeof norm);
    if (n < 0)
        return n;
    int idx = 0;
    for (int i = 0; i < n; ++i) {
        if (!ns->nodes[idx].is_dir)
            return -BPF_ERR_ENOTDIR;
        idx = child_find(ns, idx, parts[i]);
        if (idx < 0)
            return idx;
    }
    if (out)
        *out = ns->nodes[idx];
    if (node_index_out)
        *node_index_out = idx;
    return 0;
}

int bpf_pin_mkdir(bpf_pin_ns *ns, const char *path, unsigned mode) {
    if (!ns || !path)
        return -BPF_ERR_EINVAL;
    char parts[64][BPF_PIN_NAME_MAX], norm[1024];
    int n = path_parts(path, parts, 64, norm, sizeof norm);
    if (n < 0)
        return n;
    if (n == 0)
        return -BPF_ERR_EEXIST;
    int pidx = walk_dir(ns, parts, n - 1);
    if (pidx < 0)
        return pidx;
    if (child_find(ns, pidx, parts[n - 1]) >= 0)
        return -BPF_ERR_EEXIST;
    int cidx = node_alloc(ns);
    if (cidx < 0)
        return cidx;
    bpf_pin_node *c = &ns->nodes[cidx];
    c->is_dir = 1;
    c->mode = BPF_PIN_MODE_DIR_BASE | BPF_PIN_S_ISVTX | (mode & 07777U);
    c->nlink = 2;
    c->ino = ns->next_ino++;
    strcpy(c->name, parts[n - 1]);
    link_child(ns, pidx, cidx);
    return 0;
}

int bpf_pin_create(bpf_pin_ns *ns, const char *path, uint32_t obj_kind, uint64_t obj_id,
                   unsigned mode, bpf_pin_node *out) {
    if (!ns || !path || (obj_kind != BPF_OBJ_KIND_MAP && obj_kind != BPF_OBJ_KIND_PROG))
        return -BPF_ERR_EINVAL;
    char parts[64][BPF_PIN_NAME_MAX], norm[1024];
    int n = path_parts(path, parts, 64, norm, sizeof norm);
    if (n < 0)
        return n;
    if (n == 0)
        return -BPF_ERR_EEXIST;
    int cur = 0;
    for (int i = 0; i < n - 1; ++i) {
        if (!ns->nodes[cur].is_dir)
            return -BPF_ERR_ENOTDIR;
        int next = child_find(ns, cur, parts[i]);
        if (next < 0) {
            next = node_alloc(ns);
            if (next < 0)
                return next;
            bpf_pin_node *d = &ns->nodes[next];
            d->is_dir = 1;
            d->mode = BPF_PIN_MODE_DIR_BASE | BPF_PIN_S_ISVTX | 0755U;
            d->nlink = 2;
            d->ino = ns->next_ino++;
            strcpy(d->name, parts[i]);
            link_child(ns, cur, next);
        } else if (!ns->nodes[next].is_dir) {
            return -BPF_ERR_ENOTDIR;
        }
        cur = next;
    }
    if (child_find(ns, cur, parts[n - 1]) >= 0)
        return -BPF_ERR_EEXIST;
    int cidx = node_alloc(ns);
    if (cidx < 0)
        return cidx;
    bpf_pin_node *c = &ns->nodes[cidx];
    c->is_dir = 0;
    c->mode = BPF_PIN_MODE_FILE_BASE | (mode ? (mode & 0777U) : 0600U);
    if (!(c->mode & 0777U))
        c->mode |= 0600U;
    c->nlink = 1;
    c->ino = ns->next_ino++;
    c->obj_kind = obj_kind;
    c->obj_id = obj_id;
    strcpy(c->name, parts[n - 1]);
    link_child(ns, cur, cidx);
    if (out)
        *out = *c;
    return 0;
}

int bpf_pin_unlink(bpf_pin_ns *ns, const char *path, int is_rmdir, bpf_pin_node *removed_out) {
    if (!ns || !path)
        return -BPF_ERR_EINVAL;
    int idx = -1;
    int rc = bpf_pin_stat(ns, path, NULL, &idx);
    if (rc)
        return rc;
    if (idx == 0)
        return -BPF_ERR_EBUSY;
    bpf_pin_node *c = &ns->nodes[idx];
    if (is_rmdir) {
        if (!c->is_dir)
            return -BPF_ERR_ENOTDIR;
        if (c->first_child >= 0)
            return -BPF_ERR_ENOTEMPTY;
    } else if (c->is_dir) {
        return -BPF_ERR_EISDIR;
    }
    if (removed_out)
        *removed_out = *c;
    return unlink_from_parent(ns, idx);
}

int bpf_pin_list(const bpf_pin_ns *ns, const char *path, uint32_t ordinal_start,
                 bpf_pin_dirent *entries, uint32_t max_entries, uint32_t *out_count,
                 uint32_t *total_children_out) {
    if (!ns || !path || !out_count || (max_entries && !entries))
        return -BPF_ERR_EINVAL;
    int idx = -1;
    int rc = bpf_pin_stat(ns, path, NULL, &idx);
    if (rc)
        return rc;
    if (!ns->nodes[idx].is_dir)
        return -BPF_ERR_ENOTDIR;
    uint32_t ord = 0, written = 0, total = 0;
    int c = ns->nodes[idx].first_child;
    while (c >= 0) {
        const bpf_pin_node *n = &ns->nodes[c];
        if (n->used) {
            total++;
            if (ord >= ordinal_start && written < max_entries) {
                bpf_pin_dirent *e = &entries[written++];
                strcpy(e->name, n->name);
                e->ino = n->ino;
                e->obj_id = n->obj_id;
                e->mode = n->mode;
                e->is_dir = n->is_dir;
                e->obj_kind = n->obj_kind;
            }
            ord++;
        }
        c = n->next_sibling;
    }
    *out_count = written;
    if (total_children_out)
        *total_children_out = total;
    return 0;
}

static int range_nonzero(const uint8_t *p, size_t from, size_t to) {
    for (size_t i = from; i < to; ++i)
        if (p[i])
            return 1;
    return 0;
}

int bpf_check_attr_unused(const uint8_t *a, unsigned cmd) {
    if (!a)
        return -BPF_ERR_EINVAL;
    size_t end = BPF_ATTR_SIZE;
    switch (cmd) {
    case BPF_MAP_CREATE:
        end = offsetof(bpf_attr_t, map_create.map_extra) + 8;
        break;
    case BPF_MAP_LOOKUP_ELEM:
    case BPF_MAP_UPDATE_ELEM:
    case BPF_MAP_LOOKUP_AND_DELETE_ELEM:
        end = offsetof(bpf_attr_t, elem.flags) + 8;
        break;
    case BPF_MAP_DELETE_ELEM:
        end = offsetof(bpf_attr_t, elem.key) + 8;
        break;
    case BPF_MAP_GET_NEXT_KEY:
        end = offsetof(bpf_attr_t, elem.next_key) + 8;
        break;
    case BPF_PROG_LOAD:
        end = offsetof(bpf_attr_t, prog_load.log_true_size) + 4;
        break;
    case BPF_OBJ_PIN:
    case BPF_OBJ_GET:
        end = offsetof(bpf_attr_t, obj.path_fd) + 4;
        break;
    case BPF_PROG_TEST_RUN:
        end = offsetof(bpf_attr_t, test.batch_size) + 4;
        break;
    case BPF_PROG_GET_NEXT_ID:
    case BPF_MAP_GET_NEXT_ID:
    case BPF_BTF_GET_NEXT_ID:
        end = offsetof(bpf_attr_t, id.next_id) + 4;
        break;
    case BPF_PROG_GET_FD_BY_ID:
    case BPF_MAP_GET_FD_BY_ID:
        end = offsetof(bpf_attr_t, id.open_flags) + 4;
        break;
    case BPF_OBJ_GET_INFO_BY_FD:
        end = offsetof(bpf_attr_t, info.info) + 8;
        break;
    case BPF_MAP_FREEZE:
        end = offsetof(bpf_attr_t, elem.map_fd) + 4;
        break;
    case BPF_MAP_LOOKUP_BATCH:
    case BPF_MAP_LOOKUP_AND_DELETE_BATCH:
    case BPF_MAP_UPDATE_BATCH:
    case BPF_MAP_DELETE_BATCH:
        end = offsetof(bpf_attr_t, batch.flags) + 8;
        break;
    default:
        return 0;
    }
    return range_nonzero(a, end, BPF_ATTR_SIZE) ? -BPF_ERR_EINVAL : 0;
}

void bpf_prog_tag_bytes(const bpf_insn_t *insns, uint32_t insn_cnt, uint8_t tag[8]) {
    uint64_t h1 = 0xcbf29ce484222325ULL, h2 = 0x9e3779b97f4a7c15ULL;
    const uint8_t *p = (const uint8_t *)insns;
    size_t bytes = (size_t)insn_cnt * 8U;
    for (size_t i = 0; i < bytes; ++i) {
        h1 = (h1 ^ p[i]) * 0x100000001b3ULL;
        h2 ^= (uint64_t)(p[i] + i) << ((i % 7) * 9);
        h2 *= 0xff51afd7ed558ccdULL;
    }
    memcpy(tag, &h1, 4);
    memcpy(tag + 4, &h2, 4);
}

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int helper_supported(int32_t imm) {
    switch (imm) {
    case BPF_FUNC_map_lookup_elem:
    case BPF_FUNC_map_update_elem:
    case BPF_FUNC_map_delete_elem:
    case BPF_FUNC_ktime_get_ns:
    case BPF_FUNC_get_prandom_u32:
    case BPF_FUNC_get_smp_processor_id:
    case BPF_FUNC_get_current_pid_tgid:
    case BPF_FUNC_get_current_uid_gid:
    case BPF_FUNC_get_current_comm:
    case BPF_FUNC_map_push_elem:
    case BPF_FUNC_map_pop_elem:
    case BPF_FUNC_map_peek_elem:
    case BPF_FUNC_ringbuf_output:
    case BPF_FUNC_ringbuf_reserve:
    case BPF_FUNC_ringbuf_submit:
    case BPF_FUNC_ringbuf_discard:
    case BPF_FUNC_ringbuf_query:
        return 1;
    default:
        return 0;
    }
}

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
} vlog_ctx;

static void vlogf(vlog_ctx *v, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char tmp[256];
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n <= 0)
        return;
    size_t total = (size_t)n;
    size_t start = v->len;
    size_t to_copy = total;
    if (!v->buf || start >= v->cap)
        to_copy = 0;
    else if (v->cap - start <= to_copy)
        to_copy = v->cap - start - 1;
    if (v->buf && to_copy) {
        memcpy(v->buf + start, tmp, to_copy);
        v->buf[start + to_copy] = 0;
    }
    v->len += total;
    if (v->buf && v->cap) {
        size_t nul = v->len < v->cap ? v->len : v->cap - 1;
        v->buf[nul] = 0;
    }
}

int bpf_prog_verify(const bpf_insn_t *src, uint32_t insn_cnt, uint32_t prog_type,
                    uint32_t prog_flags, void *map_ctx, bpf_map_fd_resolve_fn map_fd_cb,
                    bpf_insn_t *dst_out, uint32_t *map_ids_out, uint32_t *map_cnt_out,
                    char *log_buf, size_t log_cap, size_t *log_len_out) {
    vlog_ctx log = {log_buf, log_cap, 0};
    if (log_buf && log_cap)
        log_buf[0] = 0;
    int rc = 0;
    uint8_t *is_second = NULL, *seen = NULL;
    int32_t *queue = NULL;
    if (!src || !dst_out || !map_ids_out || !map_cnt_out)
        return -BPF_ERR_EINVAL;
    *map_cnt_out = 0;
    if (!prog_type || prog_type > 31)
        return -BPF_ERR_EINVAL;
    if (!insn_cnt)
        return -BPF_ERR_EINVAL;
    if (insn_cnt > BPF_PROG_MAX_INSNS)
        return -BPF_ERR_E2BIG;
    if (prog_flags & ~0xffU)
        return -BPF_ERR_EINVAL;

    is_second = (uint8_t *)calloc(insn_cnt, 1);
    seen = (uint8_t *)calloc(insn_cnt, 1);
    queue = (int32_t *)calloc(insn_cnt, sizeof(int32_t));
    if (!is_second || !seen || !queue) {
        rc = -BPF_ERR_ENOMEM;
        goto out;
    }
    memcpy(dst_out, src, (size_t)insn_cnt * sizeof(bpf_insn_t));

    for (uint32_t i = 0; i < insn_cnt; ++i) {
        if (is_second[i])
            continue;
        bpf_insn_t in = src[i];
        unsigned code = in.code, cls = code & 7U, dst = BPF_INSN_DST(in), s = BPF_INSN_SRC(in);
        unsigned mode = code & 0xe0U, sz = code & 0x18U, op = code & 0xf0U;
        if (code == (BPF_LD | BPF_DW | BPF_IMM)) {
            if (dst > 9) {
                vlogf(&log, "insn %u: LDDW writes invalid reg r%u\n", i, dst);
                rc = -BPF_ERR_EACCES;
                goto out;
            }
            if (i + 1 >= insn_cnt || src[i + 1].code != 0) {
                vlogf(&log, "insn %u: malformed LDDW pair\n", i);
                rc = -BPF_ERR_EACCES;
                goto out;
            }
            is_second[i + 1] = 1;
            if (s == 0)
                continue;
            if (s == BPF_PSEUDO_MAP_FD || s == BPF_PSEUDO_MAP_VALUE) {
                if (!map_fd_cb) {
                    rc = -BPF_ERR_EINVAL;
                    goto out;
                }
                uint32_t map_id = 0, mt = 0, ks = 0, vs = 0;
                int mrc = map_fd_cb(map_ctx, (uint32_t)in.imm, &map_id, &mt, &ks, &vs);
                if (mrc) {
                    vlogf(&log, "insn %u: invalid map fd %d (rc=%d)\n", i, in.imm, mrc);
                    rc = mrc > 0 ? -BPF_ERR_EINVAL : mrc;
                    goto out;
                }
                if (s == BPF_PSEUDO_MAP_VALUE &&
                    (mt != BPF_MAP_TYPE_ARRAY || src[i + 1].imm < 0 || (uint32_t)src[i + 1].imm >= vs)) {
                    vlogf(&log, "insn %u: invalid map value direct ref\n", i);
                    rc = -BPF_ERR_EINVAL;
                    goto out;
                }
                uint32_t idx = 0;
                for (; idx < *map_cnt_out; ++idx)
                    if (map_ids_out[idx] == map_id)
                        break;
                if (idx == *map_cnt_out) {
                    if (idx >= BPF_PROG_MAX_MAPS) {
                        vlogf(&log, "too many referenced maps\n");
                        rc = -BPF_ERR_E2BIG;
                        goto out;
                    }
                    map_ids_out[idx] = map_id;
                    ++*map_cnt_out;
                }
                uint32_t tag = s == BPF_PSEUDO_MAP_FD ? BPF_INSN_MAP_REF : BPF_INSN_MAP_VALUE_PTR;
                dst_out[i] = BPF_INSN(code, dst, tag, in.off, (int32_t)idx);
                dst_out[i + 1] = s == BPF_PSEUDO_MAP_FD
                                     ? BPF_INSN(0, 0, 0, 0, 0)
                                     : BPF_INSN(0, 0, 0, 0, src[i + 1].imm);
                continue;
            }
            vlogf(&log, "insn %u: unsupported LDDW src %u\n", i, s);
            rc = -BPF_ERR_EOPNOTSUPP;
            goto out;
        }
        switch (cls) {
        case BPF_ALU64:
        case BPF_ALU:
            if (dst > 10 || ((code & BPF_X) != 0 && s > 10) || dst == 10) {
                vlogf(&log, "insn %u: ALU register out of bounds\n", i);
                rc = -BPF_ERR_EACCES;
                goto out;
            }
            if (op == BPF_END) {
                if (code != (BPF_ALU | BPF_END | BPF_TO_BE) && code != (BPF_ALU | BPF_END | BPF_TO_LE)) {
                    rc = -BPF_ERR_EINVAL;
                    goto out;
                }
                if (in.imm != 16 && in.imm != 32 && in.imm != 64) {
                    vlogf(&log, "insn %u: bad END size %d\n", i, in.imm);
                    rc = -BPF_ERR_EINVAL;
                    goto out;
                }
            } else if (op != BPF_ADD && op != BPF_SUB && op != BPF_MUL && op != BPF_DIV &&
                       op != BPF_OR && op != BPF_AND && op != BPF_LSH && op != BPF_RSH &&
                       op != BPF_NEG && op != BPF_MOD && op != BPF_XOR && op != BPF_MOV &&
                       op != BPF_ARSH) {
                vlogf(&log, "insn %u: unknown ALU op %x\n", i, code);
                rc = -BPF_ERR_EINVAL;
                goto out;
            }
            break;
        case BPF_LDX:
            if (dst > 9 || s > 10 || mode != BPF_MEM) {
                vlogf(&log, "insn %u: bad LDX mode/reg\n", i);
                rc = -BPF_ERR_EINVAL;
                goto out;
            }
            break;
        case BPF_ST:
        case BPF_STX:
            if (dst > 10 || (cls == BPF_STX && s > 10)) {
                rc = -BPF_ERR_EACCES;
                goto out;
            }
            if (mode != BPF_MEM && !(cls == BPF_STX && mode == BPF_XADD &&
                                     (sz == BPF_W || sz == BPF_DW))) {
                vlogf(&log, "insn %u: unsupported ST/STX mode %x\n", i, code);
                rc = -BPF_ERR_EINVAL;
                goto out;
            }
            break;
        case BPF_LD:
            if (mode != BPF_ABS && mode != BPF_IND) {
                rc = -BPF_ERR_EINVAL;
                goto out;
            }
            break;
        case BPF_JMP:
        case BPF_JMP32: {
            if (op == BPF_EXIT) {
                if (code != (BPF_JMP | BPF_EXIT)) {
                    rc = -BPF_ERR_EINVAL;
                    goto out;
                }
                break;
            }
            if (op == BPF_CALL) {
                if (s == BPF_PSEUDO_CALL) {
                    int64_t target = (int64_t)i + 1 + in.off;
                    if (target < 0 || target >= (int64_t)insn_cnt) {
                        vlogf(&log, "insn %u: subprog call target out of range\n", i);
                        rc = -BPF_ERR_EACCES;
                        goto out;
                    }
                } else if (s == 0) {
                    if (!helper_supported(in.imm)) {
                        vlogf(&log, "insn %u: unsupported helper id %d\n", i, in.imm);
                        rc = -BPF_ERR_EINVAL;
                        goto out;
                    }
                } else {
                    vlogf(&log, "insn %u: bad CALL src_reg %u\n", i, s);
                    rc = -BPF_ERR_EACCES;
                    goto out;
                }
                break;
            }
            if (op == BPF_JA) {
                int64_t target = (int64_t)i + 1 + in.off;
                if (target < 0 || target >= (int64_t)insn_cnt) {
                    vlogf(&log, "insn %u: JA target %lld out of bounds\n", i, (long long)target);
                    rc = -BPF_ERR_EACCES;
                    goto out;
                }
                break;
            }
            if (op != BPF_JEQ && op != BPF_JGT && op != BPF_JGE && op != BPF_JSET &&
                op != BPF_JNE && op != BPF_JSGT && op != BPF_JSGE && op != BPF_JLT &&
                op != BPF_JLE && op != BPF_JSLT && op != BPF_JSLE) {
                vlogf(&log, "insn %u: unknown JMP op %x\n", i, code);
                rc = -BPF_ERR_EINVAL;
                goto out;
            }
            if (dst > 10 || (((code & BPF_X) != 0) && s > 10)) {
                rc = -BPF_ERR_EACCES;
                goto out;
            }
            int64_t target = (int64_t)i + 1 + in.off;
            if (target < 0 || target >= (int64_t)insn_cnt) {
                vlogf(&log, "insn %u: jump target %lld out of bounds\n", i, (long long)target);
                rc = -BPF_ERR_EACCES;
                goto out;
            }
            break;
        }
        default:
            vlogf(&log, "insn %u: unsupported class %u\n", i, cls);
            rc = -BPF_ERR_EINVAL;
            goto out;
        }
    }

    for (uint32_t i = 0; i < insn_cnt; ++i) {
        unsigned code = dst_out[i].code, cls = code & 7U, op = code & 0xf0U;
        if (cls != BPF_JMP && cls != BPF_JMP32)
            continue;
        if (op == BPF_CALL && (dst_out[i].dst_src >> 4) != BPF_PSEUDO_CALL)
            continue;
        if (op != BPF_JA && op != BPF_CALL && op != BPF_JEQ && op != BPF_JGT &&
            op != BPF_JGE && op != BPF_JSET && op != BPF_JNE && op != BPF_JSGT &&
            op != BPF_JSGE && op != BPF_JLT && op != BPF_JLE && op != BPF_JSLT &&
            op != BPF_JSLE)
            continue;
        int64_t t = (int64_t)i + 1 + dst_out[i].off;
        if (t >= 0 && t < (int64_t)insn_cnt && is_second[t]) {
            vlogf(&log, "insn %u: jump into LDDW tail\n", i);
            rc = -BPF_ERR_EACCES;
            goto out;
        }
    }

    {
        uint32_t qh = 0, qt = 0, reached_exits = 0;
        queue[qt++] = 0;
        seen[0] = 1;
        while (qh < qt) {
            uint32_t pc = (uint32_t)queue[qh++];
            const bpf_insn_t *ip = &dst_out[pc];
            unsigned cls = ip->code & 7U, op = ip->code & 0xf0U;
            if (cls == BPF_JMP && op == BPF_EXIT) {
                reached_exits++;
                continue;
            }
            uint32_t succ[2] = {0, 0};
            int ns = 0;
            if (cls == BPF_JMP || cls == BPF_JMP32) {
                if (op == BPF_JA) {
                    succ[ns++] = (uint32_t)((int64_t)pc + 1 + ip->off);
                } else {
                    succ[ns++] = pc + 1;
                    if (op != BPF_CALL)
                        succ[ns++] = (uint32_t)((int64_t)pc + 1 + ip->off);
                }
            } else if (ip->code == (BPF_LD | BPF_DW | BPF_IMM)) {
                succ[ns++] = pc + 2;
            } else {
                succ[ns++] = pc + 1;
            }
            for (int k = 0; k < ns; ++k) {
                uint32_t n = succ[k];
                if (n >= insn_cnt || is_second[n]) {
                    vlogf(&log, "control flow falls off program end from insn %u\n", pc);
                    rc = -BPF_ERR_EACCES;
                    goto out;
                }
                if (!seen[n]) {
                    seen[n] = 1;
                    queue[qt++] = n;
                }
            }
        }
        if (!reached_exits) {
            vlogf(&log, "program has no reachable EXIT\n");
            rc = -BPF_ERR_EACCES;
            goto out;
        }
    }
    vlogf(&log, "bpf verifier: ok (%u insns)\n", insn_cnt);
    rc = 0;
out:
    if (log_len_out)
        *log_len_out = log.len ? log.len + 1 : 0;
    free(is_second);
    free(seen);
    free(queue);
    return rc;
}

#define VM_RT_SCALAR 0U
#define VM_RT_MAP_REF 1U
#define VM_RT_PTR 2U
#define VM_RT_RING 3U
#define VM_MAX_REGIONS 256U

typedef struct {
    uint64_t base, size;
    uint32_t map_idx;
    uint8_t active, writable, is_ring;
} vm_region;

typedef struct {
    uint64_t ret_pc;
    uint64_t saved_r[5];
    uint8_t saved_rt[5];
} vm_frame;

typedef struct {
    uint64_t r[11];
    uint8_t rt[11];
    uint64_t stack_words[64];
    bpf_map_view maps[BPF_PROG_MAX_MAPS];
    uint32_t map_ks[BPF_PROG_MAX_MAPS], map_vs[BPF_PROG_MAX_MAPS];
    uint32_t map_mf[BPF_PROG_MAX_MAPS], map_cnt;
    vm_region regions[VM_MAX_REGIONS];
    uint32_t region_cursor;
    vm_frame frames[BPF_PROG_MAX_CALL_DEPTH];
    uint32_t depth;
    uint64_t pkt_base, pkt_size, ctx_base, ctx_size;
    uint64_t rng, steps_left;
    uint32_t cpu_index;
    bpf_exec_env env;
} bpf_vm;

static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state ? *state : 0x2545f4914f6cdd1dULL;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static int span_contains(uint64_t addr, uint64_t n, uint64_t base, uint64_t size) {
    if (addr < base || size > UINT64_MAX - base)
        return 0;
    uint64_t off = addr - base;
    return n <= size && off <= size - n;
}

static int vm_mem_ok(bpf_vm *vm, uint64_t addr, uint64_t n, int write) {
    uint64_t sb = (uint64_t)(uintptr_t)vm->stack_words;
    if (span_contains(addr, n, sb, sizeof vm->stack_words))
        return 1;
    if (span_contains(addr, n, vm->ctx_base, vm->ctx_size))
        return 1;
    if (span_contains(addr, n, vm->pkt_base, vm->pkt_size))
        return 1;
    for (uint32_t i = 0; i < VM_MAX_REGIONS; ++i) {
        const vm_region *r = &vm->regions[i];
        if (r->active && span_contains(addr, n, r->base, r->size))
            return write && !r->writable ? 0 : 1;
    }
    return 0;
}

static vm_region *vm_find_exact_region(bpf_vm *vm, uint64_t base, int want_ring) {
    for (uint32_t i = 0; i < VM_MAX_REGIONS; ++i) {
        vm_region *r = &vm->regions[i];
        if (r->active && r->base == base && (!want_ring || r->is_ring))
            return r;
    }
    return NULL;
}

static void vm_add_region(bpf_vm *vm, uint64_t base, uint64_t size, uint8_t writable,
                          uint8_t is_ring, uint32_t map_idx) {
    vm_region *r = vm_find_exact_region(vm, base, is_ring);
    if (!r) {
        r = &vm->regions[vm->region_cursor];
        vm->region_cursor = (vm->region_cursor + 1U) % VM_MAX_REGIONS;
    }
    r->base = base;
    r->size = size;
    r->map_idx = map_idx;
    r->active = 1;
    r->writable = writable;
    r->is_ring = is_ring;
}

static uint32_t code_size_bytes(unsigned code) {
    switch (code & 0x18U) {
    case BPF_DW: return 8;
    case BPF_H: return 2;
    case BPF_B: return 1;
    default: return 4;
    }
}

static uint64_t vm_call_helper(bpf_vm *vm, int32_t helper, int *abort_rc) {
    uint64_t a1 = vm->r[1], a2 = vm->r[2], a3 = vm->r[3], a4 = vm->r[4];
    *abort_rc = 0;
    switch (helper) {
    case BPF_FUNC_ktime_get_ns:
        return vm->env.ktime_ns ? vm->env.ktime_ns(vm->env.user_ctx) : monotonic_ns();
    case BPF_FUNC_get_prandom_u32:
        if (vm->env.prandom_u32)
            return vm->env.prandom_u32(vm->env.user_ctx);
        return (uint32_t)xorshift64(&vm->rng);
    case BPF_FUNC_get_smp_processor_id:
        return vm->cpu_index;
    case BPF_FUNC_get_current_pid_tgid:
        return vm->env.pid_tgid ? vm->env.pid_tgid(vm->env.user_ctx) : 0;
    case BPF_FUNC_get_current_uid_gid:
        return vm->env.uid_gid ? vm->env.uid_gid(vm->env.user_ctx) : 0;
    case BPF_FUNC_get_current_comm: {
        if (!vm_mem_ok(vm, a1, 16, 1)) {
            *abort_rc = -BPF_ERR_EFAULT;
            return 0;
        }
        char comm[16] = "bpf_prog";
        memcpy((void *)(uintptr_t)a1, comm, 16);
        return 0;
    }
    default:
        break;
    }

    if (helper == BPF_FUNC_ringbuf_submit || helper == BPF_FUNC_ringbuf_discard) {
        vm_region *reg = vm_find_exact_region(vm, a1, 1);
        if (!reg) {
            *abort_rc = -BPF_ERR_EINVAL;
            return 0;
        }
        uint32_t rmi = reg->map_idx;
        reg->active = 0;
        if (rmi >= vm->map_cnt)
            return (uint64_t)(int64_t)-BPF_ERR_EINVAL;
        return (uint64_t)(int64_t)bpf_ringbuf_submit_ptr(&vm->maps[rmi], (void *)(uintptr_t)a1,
                                                         helper == BPF_FUNC_ringbuf_discard ? 1 : 0);
    }

    if (vm->rt[1] != VM_RT_MAP_REF || a1 >= vm->map_cnt)
        return (uint64_t)(int64_t)-BPF_ERR_EINVAL;
    uint32_t mi = (uint32_t)a1;
    bpf_map_view *v = &vm->maps[mi];
    uint32_t ks = vm->map_ks[mi], vs = vm->map_vs[mi];

    switch (helper) {
    case BPF_FUNC_map_lookup_elem: {
        if (ks && !vm_mem_ok(vm, a2, ks, 0)) {
            *abort_rc = -BPF_ERR_EFAULT;
            return 0;
        }
        void *ptr = bpf_map_lookup_ptr(v, ks ? (const void *)(uintptr_t)a2 : NULL);
        if (!ptr)
            return 0;
        bpf_map_hdr *mh = (bpf_map_hdr *)v->base;
        uint8_t writable = !(mh->frozen || (mh->map_flags & BPF_F_RDONLY_PROG)) ? 1U : 0U;
        vm_add_region(vm, (uint64_t)(uintptr_t)ptr, vs, writable, 0, mi);
        return (uint64_t)(uintptr_t)ptr;
    }
    case BPF_FUNC_map_update_elem:
        if (ks && !vm_mem_ok(vm, a2, ks, 0)) {
            *abort_rc = -BPF_ERR_EFAULT;
            return 0;
        }
        if (vs && !vm_mem_ok(vm, a3, vs, 0)) {
            *abort_rc = -BPF_ERR_EFAULT;
            return 0;
        }
        return (uint64_t)(int64_t)bpf_map_update_prog(v, ks ? (const void *)(uintptr_t)a2 : NULL,
                                                      (const void *)(uintptr_t)a3, a4);
    case BPF_FUNC_map_delete_elem:
        if (ks && !vm_mem_ok(vm, a2, ks, 0)) {
            *abort_rc = -BPF_ERR_EFAULT;
            return 0;
        }
        return (uint64_t)(int64_t)bpf_map_delete_prog(v, ks ? (const void *)(uintptr_t)a2 : NULL);
    case BPF_FUNC_map_push_elem:
        if (vs && !vm_mem_ok(vm, a2, vs, 0)) {
            *abort_rc = -BPF_ERR_EFAULT;
            return 0;
        }
        return (uint64_t)(int64_t)bpf_map_push_elem(v, (const void *)(uintptr_t)a2, a3);
    case BPF_FUNC_map_pop_elem:
        if (vs && !vm_mem_ok(vm, a2, vs, 1)) {
            *abort_rc = -BPF_ERR_EFAULT;
            return 0;
        }
        return (uint64_t)(int64_t)bpf_map_pop_elem(v, (void *)(uintptr_t)a2);
    case BPF_FUNC_map_peek_elem:
        if (vs && !vm_mem_ok(vm, a2, vs, 1)) {
            *abort_rc = -BPF_ERR_EFAULT;
            return 0;
        }
        return (uint64_t)(int64_t)bpf_map_peek_elem(v, (void *)(uintptr_t)a2);
    case BPF_FUNC_ringbuf_output:
        if (a3 && !vm_mem_ok(vm, a2, a3, 0)) {
            *abort_rc = -BPF_ERR_EFAULT;
            return 0;
        }
        return (uint64_t)(int64_t)bpf_ringbuf_output(v, (const void *)(uintptr_t)a2, (uint32_t)a3);
    case BPF_FUNC_ringbuf_reserve: {
        void *ptr = bpf_ringbuf_reserve(v, (uint32_t)a2);
        if (!ptr)
            return 0;
        vm_add_region(vm, (uint64_t)(uintptr_t)ptr, (uint32_t)a2, 1, 1, mi);
        return (uint64_t)(uintptr_t)ptr;
    }
    case BPF_FUNC_ringbuf_query:
        return bpf_ringbuf_avail(v);
    default:
        return (uint64_t)(int64_t)-BPF_ERR_EINVAL;
    }
}

static int vm_jump_cond(unsigned code, uint64_t a, uint64_t b) {
    unsigned op = code & 0xf0U;
    if ((code & 7U) == BPF_JMP32) {
        uint32_t x = (uint32_t)a, y = (uint32_t)b;
        switch (op) {
        case BPF_JEQ: return x == y;
        case BPF_JNE: return x != y;
        case BPF_JGT: return x > y;
        case BPF_JGE: return x >= y;
        case BPF_JLT: return x < y;
        case BPF_JLE: return x <= y;
        case BPF_JSET: return (x & y) != 0;
        case BPF_JSGT: return (int32_t)x > (int32_t)y;
        case BPF_JSGE: return (int32_t)x >= (int32_t)y;
        case BPF_JSLT: return (int32_t)x < (int32_t)y;
        case BPF_JSLE: return (int32_t)x <= (int32_t)y;
        default: return 0;
        }
    }
    switch (op) {
    case BPF_JEQ: return a == b;
    case BPF_JNE: return a != b;
    case BPF_JGT: return a > b;
    case BPF_JGE: return a >= b;
    case BPF_JLT: return a < b;
    case BPF_JLE: return a <= b;
    case BPF_JSET: return (a & b) != 0;
    case BPF_JSGT: return (int64_t)a > (int64_t)b;
    case BPF_JSGE: return (int64_t)a >= (int64_t)b;
    case BPF_JSLT: return (int64_t)a < (int64_t)b;
    case BPF_JSLE: return (int64_t)a <= (int64_t)b;
    default: return 0;
    }
}

static uint64_t vm_alu(unsigned code, uint64_t cur, uint64_t src, unsigned imm) {
    unsigned op = code & 0xf0U;
    if (op == BPF_END) {
        if (!(code & BPF_TO_BE))
            return cur & (imm == 16 ? 0xffffULL : imm == 32 ? 0xffffffffULL : ~0ULL);
        if (imm == 16)
            return (uint64_t)__builtin_bswap16((uint16_t)cur);
        if (imm == 32)
            return (uint64_t)__builtin_bswap32((uint32_t)cur);
        return __builtin_bswap64(cur);
    }
    if ((code & 7U) == BPF_ALU) {
        uint32_t x = (uint32_t)cur, y = (uint32_t)src, r = 0;
        switch (op) {
        case BPF_ADD: r = x + y; break;
        case BPF_SUB: r = x - y; break;
        case BPF_MUL: r = x * y; break;
        case BPF_DIV: r = y ? x / y : 0; break;
        case BPF_MOD: r = y ? x % y : 0; break;
        case BPF_OR: r = x | y; break;
        case BPF_AND: r = x & y; break;
        case BPF_LSH: r = x << (y & 31U); break;
        case BPF_RSH: r = x >> (y & 31U); break;
        case BPF_NEG: r = (uint32_t)(0U - x); break;
        case BPF_XOR: r = x ^ y; break;
        case BPF_MOV: r = (code & BPF_X) ? y : (uint32_t)imm; break;
        case BPF_ARSH: r = (uint32_t)((int32_t)x >> (y & 31U)); break;
        default: break;
        }
        return (uint64_t)r;
    }
    uint64_t x = cur, y = src, r = 0;
    switch (op) {
    case BPF_ADD: r = x + y; break;
    case BPF_SUB: r = x - y; break;
    case BPF_MUL: r = x * y; break;
    case BPF_DIV: r = y ? x / y : 0; break;
    case BPF_MOD: r = y ? x % y : 0; break;
    case BPF_OR: r = x | y; break;
    case BPF_AND: r = x & y; break;
    case BPF_LSH: r = x << (y & 63U); break;
    case BPF_RSH: r = x >> (y & 63U); break;
    case BPF_NEG: r = (uint64_t)(0ULL - x); break;
    case BPF_XOR: r = x ^ y; break;
    case BPF_MOV: r = (code & BPF_X) ? y : (uint64_t)(int64_t)imm; break;
    case BPF_ARSH: r = (uint64_t)((int64_t)x >> (y & 63U)); break;
    default: break;
    }
    return r;
}

int bpf_prog_execute_insns(const bpf_insn_t *insns, uint32_t insn_cnt,
                           const uint32_t *map_ids, uint32_t map_cnt,
                           const bpf_exec_env *env, const void *pkt_mem, uint32_t pkt_size,
                           const void *ctx_mem, uint32_t ctx_size, uint64_t *retval_out) {
    if (!insns || !insn_cnt || !env || map_cnt > BPF_PROG_MAX_MAPS)
        return -BPF_ERR_EINVAL;
    bpf_vm *vm = (bpf_vm *)calloc(1, sizeof *vm);
    if (!vm)
        return -BPF_ERR_ENOMEM;
    vm->env = *env;
    vm->map_cnt = map_cnt;
    vm->steps_left = env->max_steps ? env->max_steps : BPF_PROG_DEFAULT_STEP_LIMIT;
    vm->cpu_index = env->cpu_index;
    vm->rng = monotonic_ns() ^ (uint64_t)(uintptr_t)vm->stack_words;
    vm->pkt_base = (uint64_t)(uintptr_t)pkt_mem;
    vm->pkt_size = pkt_size;
    vm->ctx_base = (uint64_t)(uintptr_t)(ctx_mem ? ctx_mem : pkt_mem);
    vm->ctx_size = ctx_mem ? ctx_size : pkt_size;

    for (uint32_t i = 0; i < map_cnt; ++i) {
        if (!map_ids || !env->get_map_view) {
            free(vm);
            return -BPF_ERR_EINVAL;
        }
        int rc = env->get_map_view(env->user_ctx, map_ids[i], &vm->maps[i]);
        if (rc) {
            free(vm);
            return rc < 0 ? rc : -BPF_ERR_ENOENT;
        }
        const bpf_map_hdr *h = (const bpf_map_hdr *)vm->maps[i].base;
        vm->map_ks[i] = h->key_size;
        vm->map_vs[i] = h->value_size;
        vm->map_mf[i] = h->map_flags;
    }

    uint64_t stack_top = (uint64_t)(uintptr_t)vm->stack_words + sizeof vm->stack_words;
    vm->r[10] = stack_top;
    vm->rt[10] = VM_RT_PTR;
    vm->r[1] = vm->ctx_base;
    vm->rt[1] = vm->ctx_base ? VM_RT_PTR : VM_RT_SCALAR;

    uint32_t pc = 0;
    uint64_t retval = 0;
    int done = 0, rc = 0;

    while (!done) {
        if (vm->steps_left == 0) {
            rc = -BPF_ERR_E2BIG;
            goto out;
        }
        vm->steps_left--;
        if (pc >= insn_cnt) {
            rc = -BPF_ERR_EACCES;
            goto out;
        }
        bpf_insn_t in = insns[pc];
        unsigned code = in.code, cls = code & 7U, d = BPF_INSN_DST(in), s = BPF_INSN_SRC(in);
        uint32_t next_pc = pc + 1U;

        if (code == (BPF_LD | BPF_DW | BPF_IMM)) {
            if (pc + 1 >= insn_cnt) {
                rc = -BPF_ERR_EACCES;
                goto out;
            }
            bpf_insn_t in2 = insns[pc + 1];
            if (s == BPF_INSN_MAP_REF) {
                uint32_t mi = (uint32_t)in.imm;
                if (mi >= map_cnt) {
                    rc = -BPF_ERR_EINVAL;
                    goto out;
                }
                vm->r[d] = mi;
                vm->rt[d] = VM_RT_MAP_REF;
            } else if (s == BPF_INSN_MAP_VALUE_PTR) {
                uint32_t mi = (uint32_t)in.imm;
                if (mi >= map_cnt) {
                    rc = -BPF_ERR_EINVAL;
                    goto out;
                }
                uint8_t *base_v = bpf_map_first_value_base(&vm->maps[mi]);
                uint64_t region_size = (uint64_t)((bpf_map_hdr *)vm->maps[mi].base)->value_stride *
                                      (uint64_t)((bpf_map_hdr *)vm->maps[mi].base)->max_entries;
                uint8_t wr = (vm->map_mf[mi] & BPF_F_RDONLY_PROG) ? 0U : 1U;
                vm_add_region(vm, (uint64_t)(uintptr_t)base_v, region_size, wr, 0, mi);
                vm->r[d] = (uint64_t)(uintptr_t)base_v + (uint32_t)in2.imm;
                vm->rt[d] = VM_RT_PTR;
            } else {
                uint64_t imm64 = (uint64_t)(uint32_t)in.imm | ((uint64_t)(uint32_t)in2.imm << 32);
                vm->r[d] = imm64;
                vm->rt[d] = VM_RT_SCALAR;
            }
            next_pc = pc + 2U;
        } else switch (cls) {
        case BPF_LD: {
            unsigned mode = code & 0xe0U;
            uint32_t sz = code_size_bytes(code);
            uint64_t off = mode == BPF_IND ? (uint64_t)((int64_t)vm->r[s] + (int64_t)in.imm) : (uint32_t)in.imm;
            if (!pkt_size || off > pkt_size || sz > pkt_size - off) {
                vm->r[0] = 0;
                done = 1;
                break;
            }
            const uint8_t *pp = (const uint8_t *)(uintptr_t)(vm->pkt_base + off);
            uint64_t val = sz == 1 ? (uint64_t)pp[0] :
                           sz == 2 ? ((uint64_t)pp[0] << 8 | pp[1]) :
                           ((uint64_t)pp[0] << 24 | (uint64_t)pp[1] << 16 | (uint64_t)pp[2] << 8 | pp[3]);
            vm->r[0] = val;
            vm->rt[0] = VM_RT_SCALAR;
            break;
        }
        case BPF_LDX: {
            uint32_t sz = code_size_bytes(code);
            uint64_t addr = vm->r[s] + (int64_t)in.off;
            if (!vm_mem_ok(vm, addr, sz, 0)) {
                rc = -BPF_ERR_EFAULT;
                goto out;
            }
            uint64_t val = 0;
            memcpy(&val, (const void *)(uintptr_t)addr, sz);
            vm->r[d] = val;
            vm->rt[d] = VM_RT_SCALAR;
            break;
        }
        case BPF_STX: {
            uint32_t sz = code_size_bytes(code);
            uint64_t addr = vm->r[d] + (int64_t)in.off;
            uint64_t val = vm->r[s];
            if (!vm_mem_ok(vm, addr, sz, 1)) {
                rc = -BPF_ERR_EFAULT;
                goto out;
            }
            if ((code & 0xe0U) == BPF_XADD) {
                if ((addr & (sz - 1U)) != 0) {
                    rc = -BPF_ERR_EFAULT;
                    goto out;
                }
                if (sz == 4)
                    (void)__atomic_fetch_add((uint32_t *)(uintptr_t)addr, (uint32_t)val, __ATOMIC_SEQ_CST);
                else
                    (void)__atomic_fetch_add((uint64_t *)(uintptr_t)addr, val, __ATOMIC_SEQ_CST);
            } else {
                memcpy((void *)(uintptr_t)addr, &val, sz);
            }
            break;
        }
        case BPF_ST: {
            uint32_t sz = code_size_bytes(code);
            uint64_t addr = vm->r[d] + (int64_t)in.off;
            if (!vm_mem_ok(vm, addr, sz, 1)) {
                rc = -BPF_ERR_EFAULT;
                goto out;
            }
            uint64_t val = sz == 8 ? (uint64_t)(int64_t)in.imm : (uint32_t)in.imm;
            memcpy((void *)(uintptr_t)addr, &val, sz);
            break;
        }
        case BPF_ALU64:
        case BPF_ALU: {
            unsigned op = code & 0xf0U;
            uint64_t src = (code & BPF_X) ? vm->r[s] : (uint64_t)(int64_t)in.imm;
            uint64_t old_type = vm->rt[d];
            int src_scalar = (code & BPF_X) ? (vm->rt[s] == VM_RT_SCALAR) : 1;
            uint64_t out = vm_alu(code, vm->r[d], src, (unsigned)in.imm);
            int keep_ptr = (cls == BPF_ALU64 && (op == BPF_ADD || op == BPF_SUB) &&
                            old_type == VM_RT_PTR && src_scalar);
            vm->r[d] = out;
            vm->rt[d] = keep_ptr ? (uint8_t)old_type : VM_RT_SCALAR;
            break;
        }
        case BPF_JMP:
        case BPF_JMP32: {
            unsigned op = code & 0xf0U;
            if (op == BPF_EXIT) {
                if (vm->depth) {
                    vm_frame *fr = &vm->frames[--vm->depth];
                    for (int k = 0; k < 5; ++k) {
                        vm->r[k + 1] = fr->saved_r[k];
                        vm->rt[k + 1] = fr->saved_rt[k];
                    }
                    next_pc = (uint32_t)fr->ret_pc;
                } else {
                    retval = vm->r[0];
                    done = 1;
                }
            } else if (op == BPF_CALL) {
                if (s == BPF_PSEUDO_CALL) {
                    if (vm->depth >= BPF_PROG_MAX_CALL_DEPTH) {
                        rc = -BPF_ERR_EACCES;
                        goto out;
                    }
                    vm_frame *fr = &vm->frames[vm->depth++];
                    fr->ret_pc = pc + 1;
                    for (int k = 0; k < 5; ++k) {
                        fr->saved_r[k] = vm->r[k + 1];
                        fr->saved_rt[k] = vm->rt[k + 1];
                    }
                    next_pc = (uint32_t)((int64_t)pc + 1 + in.off);
                } else {
                    int hrc = 0;
                    uint64_t hres = vm_call_helper(vm, in.imm, &hrc);
                    if (hrc) {
                        rc = hrc;
                        goto out;
                    }
                    vm->r[0] = hres;
                    if (in.imm == BPF_FUNC_map_lookup_elem)
                        vm->rt[0] = hres ? VM_RT_PTR : VM_RT_SCALAR;
                    else if (in.imm == BPF_FUNC_ringbuf_reserve)
                        vm->rt[0] = hres ? VM_RT_RING : VM_RT_SCALAR;
                    else
                        vm->rt[0] = VM_RT_SCALAR;
                    for (int k = 1; k <= 5; ++k)
                        vm->rt[k] = VM_RT_SCALAR;
                }
            } else if (op == BPF_JA) {
                next_pc = (uint32_t)((int64_t)pc + 1 + in.off);
            } else {
                uint64_t bval = (code & BPF_X) ? vm->r[s] : (uint64_t)(int64_t)in.imm;
                if (cls == BPF_JMP32)
                    bval = (uint32_t)bval;
                if (vm_jump_cond(code, vm->r[d], bval))
                    next_pc = (uint32_t)((int64_t)pc + 1 + in.off);
            }
            break;
        }
        default:
            rc = -BPF_ERR_EINVAL;
            goto out;
        }
        pc = next_pc;
    }
out:
    free(vm);
    if (rc)
        return rc;
    if (retval_out)
        *retval_out = retval;
    return 0;
}

int bpf_prog_execute(const void *prog_vmo_base, uint64_t prog_vmo_size,
                     const bpf_exec_env *env, const void *pkt_mem, uint32_t pkt_size,
                     const void *ctx_mem, uint32_t ctx_size, uint64_t *retval_out) {
    if (!prog_vmo_base || prog_vmo_size < BPF_PROG_INSNS_OFF)
        return -BPF_ERR_EINVAL;
    const bpf_prog_hdr *ph = (const bpf_prog_hdr *)prog_vmo_base;
    if (ph->magic != BPF_PROG_MAGIC || ph->version != BPF_PROG_VERSION ||
        ph->obj_kind != BPF_OBJ_KIND_PROG || !ph->insn_cnt || ph->map_cnt > BPF_PROG_MAX_MAPS)
        return -BPF_ERR_EINVAL;
    if (BPF_PROG_INSNS_OFF + (uint64_t)ph->insn_cnt * 8ULL > prog_vmo_size)
        return -BPF_ERR_EINVAL;
    const bpf_insn_t *insns = (const bpf_insn_t *)((const uint8_t *)prog_vmo_base + BPF_PROG_INSNS_OFF);
    int rc = bpf_prog_execute_insns(insns, ph->insn_cnt, ph->map_ids, ph->map_cnt, env,
                                    pkt_mem, pkt_size, ctx_mem, ctx_size, retval_out);
    if (!rc) {
        bpf_prog_hdr *mh = (bpf_prog_hdr *)prog_vmo_base;
        mh->run_cnt++;
        mh->verified_insns = ph->insn_cnt;
    }
    return rc;
}

int bpf_prog_test_run_mem(const void *prog_vmo_base, uint64_t prog_vmo_size,
                          const bpf_exec_env *env, const void *data_in, uint32_t data_size_in,
                          void *data_out, uint32_t *data_size_out_io,
                          const void *ctx_in, uint32_t ctx_size_in,
                          void *ctx_out, uint32_t *ctx_size_out_io,
                          uint32_t repeat, uint32_t *retval_out, uint32_t *duration_ns_out) {
    if (!prog_vmo_base || !retval_out || !data_size_out_io || !env)
        return -BPF_ERR_EINVAL;
    if (data_size_in > (1U << 20) || ctx_size_in > (1U << 20))
        return -BPF_ERR_EINVAL;
    if ((data_size_in && !data_in) || (ctx_size_in && !ctx_in))
        return -BPF_ERR_EFAULT;
    uint32_t runs = repeat ? repeat : 1U;
    if (runs > 1000000U)
        return -BPF_ERR_EINVAL;
    uint8_t *pkt_copy = (uint8_t *)calloc(1, data_size_in ? data_size_in : 1U);
    uint8_t *ctx_copy = (uint8_t *)calloc(1, ctx_size_in ? ctx_size_in : 1U);
    if (!pkt_copy || !ctx_copy) {
        free(pkt_copy);
        free(ctx_copy);
        return -BPF_ERR_ENOMEM;
    }
    if (data_size_in)
        memcpy(pkt_copy, data_in, data_size_in);
    if (ctx_size_in)
        memcpy(ctx_copy, ctx_in, ctx_size_in);
    uint64_t last_rv = 0, total_ns = 0;
    int rc = 0;
    uint64_t elapsed_start = monotonic_ns();
    for (uint32_t i = 0; i < runs; ++i) {
        uint64_t rv = 0;
        const void *ctxp = ctx_size_in ? (const void *)ctx_copy : (const void *)pkt_copy;
        uint32_t ctxs = ctx_size_in ? ctx_size_in : data_size_in;
        rc = bpf_prog_execute(prog_vmo_base, prog_vmo_size, env, pkt_copy, data_size_in,
                              ctxp, ctxs, &rv);
        if (rc) {
            total_ns = monotonic_ns() - elapsed_start;
            goto out;
        }
        last_rv = rv;
    }
    total_ns = monotonic_ns() - elapsed_start;
    *retval_out = (uint32_t)last_rv;
    if (duration_ns_out)
        *duration_ns_out = (uint32_t)(total_ns / runs);
    if (data_size_out_io) {
        uint32_t cap = *data_size_out_io, need = data_size_in;
        if (data_out && cap) {
            uint32_t n = cap < need ? cap : need;
            memcpy(data_out, pkt_copy, n);
        }
        *data_size_out_io = need;
        if (data_out && cap < need)
            rc = -BPF_ERR_ENOSPC;
    }
    if (ctx_out && ctx_size_out_io) {
        uint32_t cap = *ctx_size_out_io, need = ctx_size_in;
        uint32_t n = cap < need ? cap : need;
        memcpy(ctx_out, ctx_copy, n);
        *ctx_size_out_io = need;
        if (cap < need)
            rc = -BPF_ERR_ENOSPC;
    }
    if (!rc) {
        bpf_prog_hdr *ph = (bpf_prog_hdr *)prog_vmo_base;
        ph->run_time_ns += total_ns;
    }
out:
    free(pkt_copy);
    free(ctx_copy);
    return rc;
}

#endif // BPF_CORE_C_INCLUDED
