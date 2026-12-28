// SPDX-License-Identifier: GPL-2.0-only
#include <stddef.h>
// Software lifecycle model for /dev/dpu_cmdlist (CmdlistKernelDevice KM mode).
// The pool VMO backs the guest's shared mmap and node records track Create,
// Append, Signal and Release state. Pixel work is done by linear present on
// fb0; hardware command streams are never treated as executed on a DPU.
static const struct file cmdlist_node = {"/dev/dpu_cmdlist", NULL, 0, 0020660};

struct fl_cmdlist_info {
    uint8_t memory_type, use_kernel_mode, addr_mode, rsv;
    uint32_t pool_size;
    uint64_t viraddr_base, dma_addr_base;
};
struct fl_cmdlist_node_client {
    uint32_t dev_id, id, type, scene_id, node_size, dst_addr, append_next_id;
    uint32_t pad0;
    uint64_t offset;
    uint32_t valid_payload_size, tail_pad;
};
_Static_assert(sizeof(struct fl_cmdlist_info) == 24 &&
               offsetof(struct fl_cmdlist_info, pool_size) == 4 &&
               sizeof(struct fl_cmdlist_node_client) == 48 &&
               offsetof(struct fl_cmdlist_node_client, id) == 4 &&
               offsetof(struct fl_cmdlist_node_client, offset) == 32 &&
               offsetof(struct fl_cmdlist_node_client, valid_payload_size) == 40,
               "cmdlist ABI");

#define CMDLIST_POOL_SIZE FL_CMDLIST_POOL_SIZE
// ukmd/cmdlist/cmdlist_mem_mgr.c rounds allocations to CMDLIST_SIZE / 4.
// Node list_addr is 32-bit. Reserve a window below the 64-bit DPU IOVA arena.
#define CMDLIST_GRANULE 1024u
#define CMDLIST_DMA_BASE 0xff000000u
#define CMDLIST_SCENE 8u
#define CMDLIST_MAX_ITEMS 0x3fffu
#define CMDLIST_BITMAP_WORDS ((CMDLIST_POOL_SIZE / CMDLIST_GRANULE + 63u) / 64u)
struct fl_cmdlist_mem_req { uint32_t size, pad; uint64_t offset; };
_Static_assert(sizeof(struct fl_cmdlist_mem_req) == 16 &&
               offsetof(struct fl_cmdlist_mem_req, offset) == 8, "cmdlist alloc ABI");
struct cmdlist_pool_ent { unsigned used, owner; zx_handle_t vmo; uint64_t map[CMDLIST_BITMAP_WORDS]; };
struct cmdlist_node_ent { unsigned used, owner; struct fl_cmdlist_node_client c; uint32_t parent, next; };
static struct cmdlist_pool_ent cmdlist_pools[16];
static struct cmdlist_node_ent cmdlist_nodes[256];

static zx_handle_t cmdlist_pool_get(unsigned owner) {
    for (unsigned i = 0; i < 16; ++i)
        if (cmdlist_pools[i].used && cmdlist_pools[i].owner == owner)
            return cmdlist_pools[i].vmo;
    zx_handle_t vmo = 0;
    if (zx_vmo_create(CMDLIST_POOL_SIZE, 0, &vmo))
        return 0;
    for (unsigned i = 0; i < 16; ++i)
        if (!cmdlist_pools[i].used) {
            cmdlist_pools[i] = (struct cmdlist_pool_ent){.used = 1, .owner = owner, .vmo = vmo};
            return vmo;
        }
    zx_handle_close(vmo);
    return 0;
}
static unsigned cmdlist_span_granules(uint32_t size) {
    size_t span = size < CMDLIST_GRANULE ? CMDLIST_GRANULE : (size_t)size;
    return (unsigned)((span + CMDLIST_GRANULE - 1) / CMDLIST_GRANULE);
}
static int cmdlist_pool_bit(const struct cmdlist_pool_ent *p, unsigned bit) {
    return (int)((p->map[bit / 64] >> (bit % 64)) & 1ULL);
}
static void cmdlist_pool_bit_set(struct cmdlist_pool_ent *p, unsigned bit, int set) {
    uint64_t mask = 1ULL << (bit % 64);
    if (set)
        p->map[bit / 64] |= mask;
    else
        p->map[bit / 64] &= ~mask;
}
static long cmdlist_pool_alloc(unsigned owner, uint32_t size, uint64_t *off_out) {
    zx_handle_t pool = cmdlist_pool_get(owner);
    if (!pool)
        return -ENOMEM;
    unsigned total = CMDLIST_POOL_SIZE / CMDLIST_GRANULE;
    unsigned need = cmdlist_span_granules(size);
    if (!need || need > total)
        return -EINVAL;
    struct cmdlist_pool_ent *pe = NULL;
    for (unsigned i = 0; i < 16; ++i)
        if (cmdlist_pools[i].used && cmdlist_pools[i].owner == owner) {
            pe = &cmdlist_pools[i];
            break;
        }
    if (!pe)
        return -ENOMEM;
    unsigned run = 0, start = 0;
    for (unsigned g = 0; g < total; ++g) {
        if (cmdlist_pool_bit(pe, g)) {
            run = 0;
        } else {
            if (!run)
                start = g;
            if (++run == need) {
                static const uint8_t zeros[4096];
                for (size_t pos = 0, n = need * CMDLIST_GRANULE; pos < n; pos += sizeof zeros)
                    if (zx_vmo_write(pool, zeros, start * CMDLIST_GRANULE + pos,
                                     n - pos < sizeof zeros ? n - pos : sizeof zeros))
                        return -EIO;
                for (unsigned k = start; k < start + need; ++k)
                    cmdlist_pool_bit_set(pe, k, 1);
                *off_out = (uint64_t)start * CMDLIST_GRANULE;
                return 0;
            }
        }
    }
    return -ENOSPC;
}
static void cmdlist_pool_free(unsigned owner, uint64_t offset, uint32_t size) {
    if (offset % CMDLIST_GRANULE || offset >= CMDLIST_POOL_SIZE)
        return;
    unsigned first = (unsigned)(offset / CMDLIST_GRANULE);
    unsigned need = cmdlist_span_granules(size);
    unsigned total = CMDLIST_POOL_SIZE / CMDLIST_GRANULE;
    if (need > total - first)
        return;
    for (unsigned i = 0; i < 16; ++i)
        if (cmdlist_pools[i].used && cmdlist_pools[i].owner == owner) {
            for (unsigned k = first; k < first + need; ++k)
                cmdlist_pool_bit_set(&cmdlist_pools[i], k, 0);
            return;
        }
}
static void cmdlist_release(unsigned fd) {
    unsigned owner = description(fd);
    for (unsigned i = 0; i < 16; ++i)
        if (cmdlist_pools[i].used && cmdlist_pools[i].owner == owner) {
            zx_handle_close(cmdlist_pools[i].vmo);
            cmdlist_pools[i].used = 0;
            memset(cmdlist_pools[i].map, 0, sizeof cmdlist_pools[i].map);
        }
    for (unsigned i = 0; i < 256; ++i)
        if (cmdlist_nodes[i].used && cmdlist_nodes[i].owner == owner)
            cmdlist_nodes[i].used = 0;
}
int cmdlist_descriptor(long fd) {
    if (by_fd(fd) != &cmdlist_node)
        return 0;
    return (handles[fd].flags & 3) == 2 ? 1 : -13;
}
uint32_t cmdlist_pool_vmo(int fd) {
    return cmdlist_pool_get(description(fd));
}
static int cmdlist_find(unsigned owner, uint32_t id) {
    if (!id)
        return -1;
    for (unsigned i = 0; i < 256; ++i)
        if (cmdlist_nodes[i].used && cmdlist_nodes[i].owner == owner && cmdlist_nodes[i].c.id == id)
            return (int)i;
    return -1;
}
static long cmdlist_build(unsigned owner, struct fl_cmdlist_node_client *c) {
    if (c->type == CMDLIST_SCENE)
        return 0;
    unsigned transport = !(c->type & 1u);
    uint32_t requested = c->node_size;
    if (!(c->type & 7u) || !requested ||
        (transport && (requested % 16 || requested / 16 > CMDLIST_MAX_ITEMS)))
        return -EINVAL;
    long rc = cmdlist_pool_alloc(owner, requested, &c->offset);
    if (rc)
        return rc;
    c->node_size = cmdlist_span_granules(requested) * CMDLIST_GRANULE;
    // cmdlist_node.h, cmdlist_alloc_items: last, task_end, mode, valid.
    uint32_t header[4] = {0xa5400002u | (transport << 23), 0,
                          ((c->dst_addr >> 2) << 14) | (transport ? requested / 16 - 1 : 0),
                          CMDLIST_DMA_BASE + (uint32_t)c->offset + 16};
    if (zx_vmo_write(cmdlist_pool_get(owner), header, c->offset, sizeof header)) {
        cmdlist_pool_free(owner, c->offset, c->node_size);
        return -EIO;
    }
    return 0;
}

// ukmd/cmdlist/cmdlist_node.h config mode, addr1/addr2 are word
// deltas relative to addr0. Only decode register offsets, never data.
static unsigned cmdlist_cfg_offsets(uint32_t item, unsigned *end) {
    unsigned extra = item >> 30, base = item & 0x3ffffu;
    if (extra == 3)
        return 0;
    unsigned delta = extra ? (item >> (extra == 1 ? 18 : 24)) & 63u : 0;
    if (base + delta > 0x3ffffu ||
        (extra == 2 && base + ((item >> 18) & 63u) > 0x3ffffu))
        return 0;
    *end = (base + delta) * 4;
    return 1 + extra;
}

// V740 TunnelCmdData::SetTunnelLayerInfoRegs writes three 10-word
// slots per output. A packed CFG item may straddle the end of this range.
static unsigned cmdlist_tunnel_writes(uint32_t item, unsigned n) {
    unsigned count = 0;
    for (unsigned i = 0; i < n; ++i) {
        unsigned delta = i ? (item >> (i == 1 ? 18 : 24)) & 63u : 0;
        unsigned reg = ((item & 0x3ffffu) + delta) * 4;
        count += reg >= 0x31240 && reg < 0x31330;
    }
    return count;
}

// Sample abandoned or completed scene nodes before recycling the shared pool.
// Exclude the 16-byte kernel header and never print register or buffer contents.
static void cmdlist_usage(unsigned owner, const struct fl_cmdlist_node_client *c) {
    static unsigned samples;
    if (samples >= 8 || c->node_size <= 16)
        return;
    ++samples;
    uint32_t words[128];
    unsigned limit = c->node_size > 8192 ? 8192 : c->node_size;
    unsigned count = 0, first = 0, last = 0;
    unsigned tunnel = 0, writes = 0, malformed = 0, start_reg = 0, last_reg = 0, switches = 0;
    for (unsigned off = 16; off < limit; off += sizeof words) {
        unsigned bytes = limit - off < sizeof words ? limit - off : sizeof words;
        if (zx_vmo_read(cmdlist_pool_get(owner), words, c->offset + off, bytes))
            return;
        for (unsigned i = 0; i < bytes / 4; i += 4) {
            if (!(words[i] | words[i+1] | words[i+2] | words[i+3]))
                continue;
            last = (off - 16 + i * 4) / 16;
            if (c->type & 1u) {
                unsigned reg = (words[i] & 0x3ffffu) * 4;
                unsigned end, n = cmdlist_cfg_offsets(words[i], &end);
                if (!n)
                    ++malformed;
                else {
                    if (!writes)
                        start_reg = reg;
                    else if ((reg >> 12) != (last_reg >> 12))
                        ++switches;
                    last_reg = end;
                    tunnel += cmdlist_tunnel_writes(words[i], n);
                    writes += n;
                }
            }
            if (!count++)
                first = last;
        }
    }
    char msg[140];
    if (c->type & 1u) {
        snprintf(msg, sizeof msg, "FL_CMDLIST_CFG id=%u writes=%u bad=%u first_reg=%x last_reg=%x page_changes=%u tunnel=%u\n",
                 c->id, writes, malformed, start_reg, last_reg, switches, tunnel);
        zx_debug_write(msg, strlen(msg));
    }
    snprintf(msg, sizeof msg, "FL_CMDLIST_USAGE id=%u type=%u nonzero=%u/%u first=%u last=%u\n",
             c->id, c->type, count, limit / 16 - 1, first, last);
    zx_debug_write(msg, strlen(msg));
}

static void cmdlist_drop(unsigned owner, int idx) {
    struct cmdlist_node_ent *n = &cmdlist_nodes[idx];
    if (n->c.type == CMDLIST_SCENE) {
        while (n->next) {
            int child = cmdlist_find(owner, n->next);
            if (child < 0)
                break;
            struct cmdlist_node_ent *item = &cmdlist_nodes[child];
            n->next = item->next;
            cmdlist_usage(owner, &item->c);
            cmdlist_pool_free(owner, item->c.offset, item->c.node_size);
            item->used = 0;
        }
    } else {
        if (n->parent)
            for (unsigned i = 0; i < 256; i++)
                if (cmdlist_nodes[i].used && cmdlist_nodes[i].owner == owner &&
                    cmdlist_nodes[i].next == n->c.id)
                    cmdlist_nodes[i].next = n->next;
        cmdlist_pool_free(owner, n->c.offset, n->c.node_size);
    }
    n->used = 0;
}

// Mirror dpu_cmdlist_sync_release at software scanout completion. IDs are
// allocated by one serial across open descriptions. Bit 62 denotes a user
// address, whose low word must never be interpreted as a kernel scene ID.
static int cmdlist_present_release(uint32_t scene, uint64_t id) {
    if (!id || (id & (1ULL << 62)))
        return 0;
    for (unsigned i = 0; i < 256; ++i) {
        struct cmdlist_node_ent *n = &cmdlist_nodes[i];
        if (n->used && n->c.id == (uint32_t)id && n->c.scene_id == scene &&
            n->c.type == CMDLIST_SCENE) {
            cmdlist_drop(n->owner, (int)i);
            return 1;
        }
    }
    return 0;
}

static long cmdlist_ioctl(unsigned fd, unsigned long op, uintptr_t arg) {
    unsigned owner = description(fd);
    long rc = -ENOTTY;
    struct fl_cmdlist_node_client last_c;
    char last_op = 0;
    memset(&last_c, 0, sizeof last_c);
    // ukmd cmdlist_client_mgr: scene_num defaults to 8 and the
    // software device owns dev_id 0 for every node operation.
    struct fl_cmdlist_node_client c;
    if (op >= 0xc0304301UL && op <= 0xc0304304UL) {
        if (__arch_copy_from_user(&c, (void *)arg, sizeof c))
            return -EFAULT;
        if (c.scene_id > 8)
            return -EINVAL;
        c.dev_id = 0;
    }
    if (op == 0xc0044309UL) {
        zx_handle_t pool = cmdlist_pool_get(owner);
        struct fl_cmdlist_info info = {0, 1, 0, 0, CMDLIST_POOL_SIZE, 0, CMDLIST_DMA_BASE};
        rc = pool ? (__arch_copy_to_user((void *)arg, &info, sizeof info) ? -EFAULT : 0) : -ENOMEM;
    } else if (op == 0xc0304301UL) {
        int slot = -1;
        for (unsigned i = 0; i < 256; ++i)
            if (!cmdlist_nodes[i].used) {
                slot = (int)i;
                break;
            }
        if (slot < 0) {
            rc = -ENOSPC;
        } else {
            long arc = cmdlist_build(owner, &c);
            if (arc) {
                rc = arc;
            } else {
                static uint32_t serial;
                uint32_t id = ++serial;
                if (!id)
                    id = ++serial;
                c.id = id;
                cmdlist_nodes[slot] = (struct cmdlist_node_ent){1, owner, c, 0, 0};
                if (__arch_copy_to_user((void *)arg, &c, sizeof c)) {
                    cmdlist_drop(owner, slot);
                    rc = -EFAULT;
                } else {
                    rc = 0;
                }
            }
        }
        if (!rc || rc == -EFAULT) {
            __arch_copy_from_user(&last_c, (void *)arg, sizeof last_c);
            last_op = 'C';
        }
    } else if (op == 0xc0304304UL) {
        int head = cmdlist_find(owner, c.id);
        int child = cmdlist_find(owner, c.append_next_id);
        if (head < 0 || child < 0 || cmdlist_nodes[head].c.scene_id != c.scene_id ||
            cmdlist_nodes[child].c.scene_id != c.scene_id)
            rc = -ENOENT;
        else if (cmdlist_nodes[head].c.type != CMDLIST_SCENE ||
                 cmdlist_nodes[child].c.type == CMDLIST_SCENE || cmdlist_nodes[child].parent)
            rc = -EINVAL;
        else {
            while (cmdlist_nodes[head].next)
                head = cmdlist_find(owner, cmdlist_nodes[head].next);
            cmdlist_nodes[head].next = c.append_next_id;
            cmdlist_nodes[child].parent = c.id;
            rc = 0;
            if (__arch_copy_to_user((void *)arg, &c, sizeof c)) {
                cmdlist_drop(owner, cmdlist_find(owner, c.id));
                rc = -EFAULT;
            }
        }
        if (__arch_copy_from_user(&last_c, (void *)arg, sizeof last_c) == 0)
            last_op = 'A';
    } else if (op == 0xc0304302UL) {
        int idx = cmdlist_find(owner, c.id);
        if (idx < 0 || cmdlist_nodes[idx].c.scene_id != c.scene_id)
            rc = -ENOENT;
        else {
            struct fl_cmdlist_node_client *node = &cmdlist_nodes[idx].c;
            rc = 0;
            if (node->type & 1u) {
                uint32_t total = 0;
                zx_handle_t pool = cmdlist_pool_get(owner);
                if (c.valid_payload_size > CMDLIST_MAX_ITEMS || c.valid_payload_size >= node->node_size / 16)
                    rc = -EINVAL;
                else if (zx_vmo_read(pool, &total, node->offset + 8, sizeof total))
                    rc = -EIO;
                else {
                    if (c.valid_payload_size < 2)
                        c.valid_payload_size = 2;
                    total = (total & ~CMDLIST_MAX_ITEMS) | c.valid_payload_size;
                    if (zx_vmo_write(pool, &total, node->offset + 8, sizeof total))
                        rc = -EIO;
                }
            }
            if (!rc) {
                node->valid_payload_size = c.valid_payload_size;
                if (__arch_copy_to_user((void *)arg, &c, sizeof c)) {
                    cmdlist_drop(owner, idx);
                    rc = -EFAULT;
                }
            }
        }
        if (__arch_copy_from_user(&last_c, (void *)arg, sizeof last_c) == 0)
            last_op = 'S';
    } else if (op == 0xc0304303UL) {
        int idx = cmdlist_find(owner, c.id);
        if (idx >= 0 && cmdlist_nodes[idx].c.scene_id == c.scene_id)
            cmdlist_drop(owner, idx);
        rc = __arch_copy_to_user((void *)arg, &c, sizeof c) ? -EFAULT : 0;
        if (__arch_copy_from_user(&last_c, (void *)arg, sizeof last_c) == 0)
            last_op = 'R';
    } else if (op == 0xc0104307UL) {
        struct fl_cmdlist_mem_req m;
        if (__arch_copy_from_user(&m, (void *)arg, sizeof m)) {
            rc = -EFAULT;
        } else {
            uint64_t off = 0;
            long arc = m.size ? cmdlist_pool_alloc(owner, m.size, &off) : -EINVAL;
            if (arc) {
                rc = arc;
            } else {
                m.offset = off;
                if (__arch_copy_to_user((void *)arg, &m, sizeof m)) {
                    cmdlist_pool_free(owner, off, m.size);
                    rc = -EFAULT;
                } else {
                    rc = 0;
                }
            }
        }
    } else if (op == 0xc0104308UL) {
        struct fl_cmdlist_mem_req m;
        if (__arch_copy_from_user(&m, (void *)arg, sizeof m))
            rc = -EFAULT;
        else {
            cmdlist_pool_free(owner, m.offset, m.size);
            rc = 0;
        }
    }
    if (last_op) {
        static unsigned node_log_count;
        if (node_log_count++ < 64) {
            char msg[160];
            snprintf(msg, sizeof msg,
                     "FL_CMDLIST_NODE op=%c rc=%ld id=%u next=%u type=%u scene=%u size=%u valid=%u dst=%x off=%llx\n",
                     last_op, rc, last_c.id, last_c.append_next_id, last_c.type, last_c.scene_id,
                     last_c.node_size, last_c.valid_payload_size, last_c.dst_addr,
                     (unsigned long long)last_c.offset);
            zx_debug_write(msg, strlen(msg));
        }
    }
    if (rc != -ENOTTY) {
        static unsigned count;
        if (count++ < 48) {
            char msg[80];
            snprintf(msg, sizeof msg, "FL_CMDLIST cmd=%lx rc=%ld\n", op, rc);
            zx_debug_write(msg, strlen(msg));
        }
    } else {
        static unsigned miss_count;
        if (miss_count++ < 32) {
            char msg[96];
            snprintf(msg, sizeof msg, "FL_CMDLIST_MISS cmd=%lx arg=%lx\n", op, (unsigned long)arg);
            zx_debug_write(msg, strlen(msg));
        }
    }
    return rc;
}
