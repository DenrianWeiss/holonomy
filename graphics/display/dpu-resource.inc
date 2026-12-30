// SPDX-License-Identifier: GPL-2.0-only
#include <stddef.h>
// dkmd_res_mgr.h, native ARM64. Linear software scanout resource accounting:
// the board hook still owns hardware resources when installed.
static const struct file dpu_node = {"/dev/graphics/dpu_res", NULL, 0, 0020660};
struct dpu_scene { unsigned user, type; int id, result; };
_Static_assert(sizeof(struct dpu_scene) == 16, "scene_id_info");

struct dpu_opr_type { uint32_t type, count; uint64_t ptr; };
struct dpu_opr_req { int32_t scene_id; uint32_t scene_type; int32_t opr_id, result; };
struct dpu_dma_map {
    int32_t share_fd;
    uint32_t pad;
    uint64_t iova, size;
    uint32_t protect, tail;
};
struct dpu_lb_node { int32_t pool, node; uint32_t used; };
struct dpu_lb_conn { int32_t cur, next; uint32_t used; };
struct dpu_lb_part { int32_t id; uint32_t used; };
struct dpu_lb_req {
    int32_t user, scene, opt;
    uint32_t node_num;
    struct dpu_lb_node nodes[32];
    uint32_t req_scene_num, conn_num;
    struct dpu_lb_conn conns[64];
    uint32_t part_num;
    struct dpu_lb_part parts[4];
};
_Static_assert(sizeof(struct dpu_opr_type) == 16 && sizeof(struct dpu_opr_req) == 16 &&
               sizeof(struct dpu_dma_map) == 32 && offsetof(struct dpu_dma_map, iova) == 8 &&
               sizeof(struct dpu_lb_req) == 1212 && offsetof(struct dpu_lb_req, node_num) == 12 &&
               offsetof(struct dpu_lb_req, req_scene_num) == 400 &&
               offsetof(struct dpu_lb_req, conn_num) == 404 &&
               offsetof(struct dpu_lb_req, part_num) == 1176, "DKMD resource manager ABI");

struct dpu_opr_ent { unsigned used, owner, type, id, busy, scene_id, scene_type; };
#include "iova.h"
static struct dpu_opr_ent dpu_oprs[256];
#ifndef FL_DPU_TEST
#include "cursor.h"
static struct fl_iova_table *dpu_table_map(unsigned *pid) {
    unsigned uid, gid;
    uintptr_t at;
    guest_ids(pid, &uid, &gid);
    if (!*pid || zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                             0, guest_fb, FL_CURSOR_OFFSET + FL_CURSOR_PIXELS, FL_IOVA_BYTES, &at))
        return NULL;
    return (void *)at;
}
static void dpu_table_unmap(struct fl_iova_table *table) {
    zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)table, FL_IOVA_BYTES);
}
#endif
// dkmd_res_mgr.h carries both LBUF ABIs in one ioctl. V1 consumers
// request connections, then merge the returned nodes into a working pool.
// V2 consumers request parts directly. The software backend uses the VDI
// Pool A budget (GetPoolALbNum) for each virtual pool. Physical targets
// use fl_board_dpu_resource and their own chip-specific limits.
enum { LB_POOLS = 4, LB_NODES = 7, LB_BUDGET = 132 };
struct dpu_lb_ent {
    unsigned used, owner, user, scene, reserved;
    unsigned nodes[LB_POOLS][LB_NODES], parts[LB_POOLS];
};
static struct dpu_lb_ent dpu_lbs[128];

// VDI GetLbufConnCalcInfo routes. OPR IDs encode instance in bits 8..15.
// Each byte is a mask of allowed nodes in the corresponding pool.
static uint32_t dpu_lb_route(int cur, int next) {
    if ((unsigned)next > 0x308)
        return 0;
    unsigned ov = (next & 255) == 8;
    switch (cur) {
    case 0:
    case 0x100:
        if (next == 3 || next == 5 || next == 7)
            return 0x500;
        if (next == 8)
            return 1;
        if (next == 0x308)
            return 0;
        // fall through
    case 0x200:
    case 0x300:
        if (next == 1 || next == 0x101)
            return 2;
        if (ov && next != 8)
            return 1;
        return next == 4 || next == 6 || next == 0x104 || next == 0x105 ? 0x500 : 0;
    case 1:
    case 0x101:
        return next == 0x104 || next == 0x105 ? 0x640400 : 0;
    case 3:
        return (ov && next != 0x308) || next == 5 || next == 0x105 ? 0x400000 : 0;
    case 4:
    case 0x104:
        return ov || next == 6 ? (cur == 4 ? 0x40000 : 0x80000) : 0;
    case 5:
    case 0x105:
        if (cur == 5 && next == 0x308)
            return 0;
        return ov || next == 6 ? (cur == 5 ? 0x10000 : 0x20000) : 0;
    case 6:
    case 7:
        return ov ? (cur == 6 ? 0x100000 : 0x200000) : 0;
    case 8:
    case 0x108:
    case 0x208:
    case 0x308:
        if (cur != 0x308 && (next == 5 || next == 0x105))
            return 0x200;
        return cur != 8 && (next == 3 || next == 0x103) ? 0x1000000 : 0;
    default:
        return 0;
    }
}

static unsigned dpu_lb_charge(const struct dpu_lb_ent *e, unsigned pool) {
    unsigned sum = e->parts[pool];
    for (unsigned j = 0; j < LB_NODES; ++j)
        sum += e->nodes[pool][j];
    return sum;
}

// Work on a private copy until all nodes fit and reply copyout succeeds.
static long dpu_lb_apply(unsigned fd, struct dpu_lb_req *r, uintptr_t arg) {
    struct dpu_lb_ent *slot = NULL, *empty = NULL;
    unsigned reserve = r->opt >= 2;
    unsigned left[LB_POOLS] = {LB_BUDGET, LB_BUDGET, LB_BUDGET, LB_BUDGET};
    for (unsigned i = 0; i < sizeof dpu_lbs / sizeof dpu_lbs[0]; ++i) {
        struct dpu_lb_ent *e = &dpu_lbs[i];
        if (!e->used) {
            empty = e;
            continue;
        }
        if (e->owner == fd && e->scene == (unsigned)r->scene && e->user == (unsigned)r->user &&
            e->reserved == reserve) {
            slot = e;
            if (reserve)
                continue;
        }
        for (unsigned p = 0; p < LB_POOLS; ++p)
            left[p] -= dpu_lb_charge(e, p);
    }
    if (r->opt == 3) {
        if (slot)
            slot->used = 0;
        return 0;
    }
    struct dpu_lb_ent next = {.owner = fd, .user = r->user, .scene = r->scene, .reserved = reserve};
    if (slot && !reserve)
        next = *slot;
    if (r->part_num) {
        for (unsigned i = 0; i < r->part_num; ++i) {
            unsigned p = r->parts[i].id, n = r->parts[i].used;
            if (p >= LB_POOLS)
                return -EINVAL;
            if (r->opt == 1) {
                if (n > next.parts[p])
                    return -EINVAL;
                next.parts[p] -= n;
            } else {
                if (n > left[p])
                    return -ENOSPC;
                next.parts[p] += n;
                left[p] -= n;
            }
        }
    } else if (r->opt == 1) {
        for (unsigned i = 0; i < r->node_num; ++i) {
            unsigned p = r->nodes[i].pool, j = r->nodes[i].node, n = r->nodes[i].used;
            if (p >= LB_POOLS || j >= LB_NODES || n > next.nodes[p][j])
                return -EINVAL;
            next.nodes[p][j] -= n;
        }
    } else {
        unsigned granted[LB_POOLS][LB_NODES] = {{0}};
        r->node_num = 0;
        // Service fixed-pool routes before the two flexible routes.
        for (unsigned pass = 0; pass < 2; ++pass) {
            for (unsigned i = 0; i < r->conn_num; ++i) {
                const struct dpu_lb_conn *c = &r->conns[i];
                unsigned n = c->used;
                if (!n || ((c->cur & 255) == 1) != pass)
                    continue;
                uint32_t mask = dpu_lb_route(c->cur, c->next);
                if (!mask)
                    return -EINVAL;
                for (unsigned p = 0; p < LB_POOLS && n; ++p) {
                    unsigned bits = (mask >> (8 * p)) & 127;
                    if (!bits || !left[p])
                        continue;
                    unsigned j = __builtin_ctz(bits);
                    unsigned take = n < left[p] ? n : left[p];
                    granted[p][j] += take;
                    next.nodes[p][j] += take;
                    left[p] -= take;
                    n -= take;
                }
                if (n)
                    return -ENOSPC;
            }
        }
        for (unsigned p = 0; p < LB_POOLS; ++p)
            for (unsigned j = 0; j < LB_NODES; ++j)
                if (granted[p][j])
                    r->nodes[r->node_num++] = (struct dpu_lb_node){p, j, granted[p][j]};
    }
    next.used = 0;
    for (unsigned p = 0; p < LB_POOLS; ++p)
        next.used |= dpu_lb_charge(&next, p) != 0;
    if (!slot)
        slot = empty;
    if (next.used && !slot)
        return -ENOSPC;
    if (!r->part_num && r->opt != 1 && r->node_num && __arch_copy_to_user((void *)arg, r, sizeof *r))
        return -EFAULT;
    if (slot)
        *slot = next;
    return 0;
}

#ifndef FL_DPU_TEST
long fl_board_dpu_resource(zx_handle_t, unsigned, unsigned long, uintptr_t)
    __attribute__((weak));
#endif
static void dpu_clear_owner(unsigned owner) {
    for (unsigned i = 0; i < 256; ++i)
        if (dpu_oprs[i].used && dpu_oprs[i].owner == owner)
            dpu_oprs[i].used = 0;
    unsigned pid;
    struct fl_iova_table *table = fl_board_dpu_resource ? NULL : dpu_table_map(&pid);
    if (table) {
        uint64_t task = fl_iova_task(pid);
        if (fl_iova_lock(table, task, 1)) {
            for (unsigned i = 0; i < FL_IOVA_COUNT; ++i) {
                struct dpu_iova_ent *e = &table->entries[i];
                if (e->task == task && e->owner == owner)
                    e->task = 0;
            }
            fl_iova_unlock(table);
        }
        dpu_table_unmap(table);
    }
    for (unsigned i = 0; i < 128; ++i)
        if (dpu_lbs[i].used && dpu_lbs[i].owner == owner)
            dpu_lbs[i].used = 0;
}
static int dpu_lock(unsigned token, unsigned type) {
    struct hub_range range = {.first=0, .last=0, .description=token, .type=type};
    return hub_ws_lock(guest_fb,&range);
}
static void dpu_release(unsigned fd) {
    if (handles[fd].ws_ofd) {
        dpu_lock(handles[fd].ws_ofd,2);
        handles[fd].ws_ofd=0;
    }
    dpu_clear_owner(description(fd));
    if (description(fd) != fd)
        dpu_clear_owner(fd);
}
static int dpu_find_opr_id(uint32_t id) {
    for (unsigned i = 0; i < 256; ++i)
        if (dpu_oprs[i].used && dpu_oprs[i].id == id)
            return (int)i;
    return -1;
}
static long dpu_opr_init(unsigned fd, uintptr_t arg) {
    struct dpu_opr_type t;
    uint32_t ids[128];
    if (__arch_copy_from_user(&t, (void *)arg, sizeof t))
        return -EFAULT;
    if (!t.count || t.count > 128 || !t.ptr)
        return -EINVAL;
    if (__arch_copy_from_user(ids, (const void *)(uintptr_t)t.ptr, t.count * sizeof ids[0]))
        return -EFAULT;
#ifndef FL_DPU_TEST
    {
        static unsigned init_opr_logs;
        if (++init_opr_logs <= 8) {
            char line[560];
            int n = snprintf(line, sizeof line, "FL_DPU_INIT_OPR type=%u count=%u ids=", t.type, t.count);
            size_t pos = n > 0 ? (size_t)n : 0;
            for (unsigned j = 0; j < t.count && pos + 12 < sizeof line - 2; ++j) {
                n = snprintf(line + pos, sizeof line - pos, "%s%x", j ? "," : "", ids[j]);
                if (n < 0)
                    break;
                pos += (size_t)n;
            }
            if (pos < sizeof line - 1) {
                line[pos++] = '\n';
                zx_debug_write(line, pos);
            }
        }
    }
#endif
    unsigned free_slots = 0;
    for (unsigned i = 0; i < 256; ++i)
        free_slots += !dpu_oprs[i].used;
    unsigned needed = 0;
    for (unsigned j = 0; j < t.count; ++j) {
        if ((int32_t)ids[j] < 0)
            continue;
        int dup = 0;
        for (unsigned k = 0; k < j; ++k)
            if (ids[k] == ids[j])
                dup = 1;
        if (!dup && dpu_find_opr_id(ids[j]) < 0)
            ++needed;
    }
    if (needed > free_slots)
        return -ENOSPC;
    // Mirrors real opr_mgr_init_opr: skip negative and already-registered ids
    // globally, append fresh IDLE entries for the rest.
    for (unsigned j = 0; j < t.count; ++j) {
        if ((int32_t)ids[j] < 0 || dpu_find_opr_id(ids[j]) >= 0)
            continue;
        for (unsigned i = 0; i < 256; ++i)
            if (!dpu_oprs[i].used) {
                dpu_oprs[i] = (struct dpu_opr_ent){.used=1, .owner=fd, .type=t.type, .id=ids[j]};
                break;
            }
    }
    return 0;
}
static long dpu_add_iova(struct dpu_iova_ent *dpu_iovas, uint64_t task, unsigned fd,
                         struct dpu_dma_map *m, const struct fl_dma *dm) {
    if (!m->size || m->size > dm->size || !dm->koid)
        return -EINVAL;
    // gr_dev maps the complete DMA buffer. SDMA has one high byte for
    // the whole object, so even the end address must stay in the same bank.
    if (dm->size > 0xfffff000ULL)
        return -ENOSPC;
    uint64_t span = (dm->size + 4095ULL) & ~4095ULL;
    // Binder imports and dup can give the same VMO different fd numbers.
    // Keep one address per buffer and protection mode, with per-owner refs.
    unsigned slot = FL_IOVA_COUNT;
    uint64_t token = 0;
    for (unsigned i = 0; i < FL_IOVA_COUNT; ++i) {
        struct dpu_iova_ent *e = &dpu_iovas[i];
        if (e->task && e->task != task && fl_iova_retired(e->task))
            e->task = 0;
        if (!e->task) {
            if (slot == FL_IOVA_COUNT)
                slot = i;
            continue;
        }
        if (e->koid != dm->koid || e->size != span || e->protect != m->protect)
            continue;
        token = e->iova;
        if (e->task != task || e->owner != fd)
            continue;
        if (e->refs == UINT32_MAX)
            return -ENOSPC;
        m->iova = token;
        ++e->refs;
        return 0;
    }
    if (slot == FL_IOVA_COUNT)
        return -ENOSPC;
    // Keep the low address word nonzero where possible. Only the largest
    // legal span needs the entire bank except the final guard page.
    uint64_t guard = span == 0xfffff000ULL ? 0 : 4096;
    if (!token) {
        token = (1ULL << 32) + guard;
        for (;;) {
            if (token >> 32 != (token + span) >> 32)
                token = (((token >> 32) + 1) << 32) + guard;
            if (token >= (1ULL << 40))
                return -ENOSPC;
            uint64_t next = token;
            for (unsigned i = 0; i < FL_IOVA_COUNT; ++i) {
                const struct dpu_iova_ent *e = &dpu_iovas[i];
                if (e->task && e->iova < next + span && e->iova + e->size > next)
                    next = e->iova + e->size;
            }
            if (next == token)
                break;
            token = next;
        }
    }
    dpu_iovas[slot] = (struct dpu_iova_ent){0, fd, m->protect, 1, dm->koid, token, span};
    __atomic_store_n(&dpu_iovas[slot].task, task, __ATOMIC_RELEASE);
    m->iova = token;
    return 0;
}
static void dpu_remove_iova(struct fl_iova_table *table, uint64_t task, unsigned fd,
                            const struct dpu_dma_map *m, uint64_t koid) {
    for (unsigned i = 0; i < FL_IOVA_COUNT; ++i) {
        struct dpu_iova_ent *e = &table->entries[i];
        if (e->task == task && e->owner == fd && e->koid == koid &&
            (m->iova ? m->iova == e->iova : m->protect == e->protect)) {
            if (!--e->refs)
                e->task = 0;
            break;
        }
    }
}
static long dpu_map_iova(unsigned fd, uintptr_t arg, int add) {
    struct dpu_dma_map m;
    if (__arch_copy_from_user(&m, (void *)arg, sizeof m))
        return -EFAULT;
    struct fl_dma *dm = dma_by_fd(m.share_fd);
    if (!dm)
        return add ? -EBADF : 0;
    unsigned pid;
    struct fl_iova_table *table = dpu_table_map(&pid);
    if (!table)
        return -ENOMEM;
    long rc = -EAGAIN;
    uint64_t task = fl_iova_task(pid);
    if (fl_iova_lock(table, task, 1)) {
        if (add)
            rc = dpu_add_iova(table->entries, task, fd, &m, dm);
        else {
            dpu_remove_iova(table, task, fd, &m, dm->koid);
            rc = 0;
        }
        fl_iova_unlock(table);
        if (!rc && add && __arch_copy_to_user((void *)arg, &m, sizeof m)) {
            if (fl_iova_lock(table, task, 1)) {
                dpu_remove_iova(table, task, fd, &m, dm->koid);
                fl_iova_unlock(table);
            }
            rc = -EFAULT;
        }
#ifndef FL_DPU_TEST
        static unsigned logged;
        if (dm->size == 512 * 512 * 4 && logged++ < 24) {
            char line[156];
            snprintf(line, sizeof line, "FL_DPU_IOVA pid=%u add=%d dma=%d key=%x/%x rc=%ld\n",
                     pid, add, m.share_fd, (unsigned)(m.iova >> 32), (unsigned)m.iova, rc);
            zx_debug_write(line, strlen(line));
        }
#endif
    }
    dpu_table_unmap(table);
    return rc;
}
static long dpu_call(unsigned fd, unsigned long op, uintptr_t arg) {
    if (fl_board_dpu_resource)
        return fl_board_dpu_resource(guest_fb,fd,op,arg);
    if (op==0xc0085220UL) {
        const unsigned size[2]={FB_WIDTH,FB_HEIGHT};
        return __arch_copy_to_user((void *)arg,size,sizeof size) ? -EFAULT : 0;
    }
    if (op==0xc0085217UL) {
        uint64_t mask;
        if (__arch_copy_from_user(&mask,(void *)arg,sizeof mask))
            return -EFAULT;
        // Real dpu_res_register_types ORs any types mask into process_data->res_types.
        handles[fd].counter |= mask;
        return 0;
    }
    if (op==0xc0085221UL) {
#if FL_HOST_DISPLAY && FL_ONLINE_SCANOUT && FL_DPU_VIRTUAL_V740
        // Opt-in virtual single-screen profile. This VDI enables product
        // composition and operator masks only for DPU_ACCEL_DPUV740.
        // dkmd_res_mgr.h uses the same resource ioctl layouts for both
        // profiles. Keep the same checked OPR, LBUF, scene and IOVA paths.
        // The board hook above always owns hardware version reporting.
        const uint64_t version = (1ULL << 48) | 0x8002ULL;
#else
        // Real kernel CONFIG_DKMD_DPU_VERSION=840: v840/dpu_config.c dpu_config_get_version()
        // returns DPU_ACCEL_DPUV840 = 0x8009 (dkmd_res_mgr.h enum dpu_version_code).
        // hw_type = DPU_HW_TYPE_ASIC at bit 48; soc_type (bit 49) stays 0 (ES default).
        const uint64_t version = (1ULL << 48) | 0x8009ULL;
#endif
        return __arch_copy_to_user((void *)arg,&version,sizeof version) ? -EFAULT : 0;
    }
    if (op==0xc0045225UL) {
        // Real gr_dev_get_product_type returns panel_info->fold_type (0 non-foldable).
        const uint32_t product = 0;
        return __arch_copy_to_user((void *)arg,&product,sizeof product) ? -EFAULT : 0;
    }
    if (op==0x40105210UL)
        return dpu_opr_init(fd, arg);
    if (op==0x40105211UL || op==0x40105212UL) {
        // Real opr_mgr_request_opr_async always returns -1.
        if (op==0x40105212UL)
            return -1;
        struct dpu_opr_req r;
        if (__arch_copy_from_user(&r,(void *)arg,sizeof r))
            return -EFAULT;
        if (r.opr_id < 0)
            return -1;
        int idx = dpu_find_opr_id((uint32_t)r.opr_id);
        if (idx < 0)
            return -1;
        if (dpu_oprs[idx].busy) {
            r.result = -1;
        } else {
            dpu_oprs[idx].busy = 1;
            dpu_oprs[idx].scene_id = (unsigned)r.scene_id;
            dpu_oprs[idx].scene_type = r.scene_type;
            r.result = 0;
        }
        return __arch_copy_to_user((void *)arg,&r,sizeof r) ? -EINVAL : 0;
    }
    if (op==0x40045213UL) {
        uint32_t id;
        if (__arch_copy_from_user(&id,(void *)arg,sizeof id))
            return -EFAULT;
        if (!id)
            return -1;
        int idx = dpu_find_opr_id(id);
        if (idx < 0)
            return -1;
        // Real opr_mgr_release_opr returns the OPR to IDLE without removing it.
        dpu_oprs[idx].busy = 0;
        dpu_oprs[idx].scene_id = (unsigned)-1;
        dpu_oprs[idx].scene_type = (unsigned)-1;
        return 0;
    }
    if (op==0xc0205215UL || op==0xc0205216UL)
        return dpu_map_iova(fd, arg, op==0xc0205215UL);
    if (op==0xc4bc5224UL) {
        struct dpu_lb_req r;
        if (__arch_copy_from_user(&r, (void *)arg, sizeof r))
            return -EFAULT;
        if ((uint32_t)r.user >= 4 || r.scene < 0 || r.opt < 0 || r.opt > 3 ||
            r.node_num > 32 || r.conn_num > 64 || r.part_num > 4)
            return -EINVAL;
#ifndef FL_DPU_TEST
        static unsigned lbuf_log_n;
        if (++lbuf_log_n <= 32) {
            char lmsg[144];
            snprintf(lmsg, sizeof lmsg, "FL_DPU_LBUF opt=%d user=%d scene=%d nodes=%u conn=%u part=%u\n",
                     r.opt, r.user, r.scene, r.node_num, r.conn_num, r.part_num);
            zx_debug_write(lmsg, strlen(lmsg));
        }
#endif
        long result = dpu_lb_apply(fd, &r, arg);
#ifndef FL_DPU_TEST
        if (lbuf_log_n <= 32) {
            char msg[144];
            snprintf(msg, sizeof msg, "FL_DPU_LBUF_RESULT rc=%ld nodes=%u first=%x next=%x units=%u\n",
                     result, r.node_num, r.conn_num ? (unsigned)r.conns[0].cur : 0,
                     r.conn_num ? (unsigned)r.conns[0].next : 0,
                     r.conn_num ? r.conns[0].used : 0);
            zx_debug_write(msg, strlen(msg));
        }
#endif
        return result;
    }
    if (op!=0xc0105218UL && op!=0xc0105219UL)
        return ((op>>8)&255)=='R' ? -EOPNOTSUPP : -ENOTTY;
    if (strcmp(guest_domain(),"u:r:composer_host:s0"))
        return -EACCES;
    struct dpu_scene s;
    if (__arch_copy_from_user(&s,(void *)arg,sizeof s))
        return -EFAULT;
    if (s.type || s.id || s.user!=1)
        return -EOPNOTSUPP;
    static unsigned serial;
    unsigned *token=&handles[fd].ws_ofd;
    int acquire=op==0xc0105218UL;
    if (acquire && *token)
        return -EBUSY;
    if (!acquire && !*token)
        return -ENOENT;
    if (acquire) {
        if (!++serial)
            ++serial;
        int rc=dpu_lock(serial,1);
        if (rc)
            return rc;
        *token=serial;
    }
    s.result=0;
    if (__arch_copy_to_user((void *)arg,&s,sizeof s)) {
        if (acquire)
            dpu_release(fd);
        return -EFAULT;
    }
    if (!acquire) {
        int rc=dpu_lock(*token,2);
        if (rc)
            return rc;
        *token=0;
    }
    return 0;
}
static long dpu_ioctl(unsigned fd, unsigned long op, uintptr_t arg) {
    static unsigned count;
    long rc=dpu_call(description(fd),op,arg);
    if (count++ < 64) {
        char msg[96];
        snprintf(msg,sizeof msg,"FL_DPU_RESOURCE cmd=%lx rc=%ld\n",op,rc);
        zx_debug_write(msg,strlen(msg));
    }
    return rc;
}
