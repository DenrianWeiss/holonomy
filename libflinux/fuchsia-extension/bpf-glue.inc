// SPDX-License-Identifier: GPL-2.0-only
// BPF and bpffs runner glue. Include inside files.c after guest-root.inc so
// handles, fd_find, fd_set_file, description, by_fd, copyout, getpath and fs_info
// are in scope. Map and program contents live in Zircon VMOs mapped into each
// supervisor that holds an fd. A long-lived broker thread (started in the mount
// or first BPF caller, normally PID 1) owns the shared pin namespace and global
// object ID tables. Cross-process broker RPCs use existing hub primitives only:
// hub_binder_reply for a rendezvous socket pair, hub_stage_checked/hub_claim to
// escrow a per-request channel, and Zircon channels to carry VMO handles.
#ifndef FL_BPF_HOST_MOCK
#include <zircon/syscalls.h>
#include <zircon/process.h>
#include <threads.h>
#include <liblinux/fl_port.h>
#include "hub.h"
#endif
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include "bpf-core.h"
#include "bpf-core.c"

// BPF_ERR_* are positive Linux errno numbers. Negate exactly once at
// each failure site, including broker replies and bpffs operations.
#define BPF_GLUE_O_CREAT 0x40U
#define BPF_GLUE_O_EXCL 0x80U
#define BPF_GLUE_O_CLOEXEC 0x80000U
#define BPF_GLUE_O_DIRECTORY 0x10000U
#define BPF_GLUE_O_NOFOLLOW 0x20000U
#define BPF_GLUE_O_PATH 0x200000U
#define BPF_GLUE_O_TMP 0x400000U
#define BPF_GLUE_O_TRUNC 0x200U

#define BPF_OPEN_MAP 1U
#define BPF_OPEN_PROG 2U
#define BPF_OPEN_DIR 3U

#define BPF_GLUE_DEFAULT_MOUNT "/sys/fs/bpf"
#define BPF_GLUE_RENDEZVOUS_ID 0x42504631U /* "BPF1" */
#define BPF_GLUE_BROKER_LOCK_NAME "bpf.pin.broker.v1"
#define BPF_GLUE_MAP_BUDGET_BYTES (64ULL * 1024ULL * 1024ULL)
#define BPF_GLUE_PROG_BUDGET_BYTES (32ULL * 1024ULL * 1024ULL)
#define BPF_BROKER_MAX_OBJS 2048U
#define BPF_BROKER_MAX_MOUNTS 32U
#define BPF_LOCAL_MAX_MOUNTS 32U
#define BPF_RPC_LIST_MAX 64U

#define BPF_GLUE_VMO_RIGHTS (ZX_RIGHT_READ | ZX_RIGHT_WRITE | ZX_RIGHT_MAP | \
                             ZX_RIGHT_DUPLICATE | ZX_RIGHT_TRANSFER | \
                             ZX_RIGHT_GET_PROPERTY | ZX_RIGHT_INSPECT)

static const unsigned char bpf_fd_marker;

typedef struct bpf_open {
    struct file node; /* first: cast between struct file * and bpf_open * */
    uint32_t kind, pad0;
    zx_handle_t vmo; /* owned VMO handle (0 for bpffs dir open) */
    uint64_t vmo_size, mapped_size;
    uint8_t *mapped; /* supervisor VA mapping of VMO */
    bpf_map_view map_view;
    uint64_t obj_id; /* global map_id or prog_id */
    char *owned_path;
} bpf_open_t;

int bpf_node_is(const struct file *file) {
    return file && file->data == &bpf_fd_marker;
}

/* Broker RPC request/reply payloads (channel message bodies). */
enum bpf_rpc_op {
    BPF_RPC_REG_OBJ = 1,
    BPF_RPC_PIN,
    BPF_RPC_OBJ_GET,
    BPF_RPC_UNLINK,
    BPF_RPC_STAT,
    BPF_RPC_LIST,
    BPF_RPC_MKDIR,
    BPF_RPC_GET_OBJ_BY_ID,
    BPF_RPC_GET_MAP_HANDLE,
    BPF_RPC_RELEASE,
    BPF_RPC_NEXT_ID,
    BPF_RPC_MOUNT_ADD,
    BPF_RPC_MOUNT_LIST,
    BPF_RPC_IS_BPF_PATH,
};

#define BPF_RPC_PATH_MAX 512U

typedef struct {
    uint32_t op, kind, flags, open_flags;
    uint32_t map_id, mode, start_id, max_entries;
    uint32_t caller_pid, caller_dirfd;
    uint64_t obj_id, arg, arg2;
    char path[BPF_RPC_PATH_MAX];
} bpf_rpc_req;

typedef struct {
    char root[512];
    uint32_t mode, flags;
} bpf_rpc_mount_entry;

typedef struct {
    int32_t status;
    uint32_t count, kind, is_dir, mode, nlink, id, _pad0;
    uint64_t obj_id, ino, size, arg;
    union {
        bpf_pin_dirent entries[BPF_RPC_LIST_MAX];
        bpf_rpc_mount_entry mounts[BPF_LOCAL_MAX_MOUNTS];
    } u;
} bpf_rpc_reply;

typedef struct {
    uint32_t used, kind, id, pad0;
    zx_handle_t vmo;
    uint64_t vmo_size, mapped_size;
    uint8_t *mapped;
} bpf_broker_obj;

typedef struct bpf_broker {
    mtx_t lock;
    zx_handle_t rx_sock;
    zx_handle_t lock_ch;
    bpf_pin_ns *pins;
    bpf_broker_obj objs[BPF_BROKER_MAX_OBJS];
    uint32_t next_map_id, next_prog_id;
    uint64_t map_bytes, prog_bytes;
    uint32_t mount_count, mount_epoch;
    uint32_t instance;
    bpf_rpc_mount_entry mounts[BPF_BROKER_MAX_MOUNTS];
} bpf_broker_t;

typedef struct {
    uint32_t mount_count;
    bpf_rpc_mount_entry mounts[BPF_LOCAL_MAX_MOUNTS];
    uint32_t cache_count, cache_synced;
    bpf_rpc_mount_entry cache_mounts[BPF_LOCAL_MAX_MOUNTS];
} bpf_local_state_t;

static bpf_local_state_t *bpf_glue_local_state_ptr(void);
static bpf_broker_t *bpf_glue_local_broker_get(void);
static void bpf_glue_local_broker_set(bpf_broker_t *b);
void bpf_close_fd(int fd, const struct file *file);

static int bpf_path_in_root(const char *path, const char *root) {
    if (!path || !root || !root[0])
        return 0;
    size_t n = strlen(root);
    if (n == 1 && root[0] == '/')
        return path[0] == '/';
    return !strncmp(path, root, n) && (!path[n] || path[n] == '/');
}

static int broker_is_mount_root(const bpf_broker_t *b, const char *path) {
    for (uint32_t i = 0; i < b->mount_count; ++i) {
        if (!strcmp(b->mounts[i].root, path))
            return 1;
    }
    return 0;
}

static int broker_is_mount_path(const bpf_broker_t *b, const char *path) {
    for (uint32_t i = 0; i < b->mount_count; ++i) {
        if (bpf_path_in_root(path, b->mounts[i].root))
            return 1;
    }
    return 0;
}

static bpf_broker_obj *broker_find_obj(bpf_broker_t *b, uint32_t kind, uint64_t id) {
    for (uint32_t i = 0; i < BPF_BROKER_MAX_OBJS; ++i) {
        bpf_broker_obj *o = &b->objs[i];
        if (o->used && o->kind == kind && (uint64_t)o->id == id)
            return o;
    }
    return NULL;
}

static void broker_obj_drop(bpf_broker_t *b, bpf_broker_obj *o) {
    if (!o->used)
        return;
    if (o->kind == BPF_OBJ_KIND_MAP) {
        if (b->map_bytes >= o->mapped_size)
            b->map_bytes -= o->mapped_size;
    } else {
        if (b->prog_bytes >= o->mapped_size)
            b->prog_bytes -= o->mapped_size;
    }
    if (o->mapped)
        (void)zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)o->mapped, (size_t)o->mapped_size);
    if (o->vmo)
        (void)zx_handle_close(o->vmo);
    memset(o, 0, sizeof *o);
}

static uint32_t broker_hdr_pin_refs(const bpf_broker_obj *o) {
    if (o->kind == BPF_OBJ_KIND_MAP)
        return ((const bpf_map_hdr *)o->mapped)->pin_refs;
    return ((const bpf_prog_hdr *)o->mapped)->pin_refs;
}

static uint32_t broker_hdr_open_refs(const bpf_broker_obj *o) {
    if (o->kind == BPF_OBJ_KIND_MAP)
        return ((const bpf_map_hdr *)o->mapped)->open_refs;
    return ((const bpf_prog_hdr *)o->mapped)->open_refs;
}

static void broker_hdr_set_refs(bpf_broker_obj *o, uint32_t open_refs, uint32_t pin_refs) {
    if (o->kind == BPF_OBJ_KIND_MAP) {
        bpf_map_hdr *h = (bpf_map_hdr *)o->mapped;
        h->open_refs = open_refs;
        h->pin_refs = pin_refs;
    } else {
        bpf_prog_hdr *h = (bpf_prog_hdr *)o->mapped;
        h->open_refs = open_refs;
        h->pin_refs = pin_refs;
    }
}

static void broker_gc_locked(bpf_broker_t *b) {
    for (uint32_t i = 0; i < BPF_BROKER_MAX_OBJS; ++i) {
        bpf_broker_obj *o = &b->objs[i];
        if (!o->used)
            continue;
        if (!broker_hdr_open_refs(o) && !broker_hdr_pin_refs(o))
            broker_obj_drop(b, o);
    }
}

static bpf_broker_obj *broker_register_vmo_locked(bpf_broker_t *b, uint32_t kind, zx_handle_t vmo, int *rc_out) {
    uint64_t vmo_size = 0;
    *rc_out = -BPF_ERR_EINVAL;
    if (!vmo || !b || (kind != BPF_OBJ_KIND_MAP && kind != BPF_OBJ_KIND_PROG))
        return NULL;
    if (zx_vmo_get_size(vmo, &vmo_size) || !vmo_size)
        return NULL;
    uint64_t page_bytes = (vmo_size + 4095ULL) & ~4095ULL;
    if ((kind == BPF_OBJ_KIND_MAP && b->map_bytes + page_bytes > BPF_GLUE_MAP_BUDGET_BYTES) ||
        (kind == BPF_OBJ_KIND_PROG && b->prog_bytes + page_bytes > BPF_GLUE_PROG_BUDGET_BYTES)) {
        *rc_out = -BPF_ERR_ENOMEM;
        return NULL;
    }
    *rc_out = 0;
    uintptr_t base = 0;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, vmo, 0,
                    (size_t)page_bytes, &base))
        return NULL;
    int valid = 0;
    if (kind == BPF_OBJ_KIND_MAP) {
        bpf_map_view mv;
        valid = !bpf_map_hdr_check((void *)base, vmo_size, &mv) && mv.base != NULL;
    } else {
        const bpf_prog_hdr *ph = (const bpf_prog_hdr *)base;
        valid = vmo_size >= BPF_PROG_INSNS_OFF && ph->magic == BPF_PROG_MAGIC &&
                ph->version == BPF_PROG_VERSION && ph->obj_kind == BPF_OBJ_KIND_PROG &&
                ph->insn_cnt && BPF_PROG_INSNS_OFF + (uint64_t)ph->insn_cnt * 8ULL <= vmo_size;
    }
    if (!valid) {
        (void)zx_vmar_unmap(zx_vmar_root_self(), base, (size_t)page_bytes);
        *rc_out = -BPF_ERR_EINVAL;
        return NULL;
    }
    bpf_broker_obj *slot = NULL;
    for (uint32_t i = 0; i < BPF_BROKER_MAX_OBJS; ++i) {
        if (!b->objs[i].used) {
            slot = &b->objs[i];
            break;
        }
    }
    if (!slot) {
        (void)zx_vmar_unmap(zx_vmar_root_self(), base, (size_t)page_bytes);
        *rc_out = -BPF_ERR_ENOSPC;
        return NULL;
    }
    zx_handle_t dup_vmo = 0;
    if (zx_handle_duplicate(vmo, ZX_RIGHT_SAME_RIGHTS, &dup_vmo)) {
        (void)zx_vmar_unmap(zx_vmar_root_self(), base, (size_t)page_bytes);
        *rc_out = -BPF_ERR_EMFILE;
        return NULL;
    }
    uint32_t id;
    if (kind == BPF_OBJ_KIND_MAP) {
        id = b->next_map_id++;
        bpf_map_hdr *h = (bpf_map_hdr *)base;
        h->id = id;
        b->map_bytes += page_bytes;
    } else {
        id = b->next_prog_id++;
        bpf_prog_hdr *h = (bpf_prog_hdr *)base;
        h->id = id;
        b->prog_bytes += page_bytes;
    }
    slot->used = 1;
    slot->kind = kind;
    slot->id = id;
    slot->vmo = dup_vmo;
    slot->vmo_size = vmo_size;
    slot->mapped_size = page_bytes;
    slot->mapped = (uint8_t *)base;
    *rc_out = 0;
    return slot;
}

static int broker_ensure_mount_dirs_locked(bpf_broker_t *b, const char *root_path, uint32_t mode) {
    char tmp[512];
    size_t n = strlen(root_path);
    if (n >= sizeof tmp)
        return -BPF_ERR_ENAMETOOLONG;
    strcpy(tmp, root_path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p != '/')
            continue;
        *p = 0;
        (void)bpf_pin_mkdir(b->pins, tmp, 0755);
        *p = '/';
    }
    (void)bpf_pin_mkdir(b->pins, tmp, mode & 07777U);
    int idx = -1;
    int rc = bpf_pin_stat(b->pins, tmp, NULL, &idx);
    if (rc == 0 && idx >= 0)
        b->pins->nodes[idx].mode = BPF_PIN_MODE_DIR_BASE | BPF_PIN_S_ISVTX | (mode & 07777U);
    return rc;
}

static void broker_log_get_miss(bpf_broker_t *b, const char *norm, const char *reason,
                                int pin_rc, uint32_t node_kind, uint64_t node_obj_id,
                                uint32_t caller_pid) {
    static unsigned samples[3];
    unsigned ri = !strcmp(reason, "not_mount") ? 0U : !strcmp(reason, "pin_stat") ? 1U : 2U;
    unsigned n = ++samples[ri];
    if (n > 16U)
        return;
    uint32_t key = 2166136261u;
    for (const char *p = norm; *p; ++p)
        key = (key ^ (unsigned char)*p) * 16777619u;
    char line[240];
    int len = snprintf(line, sizeof line,
                       "FL_BPF_GET_MISS reason=%s samples=%u binst=%u path_id=%08x kind=%u oid=%llu pin_rc=%d pid=%u\n",
                       reason, n, b ? b->instance : 0U, key, node_kind,
                       (unsigned long long)node_obj_id, pin_rc, caller_pid);
    if (len > 0)
        zx_debug_write(line, (size_t)len < sizeof line ? (size_t)len : sizeof line - 1);
}

static void broker_dispatch(bpf_broker_t *b, const bpf_rpc_req *req, zx_handle_t in_vmo,
                            bpf_rpc_reply *rep, zx_handle_t *out_vmo) {
    rep->status = -BPF_ERR_EINVAL;
    if (out_vmo)
        *out_vmo = 0;
    if (!b || !req || !rep)
        return;
    rep->arg = b->instance;
    char norm[1024];
    norm[0] = 0;
    switch (req->op) {
    case BPF_RPC_PIN: case BPF_RPC_OBJ_GET: case BPF_RPC_UNLINK: case BPF_RPC_STAT:
    case BPF_RPC_LIST: case BPF_RPC_MKDIR: case BPF_RPC_IS_BPF_PATH:
        if (bpf_pin_path_normalize(req->path, norm, sizeof norm) < 0) {
            rep->status = -BPF_ERR_EINVAL;
            return;
        }
        break;
    case BPF_RPC_MOUNT_ADD:
        if (bpf_pin_path_normalize(req->path, norm, sizeof norm) < 0) {
            rep->status = -BPF_ERR_EINVAL;
            return;
        }
        break;
    default:
        break;
    }

    switch (req->op) {
    case BPF_RPC_REG_OBJ: {
        int rc = 0;
        bpf_broker_obj *o = broker_register_vmo_locked(b, req->kind, in_vmo, &rc);
        if (!o) {
            rep->status = rc ? rc : -BPF_ERR_ENOMEM;
            return;
        }
        rep->status = 0;
        rep->obj_id = o->id;
        rep->id = o->id;
        rep->kind = o->kind;
        rep->size = o->mapped_size;
        return;
    }
    case BPF_RPC_PIN: {
        if (!broker_is_mount_path(b, norm)) {
            rep->status = -BPF_ERR_EPERM;
            return;
        }
        bpf_broker_obj *o = broker_find_obj(b, req->kind, req->obj_id);
        if (!o) {
            rep->status = -BPF_ERR_ENOENT;
            return;
        }
        unsigned pmode = req->mode ? (req->mode & 0777U) : 0600U;
        int rc = bpf_pin_create(b->pins, norm, req->kind, o->id, pmode, NULL);
        if (rc) {
            rep->status = rc;
            return;
        }
        uint32_t pr = broker_hdr_pin_refs(o) + 1U;
        broker_hdr_set_refs(o, broker_hdr_open_refs(o), pr);
        rep->status = 0;
        return;
    }
    case BPF_RPC_OBJ_GET: {
        if (!broker_is_mount_path(b, norm)) {
            broker_log_get_miss(b, norm, "not_mount", 0, 0, 0, req->caller_pid);
            rep->status = -BPF_ERR_ENOENT;
            return;
        }
        bpf_pin_node node;
        memset(&node, 0, sizeof node);
        int rc = bpf_pin_stat(b->pins, norm, &node, NULL);
        if (rc) {
            broker_log_get_miss(b, norm, "pin_stat", rc, 0, 0, req->caller_pid);
            rep->status = rc;
            return;
        }
        if (node.is_dir) {
            rep->status = -BPF_ERR_EINVAL;
            return;
        }
        bpf_broker_obj *o = broker_find_obj(b, node.obj_kind, node.obj_id);
        if (!o) {
            broker_log_get_miss(b, norm, "no_obj", 0, node.obj_kind, node.obj_id, req->caller_pid);
            rep->status = -BPF_ERR_ENOENT;
            return;
        }
        uint32_t open_flags = req->open_flags;
        if (open_flags > 2U) {
            rep->status = -BPF_ERR_EINVAL;
            return;
        }
        if (o->kind == BPF_OBJ_KIND_MAP) {
            uint32_t mf = ((const bpf_map_hdr *)o->mapped)->map_flags;
            if (((mf & BPF_F_RDONLY) && open_flags != 0U) ||
                ((mf & BPF_F_WRONLY) && open_flags != 1U)) {
                rep->status = -BPF_ERR_EACCES;
                return;
            }
        }
        zx_handle_t dup = 0;
        if (zx_handle_duplicate(o->vmo, BPF_GLUE_VMO_RIGHTS, &dup)) {
            rep->status = -BPF_ERR_ENOMEM;
            return;
        }
        broker_hdr_set_refs(o, broker_hdr_open_refs(o) + 1U, broker_hdr_pin_refs(o));
        if (out_vmo)
            *out_vmo = dup;
        else
            (void)zx_handle_close(dup);
        rep->status = 0;
        rep->kind = o->kind;
        rep->obj_id = o->id;
        rep->id = o->id;
        rep->size = o->mapped_size;
        return;
    }
    case BPF_RPC_UNLINK: {
        if (!broker_is_mount_path(b, norm)) {
            rep->status = -38; /* sentinel: outside bpffs */
            return;
        }
        if (broker_is_mount_root(b, norm)) {
            rep->status = -BPF_ERR_EBUSY;
            return;
        }
        int is_rmdir = (req->flags & 0x200U) != 0;
        bpf_pin_node removed;
        memset(&removed, 0, sizeof removed);
        int rc = bpf_pin_unlink(b->pins, norm, is_rmdir, &removed);
        if (rc) {
            rep->status = rc;
            return;
        }
        uint32_t or_after = 0, pr_after = 0;
        if (removed.obj_kind == BPF_OBJ_KIND_MAP || removed.obj_kind == BPF_OBJ_KIND_PROG) {
            bpf_broker_obj *o = broker_find_obj(b, removed.obj_kind, removed.obj_id);
            if (o) {
                uint32_t pr = broker_hdr_pin_refs(o);
                if (pr)
                    --pr;
                or_after = broker_hdr_open_refs(o);
                broker_hdr_set_refs(o, or_after, pr);
                pr_after = pr;
            }
        }
        static unsigned unlink_logs;
        if (++unlink_logs <= 32U) {
            char line[256];
            int ul = snprintf(line, sizeof line,
                              "FL_BPF_UNLINK path=%.120s kind=%u oid=%llu open=%u pin=%u pid=%d dirfd=%d n=%u\n",
                              norm, removed.obj_kind, (unsigned long long)removed.obj_id,
                              or_after, pr_after, (int)req->caller_pid,
                              (int)(int32_t)req->caller_dirfd, unlink_logs);
            if (ul > 0)
                zx_debug_write(line, (size_t)ul < sizeof line ? (size_t)ul : sizeof line - 1);
        }
        rep->status = 0;
        broker_gc_locked(b);
        return;
    }
    case BPF_RPC_STAT: {
        if (!broker_is_mount_path(b, norm)) {
            rep->status = -38; /* sentinel: outside bpffs */
            return;
        }
        bpf_pin_node node;
        int rc = bpf_pin_stat(b->pins, norm, &node, NULL);
        if (rc) {
            rep->status = rc;
            return;
        }
        rep->status = 0;
        rep->mode = node.mode;
        rep->nlink = node.nlink;
        rep->ino = node.ino;
        rep->is_dir = node.is_dir;
        rep->kind = node.obj_kind;
        rep->obj_id = node.obj_id;
        rep->size = 0;
        return;
    }
    case BPF_RPC_LIST: {
        if (!broker_is_mount_path(b, norm)) {
            rep->status = -38;
            return;
        }
        uint32_t max_e = req->max_entries ? req->max_entries : BPF_RPC_LIST_MAX;
        if (max_e > BPF_RPC_LIST_MAX)
            max_e = BPF_RPC_LIST_MAX;
        uint32_t out_n = 0, total = 0;
        int rc = bpf_pin_list(b->pins, norm, req->start_id, rep->u.entries, max_e, &out_n, &total);
        rep->status = rc ? rc : 0;
        rep->count = out_n;
        rep->arg = total;
        return;
    }
    case BPF_RPC_MKDIR: {
        if (!broker_is_mount_path(b, norm)) {
            rep->status = -38;
            return;
        }
        if (broker_is_mount_root(b, norm)) {
            rep->status = -BPF_ERR_EEXIST;
            return;
        }
        rep->status = bpf_pin_mkdir(b->pins, norm, req->mode & 07777U);
        return;
    }
    case BPF_RPC_GET_OBJ_BY_ID: {
        uint32_t open_flags = req->open_flags;
        if (open_flags > 2U || req->flags != 0U) {
            rep->status = -BPF_ERR_EINVAL;
            return;
        }
        bpf_broker_obj *o = broker_find_obj(b, req->kind, req->obj_id);
        if (!o || !o->used) {
            rep->status = -BPF_ERR_ENOENT;
            return;
        }
        zx_handle_t dup = 0;
        if (zx_handle_duplicate(o->vmo, BPF_GLUE_VMO_RIGHTS, &dup)) {
            rep->status = -BPF_ERR_ENOMEM;
            return;
        }
        broker_hdr_set_refs(o, broker_hdr_open_refs(o) + 1U, broker_hdr_pin_refs(o));
        if (out_vmo)
            *out_vmo = dup;
        else
            (void)zx_handle_close(dup);
        rep->status = 0;
        rep->kind = o->kind;
        rep->obj_id = o->id;
        rep->id = o->id;
        rep->size = o->mapped_size;
        return;
    }
    case BPF_RPC_GET_MAP_HANDLE: {
        bpf_broker_obj *o = broker_find_obj(b, BPF_OBJ_KIND_MAP, req->map_id);
        if (!o) {
            rep->status = -BPF_ERR_ENOENT;
            return;
        }
        zx_handle_t dup = 0;
        if (zx_handle_duplicate(o->vmo, BPF_GLUE_VMO_RIGHTS, &dup)) {
            rep->status = -BPF_ERR_ENOMEM;
            return;
        }
        broker_hdr_set_refs(o, broker_hdr_open_refs(o) + 1U, broker_hdr_pin_refs(o));
        if (out_vmo)
            *out_vmo = dup;
        else
            (void)zx_handle_close(dup);
        rep->status = 0;
        rep->size = o->mapped_size;
        return;
    }
    case BPF_RPC_RELEASE: {
        uint32_t kind = req->kind ? req->kind : BPF_OBJ_KIND_MAP;
        bpf_broker_obj *o = broker_find_obj(b, kind, req->obj_id);
        if (o) {
            uint32_t r = broker_hdr_open_refs(o);
            if (r)
                --r;
            broker_hdr_set_refs(o, r, broker_hdr_pin_refs(o));
        }
        rep->status = 0;
        broker_gc_locked(b);
        return;
    }
    case BPF_RPC_NEXT_ID: {
        uint32_t best = UINT32_MAX;
        int found = 0;
        for (uint32_t i = 0; i < BPF_BROKER_MAX_OBJS; ++i) {
            const bpf_broker_obj *o = &b->objs[i];
            if (o->used && o->kind == req->kind && o->id > req->start_id &&
                (!found || o->id < best)) {
                best = o->id;
                found = 1;
            }
        }
        if (!found) {
            rep->status = -BPF_ERR_ENOENT;
            return;
        }
        rep->status = 0;
        rep->obj_id = best;
        rep->id = best;
        return;
    }
    case BPF_RPC_MOUNT_ADD: {
        uint32_t found = UINT32_MAX;
        for (uint32_t i = 0; i < b->mount_count; ++i) {
            if (!strcmp(b->mounts[i].root, norm)) {
                found = i;
                break;
            }
        }
        if (found == UINT32_MAX) {
            if (b->mount_count >= BPF_BROKER_MAX_MOUNTS) {
                rep->status = -BPF_ERR_ENOSPC;
                return;
            }
            found = b->mount_count++;
        }
        b->mounts[found].mode = (req->mode & 07777U) ? (req->mode & 07777U) : 0777U;
        b->mounts[found].flags = req->flags;
        strcpy(b->mounts[found].root, norm);
        int rc = broker_ensure_mount_dirs_locked(b, norm, b->mounts[found].mode);
        b->mount_epoch++;
        rep->status = rc;
        return;
    }
    case BPF_RPC_MOUNT_LIST: {
        rep->status = 0;
        rep->count = b->mount_count;
        uint32_t n = b->mount_count < BPF_LOCAL_MAX_MOUNTS ? b->mount_count : BPF_LOCAL_MAX_MOUNTS;
        rep->count = n;
        rep->arg = b->mount_epoch;
        for (uint32_t i = 0; i < n; ++i)
            rep->u.mounts[i] = b->mounts[i];
        return;
    }
    case BPF_RPC_IS_BPF_PATH: {
        rep->status = broker_is_mount_path(b, norm) ? 0 : -38;
        rep->arg = b->mount_epoch;
        return;
    }
    default:
        rep->status = -BPF_ERR_EINVAL;
        return;
    }
}

#define BPF_RPC_TIMEOUT_NS 10000000000LL

static void bpf_broker_serve_ticket(bpf_broker_t *b, uint64_t ticket) {
    zx_handle_t ch = hub_claim(b->rx_sock, ticket);
    if (!ch)
        return;
    bpf_rpc_req req;
    memset(&req, 0, sizeof req);
    zx_handle_t in_h[4] = {0, 0, 0, 0};
    uint32_t bytes = 0, count = 0;
    int rrc = zx_channel_read(ch, 0, &req, in_h, (uint32_t)sizeof req, 4, &bytes, &count);
    (void)zx_handle_close(ch);
    if (count > 4U)
        count = 4U;
    if (rrc || count < 1U || !in_h[0]) {
        for (uint32_t i = 0; i < count; ++i)
            if (in_h[i])
                (void)zx_handle_close(in_h[i]);
        return;
    }
    zx_handle_t reply_w = in_h[0];
    zx_handle_t in_vmo = count >= 2U ? in_h[1] : 0;

    bpf_rpc_reply *rep = (bpf_rpc_reply *)calloc(1, sizeof *rep);
    zx_handle_t out_vmo = 0;
    if (rep) {
        mtx_lock(&b->lock);
        broker_gc_locked(b);
        broker_dispatch(b, &req, in_vmo, rep, &out_vmo);
        mtx_unlock(&b->lock);
    }
    for (uint32_t i = 1; i < 4U; ++i)
        if (in_h[i])
            (void)zx_handle_close(in_h[i]);

    if (!rep) {
        (void)zx_handle_close(reply_w);
        return;
    }
    uint32_t out_bytes = (uint32_t)offsetof(bpf_rpc_reply, u);
    if (!rep->status && rep->count) {
        if (req.op == BPF_RPC_LIST)
            out_bytes += rep->count * (uint32_t)sizeof(bpf_pin_dirent);
        else if (req.op == BPF_RPC_MOUNT_LIST && rep->count <= BPF_LOCAL_MAX_MOUNTS)
            out_bytes += rep->count * (uint32_t)sizeof(bpf_rpc_mount_entry);
    }
    zx_handle_t out_arr[1] = {out_vmo};
    // The syscall consumes transferred handles even on failure. The
    // sending endpoint itself remains ours on both paths.
    (void)zx_channel_write(reply_w, 0, rep, out_bytes, out_arr, out_vmo ? 1U : 0U);
    (void)zx_handle_close(reply_w);
    free(rep);
}

#ifndef FL_BPF_HOST_MOCK
static int bpf_broker_thread_main(void *arg) {
    bpf_broker_t *b = (bpf_broker_t *)arg;
    for (;;) {
        zx_signals_t observed = 0;
        zx_status_t st = zx_object_wait_one(b->rx_sock, ZX_SOCKET_READABLE | ZX_SOCKET_PEER_CLOSED,
                                             zx_deadline_after(1000000000LL), &observed);
        mtx_lock(&b->lock);
        broker_gc_locked(b);
        mtx_unlock(&b->lock);
        if (st == ZX_ERR_TIMED_OUT)
            continue;
        if (st != ZX_OK) {
            (void)zx_nanosleep(zx_deadline_after(50000000LL));
            continue;
        }
        for (int i = 0; i < 256; ++i) {
            size_t got = 0;
            uint64_t ticket = 0;
            zx_status_t rrc = zx_socket_read(b->rx_sock, 0, &ticket, sizeof ticket, &got);
            if (rrc || got != sizeof ticket)
                break;
            bpf_broker_serve_ticket(b, ticket);
        }
    }
    return 0;
}
#endif

#ifndef FL_BPF_HOST_MOCK
static mtx_t bpf_glue_init_mtx;
static volatile uint32_t bpf_glue_init_mtx_state;
static bpf_broker_t *bpf_glue_local_broker_var;
static bpf_local_state_t bpf_glue_local_state_var;

static void bpf_glue_init_lock(void) {
    uint32_t expected = 0;
    if (__atomic_compare_exchange_n(&bpf_glue_init_mtx_state, &expected, 1U, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        (void)mtx_init(&bpf_glue_init_mtx, mtx_plain);
        __atomic_store_n(&bpf_glue_init_mtx_state, 2U, __ATOMIC_RELEASE);
    } else {
        while (__atomic_load_n(&bpf_glue_init_mtx_state, __ATOMIC_ACQUIRE) != 2U)
            ;
    }
    mtx_lock(&bpf_glue_init_mtx);
}
static void bpf_glue_init_unlock(void) {
    mtx_unlock(&bpf_glue_init_mtx);
}
static bpf_broker_t *bpf_glue_local_broker_get(void) { return bpf_glue_local_broker_var; }
static void bpf_glue_local_broker_set(bpf_broker_t *b) { bpf_glue_local_broker_var = b; }
static bpf_local_state_t *bpf_glue_local_state_ptr(void) { return &bpf_glue_local_state_var; }
#else
static void bpf_glue_init_lock(void);
static void bpf_glue_init_unlock(void);
extern bpf_local_state_t *bpf_mock_local_state;
extern bpf_broker_t *bpf_mock_local_broker;
static bpf_broker_t *bpf_glue_local_broker_get(void) { return bpf_mock_local_broker; }
static void bpf_glue_local_broker_set(bpf_broker_t *b) { bpf_mock_local_broker = b; }
static bpf_local_state_t *bpf_glue_local_state_ptr(void) { return bpf_mock_local_state; }
#endif

static int bpf_glue_ensure_broker(void) {
    bpf_glue_init_lock();
    bpf_broker_t *existing = bpf_glue_local_broker_get();
#ifdef FL_BPF_HOST_MOCK
    if (existing) {
        bpf_glue_init_unlock();
        return 0;
    }
#endif
    zx_handle_t probe = 0;
    int rc = hub_binder_reply(BPF_GLUE_RENDEZVOUS_ID, 1, &probe);
    if (!rc && probe) {
        (void)zx_handle_close(probe);
        bpf_glue_init_unlock();
        return 0;
    }
#ifndef FL_BPF_HOST_MOCK
    // Fork snapshots copy runner statics: an inherited non-NULL broker pointer
    // refers to a private COW snapshot (and handles not present in this child),
    // not the live broker. Only the global hub rendezvous proves liveness.
    if (existing) {
        bpf_glue_local_broker_set(NULL);
        existing = NULL;
    }
#endif

    zx_handle_t lock_ch = hub_endpoint(BPF_GLUE_BROKER_LOCK_NAME, 2);
    if (lock_ch) {
        bpf_broker_t *b = (bpf_broker_t *)calloc(1, sizeof *b);
        if (!b) {
            (void)zx_handle_close(lock_ch);
            bpf_glue_init_unlock();
            return -BPF_ERR_ENOMEM;
        }
        if (mtx_init(&b->lock, mtx_plain) != thrd_success) {
            (void)zx_handle_close(lock_ch);
            free(b);
            bpf_glue_init_unlock();
            return -BPF_ERR_ENOMEM;
        }
        b->pins = (bpf_pin_ns *)calloc(1, sizeof(b->pins[0]));
        if (!b->pins) {
            (void)zx_handle_close(lock_ch);
            free(b);
            bpf_glue_init_unlock();
            return -BPF_ERR_ENOMEM;
        }
        (void)bpf_pin_ns_init(b->pins, 0777);
        b->next_map_id = 1;
        b->next_prog_id = 1;
        b->lock_ch = lock_ch;
        rc = hub_binder_reply(BPF_GLUE_RENDEZVOUS_ID, 0, &b->rx_sock);
        if (rc || !b->rx_sock) {
            (void)zx_handle_close(lock_ch);
            free(b->pins);
            free(b);
            bpf_glue_init_unlock();
            return rc ? rc : -BPF_ERR_ENODEV;
        }
        b->instance = (uint32_t)(((uintptr_t)b >> 4) ^ (uintptr_t)b->rx_sock) | 1U;
#ifdef FL_BPF_HOST_MOCK
        extern bpf_broker_t *bpf_mock_broker_registry[8];
        extern uint32_t bpf_mock_broker_registry_n;
        bpf_mock_broker_registry[bpf_mock_broker_registry_n++] = b;
        bpf_glue_local_broker_set(b);
        bpf_glue_init_unlock();
        return 0;
#else
        thrd_t t;
        if (thrd_create(&t, bpf_broker_thread_main, b) != thrd_success) {
            (void)zx_handle_close(b->rx_sock);
            (void)zx_handle_close(lock_ch);
            free(b->pins);
            free(b);
            bpf_glue_init_unlock();
            return -BPF_ERR_EAGAIN;
        }
        (void)thrd_detach(t);
        bpf_glue_local_broker_set(b);
        bpf_glue_init_unlock();
        return 0;
#endif
    }
    bpf_glue_init_unlock();

    for (int i = 0; i < 200; ++i) {
        (void)zx_nanosleep(zx_deadline_after(20000000LL));
        probe = 0;
        rc = hub_binder_reply(BPF_GLUE_RENDEZVOUS_ID, 1, &probe);
        if (!rc && probe) {
            (void)zx_handle_close(probe);
            return 0;
        }
    }
    return -BPF_ERR_ENODEV;
}

static uint32_t bpf_reply_fixed_bytes(void) {
    return (uint32_t)offsetof(bpf_rpc_reply, u);
}

static int bpf_rpc_call(const bpf_rpc_req *req, zx_handle_t in_vmo,
                        bpf_rpc_reply *rep, zx_handle_t *out_vmo) {
#ifdef FL_BPF_HOST_MOCK
    bpf_broker_t *lb = bpf_glue_local_broker_get();
    if (lb) {
        if (out_vmo)
            *out_vmo = 0;
        mtx_lock(&lb->lock);
        broker_dispatch(lb, req, in_vmo, rep, out_vmo);
        mtx_unlock(&lb->lock);
        return rep->status;
    }
#endif

    int rc = bpf_glue_ensure_broker();
    if (rc)
        return rc;

    zx_handle_t client_sock = 0, req_w = 0, req_e = 0, rep_w = 0, rep_r = 0, in_dup = 0;
    int out = -BPF_ERR_EIO;
    if (hub_binder_reply(BPF_GLUE_RENDEZVOUS_ID, 1, &client_sock) || !client_sock)
        goto fail;

    zx_handle_t req_handles[2] = {0, 0};
    if (in_vmo && zx_handle_duplicate(in_vmo, ZX_RIGHT_SAME_RIGHTS, &in_dup))
        goto fail;
    req_handles[1] = in_dup;
    uint32_t n_handles = in_dup ? 2U : 1U;

    if (zx_channel_create(0, &req_w, &req_e) || zx_channel_create(0, &rep_w, &rep_r))
        goto fail;

    req_handles[0] = rep_w;
    if (zx_channel_write(req_w, 0, req, (uint32_t)sizeof *req, req_handles, n_handles)) {
        rep_w = 0;
        in_dup = 0;
        goto fail;
    }
    rep_w = 0;
    in_dup = 0;
    (void)zx_handle_close(req_w);
    req_w = 0;

    {
        uint64_t ticket = 0;
        int src = hub_stage_checked(client_sock, req_e, &ticket);
        req_e = 0; /* consumed (or closed) by hub_stage_checked */
        if (src || !ticket)
            goto fail;

        size_t written = 0;
        if (zx_socket_write(client_sock, 0, &ticket, sizeof ticket, &written) || written != sizeof ticket) {
            hub_cancel(client_sock, ticket);
            goto fail;
        }

        zx_signals_t observed = 0;
        zx_status_t ws = zx_object_wait_one(rep_r, ZX_CHANNEL_READABLE | ZX_CHANNEL_PEER_CLOSED,
                                             zx_deadline_after(BPF_RPC_TIMEOUT_NS), &observed);
        if (ws || !(observed & ZX_CHANNEL_READABLE)) {
            hub_cancel(client_sock, ticket);
            out = ws == ZX_ERR_TIMED_OUT ? -BPF_ERR_ETIMEDOUT : -BPF_ERR_EIO;
            goto fail;
        }

        zx_handle_t got_h[2] = {0, 0};
        uint32_t rbytes = 0, rcount = 0;
        uint32_t max_rbytes = (req->op == BPF_RPC_LIST || req->op == BPF_RPC_MOUNT_LIST)
                                  ? (uint32_t)sizeof *rep : bpf_reply_fixed_bytes();
        if (zx_channel_read(rep_r, 0, rep, got_h, max_rbytes, 2, &rbytes, &rcount) ||
            rbytes < bpf_reply_fixed_bytes()) {
            for (uint32_t i = 0; i < 2U; ++i)
                if (got_h[i])
                    (void)zx_handle_close(got_h[i]);
            out = -BPF_ERR_EIO;
            goto fail;
        }
        out = rep->status;
        if (!rep->status && out_vmo && rcount >= 1U) {
            *out_vmo = got_h[0];
            got_h[0] = 0;
        } else if (out_vmo) {
            *out_vmo = 0;
        }
        for (uint32_t i = 0; i < 2U; ++i)
            if (got_h[i])
                (void)zx_handle_close(got_h[i]);
    }

    (void)zx_handle_close(rep_r);
    (void)zx_handle_close(client_sock);
    return out;

fail:
    if (client_sock)
        (void)zx_handle_close(client_sock);
    if (req_w)
        (void)zx_handle_close(req_w);
    if (req_e)
        (void)zx_handle_close(req_e);
    if (rep_w)
        (void)zx_handle_close(rep_w);
    if (rep_r)
        (void)zx_handle_close(rep_r);
    if (in_dup)
        (void)zx_handle_close(in_dup);
    if (out_vmo)
        *out_vmo = 0;
    return out < 0 ? out : -BPF_ERR_EIO;
}

static int local_mount_match(const bpf_local_state_t *ls, const char *path) {
    for (uint32_t i = 0; i < ls->mount_count; ++i)
        if (bpf_path_in_root(path, ls->mounts[i].root))
            return 1;
    return 0;
}

static int cache_mount_match(const bpf_local_state_t *ls, const char *path) {
    for (uint32_t i = 0; i < ls->cache_count; ++i)
        if (bpf_path_in_root(path, ls->cache_mounts[i].root))
            return 1;
    return 0;
}

static int bpf_sync_mount_cache(void) {
    bpf_rpc_req req;
    bpf_rpc_reply *rep = (bpf_rpc_reply *)calloc(1, sizeof *rep);
    if (!rep)
        return -BPF_ERR_ENOMEM;
    memset(&req, 0, sizeof req);
    req.op = BPF_RPC_MOUNT_LIST;
    int rc = bpf_rpc_call(&req, 0, rep, NULL);
    bpf_local_state_t *ls = bpf_glue_local_state_ptr();
    if (rc == 0) {
        ls->cache_count = rep->count <= BPF_LOCAL_MAX_MOUNTS ? rep->count : 0;
        for (uint32_t i = 0; i < ls->cache_count; ++i)
            ls->cache_mounts[i] = rep->u.mounts[i];
        ls->cache_synced = 1;
    }
    free(rep);
    return rc;
}

/* Fast pre-filter: avoids any RPC for paths outside known bpffs mount roots. */
static int bpf_maybe_bpffs_path(const char *path) {
    if (!path || path[0] != '/')
        return 0;
    bpf_local_state_t *ls = bpf_glue_local_state_ptr();
    if (local_mount_match(ls, path) || cache_mount_match(ls, path))
        return 1;
    if (!strncmp(path, "/sys/", 5) || !strcmp(path, "/sys")) {
        static uint64_t last_refresh_ns;
        uint64_t now = 0;
        struct timespec ts;
        if (!clock_gettime(CLOCK_MONOTONIC, &ts))
            now = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
        if (!ls->cache_synced || now - last_refresh_ns > 500000000ULL) {
            last_refresh_ns = now;
            if (!bpf_sync_mount_cache() && cache_mount_match(ls, path))
                return 1;
        }
        return cache_mount_match(ls, path);
    }
    return 0;
}

typedef struct {
    int32_t status;
    uint32_t count, kind, is_dir, mode, nlink, id, _pad0;
    uint64_t obj_id, ino, size, arg;
} bpf_rpc_meta;

/* Small RPC helper avoiding large bpf_rpc_reply on stack. */
static void bpf_rpc_fill_meta(const bpf_rpc_reply *rep, bpf_rpc_meta *out) {
    out->status = rep->status;
    out->count = rep->count;
    out->kind = rep->kind;
    out->is_dir = rep->is_dir;
    out->mode = rep->mode;
    out->nlink = rep->nlink;
    out->id = rep->id;
    out->obj_id = rep->obj_id;
    out->ino = rep->ino;
    out->size = rep->size;
    out->arg = rep->arg;
}

static int bpf_rpc_status(const bpf_rpc_req *req, zx_handle_t in_vmo, bpf_rpc_meta *opt_fields) {
    bpf_rpc_reply *rep = (bpf_rpc_reply *)calloc(1, sizeof *rep);
    if (!rep)
        return -BPF_ERR_ENOMEM;
    int rc = bpf_rpc_call(req, in_vmo, rep, NULL);
    if (opt_fields)
        bpf_rpc_fill_meta(rep, opt_fields);
    free(rep);
    return rc;
}

static int bpf_rpc_get_vmo(const bpf_rpc_req *req, zx_handle_t in_vmo, bpf_rpc_meta *opt_fields,
                           zx_handle_t *out_vmo) {
    bpf_rpc_reply *rep = (bpf_rpc_reply *)calloc(1, sizeof *rep);
    if (!rep)
        return -BPF_ERR_ENOMEM;
    zx_handle_t h = 0;
    int rc = bpf_rpc_call(req, in_vmo, rep, &h);
    if (opt_fields)
        bpf_rpc_fill_meta(rep, opt_fields);
    free(rep);
    if (!rc && out_vmo)
        *out_vmo = h;
    else if (h)
        (void)zx_handle_close(h);
    return rc;
}

static bpf_open_t *bpf_open_from_fd(long fd, uint32_t want_kind) {
    if (fd < 0 || fd >= MAXFD)
        return NULL;
    const struct file *f = by_fd(fd);
    if (!bpf_node_is(f))
        return NULL;
    bpf_open_t *o = (bpf_open_t *)f;
    if (want_kind && o->kind != want_kind)
        return NULL;
    return o;
}

static int bpf_fd_free_slot(void) {
    int fd = fd_find(3, 0);
    if (fd >= MAXFD || (unsigned)fd >= guest_nofile_limit())
        return -BPF_ERR_EMFILE;
    return fd;
}

static void bpf_send_release(uint32_t kind, uint64_t obj_id) {
#ifdef FL_BPF_HOST_MOCK
    bpf_broker_t *lb = bpf_glue_local_broker_get();
    if (lb) {
        bpf_rpc_req req;
        memset(&req, 0, sizeof req);
        req.op = BPF_RPC_RELEASE;
        req.kind = kind;
        req.obj_id = obj_id;
        bpf_rpc_reply *rep = (bpf_rpc_reply *)calloc(1, sizeof *rep);
        if (rep) {
            mtx_lock(&lb->lock);
            broker_dispatch(lb, &req, 0, rep, NULL);
            mtx_unlock(&lb->lock);
            free(rep);
        }
        return;
    }
#endif
    /* Client close path: only release if a broker socket already exists; never elect one here. */
    zx_handle_t probe = 0;
    if (hub_binder_reply(BPF_GLUE_RENDEZVOUS_ID, 1, &probe) || !probe)
        return;
    (void)zx_handle_close(probe);
    bpf_rpc_req req;
    memset(&req, 0, sizeof req);
    req.op = BPF_RPC_RELEASE;
    req.kind = kind;
    req.obj_id = obj_id;
    (void)bpf_rpc_status(&req, 0, NULL);
}

/* Wrap an owned map/prog VMO reference in a specified empty guest fd slot. */
static int bpf_wrap_vmo_fd_at(int fd, uint32_t kind, uint64_t obj_id, zx_handle_t vmo,
                              uint32_t f_flags) {
    if (!vmo || fd < 3 || fd >= MAXFD || (unsigned)fd >= guest_nofile_limit() || by_fd(fd))
        return -BPF_ERR_EBADF;
    uint64_t vmo_size = 0;
    if (zx_vmo_get_size(vmo, &vmo_size) || !vmo_size) {
        (void)zx_handle_close(vmo);
        bpf_send_release(kind, obj_id);
        return -BPF_ERR_EINVAL;
    }
    uintptr_t base = 0;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, vmo, 0,
                    (size_t)vmo_size, &base)) {
        (void)zx_handle_close(vmo);
        bpf_send_release(kind, obj_id);
        return -BPF_ERR_ENOMEM;
    }
    bpf_open_t *o = (bpf_open_t *)calloc(1, sizeof *o);
    if (!o) {
        (void)zx_vmar_unmap(zx_vmar_root_self(), base, (size_t)vmo_size);
        (void)zx_handle_close(vmo);
        bpf_send_release(kind, obj_id);
        return -BPF_ERR_ENOMEM;
    }
    o->kind = kind;
    o->vmo = vmo;
    o->vmo_size = vmo_size;
    o->mapped_size = vmo_size;
    o->mapped = (uint8_t *)base;
    o->obj_id = obj_id;
    if (kind == BPF_OPEN_MAP) {
        bpf_map_view mv = {0};
        if (bpf_map_hdr_check(o->mapped, vmo_size, &mv)) {
            (void)zx_vmar_unmap(zx_vmar_root_self(), base, (size_t)vmo_size);
            (void)zx_handle_close(vmo);
            free(o);
            bpf_send_release(kind, obj_id);
            return -BPF_ERR_EINVAL;
        }
        o->map_view = mv;
        o->node.path = "anon_inode:bpf-map";
        o->node.mode = 0100600U;
    } else {
        o->node.path = "anon_inode:bpf-prog";
        o->node.mode = 0100600U;
    }
    o->node.data = &bpf_fd_marker;
    o->node.size = 0;
    fd_set_file((unsigned)fd, &o->node);
    handles[fd].flags = f_flags;
    handles[fd].cloexec = 1; /* Linux BPF fds are O_CLOEXEC by default. */
    handles[fd].pos = 0;
    return fd;
}

/* Wraps an owned map/prog VMO handle in a new guest fd. Takes ownership of vmo. */
static int bpf_wrap_vmo_fd(uint32_t kind, uint64_t obj_id, zx_handle_t vmo, uint32_t f_flags) {
    if (!vmo)
        return -BPF_ERR_EBADF;
    int fd = bpf_fd_free_slot();
    if (fd < 0) {
        (void)zx_handle_close(vmo);
        bpf_send_release(kind, obj_id);
        return fd;
    }
    return bpf_wrap_vmo_fd_at(fd, kind, obj_id, vmo, f_flags);
}

// Fork adds a real broker object reference for the child's description. This
// deliberately is not a raw VMO alias with unchanged open_refs: parent and
// child close independently, and the map must survive until the final close.
int bpf_fork_export(int fd, zx_handle_t *out, uint64_t *obj_id, uint32_t *kind,
                    uint64_t *koid) {
    if (!out || !obj_id || !kind || !koid)
        return -BPF_ERR_EINVAL;
    *out = 0;
    bpf_open_t *o = bpf_open_from_fd(fd, 0);
    if (!o || (o->kind != BPF_OPEN_MAP && o->kind != BPF_OPEN_PROG))
        return -BPF_ERR_EOPNOTSUPP;
    zx_info_handle_basic_t info;
    if (zx_object_get_info(o->vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
        return -BPF_ERR_EBADF;
    bpf_rpc_req req;
    memset(&req, 0, sizeof req);
    req.op = BPF_RPC_GET_OBJ_BY_ID;
    req.kind = o->kind == BPF_OPEN_MAP ? BPF_OBJ_KIND_MAP : BPF_OBJ_KIND_PROG;
    req.obj_id = o->obj_id;
    req.open_flags = handles[description(fd)].flags & 3U;
    int rc = bpf_rpc_get_vmo(&req, 0, NULL, out);
    if (rc)
        return rc;
    *obj_id = o->obj_id;
    *kind = o->kind;
    *koid = info.koid;
    return 0;
}

int bpf_fork_import(unsigned fd, zx_handle_t *part, uint64_t obj_id, uint32_t kind,
                    uint64_t koid, unsigned flags, unsigned cloexec) {
    zx_handle_t vmo = *part;
    if (!vmo || (kind != BPF_OPEN_MAP && kind != BPF_OPEN_PROG) ||
        fd < 3 || fd >= MAXFD || fd >= guest_nofile_limit() || by_fd(fd) || description(fd) != fd)
        return -BPF_ERR_EINVAL;
    zx_info_handle_basic_t info;
    if (zx_object_get_info(vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        info.type != ZX_OBJ_TYPE_VMO || info.koid != koid)
        return -BPF_ERR_EINVAL;
    *part = 0;
    int rc = bpf_wrap_vmo_fd_at((int)fd, kind, obj_id, vmo, flags);
    if (rc < 0)
        return rc;
    handles[fd].flags = flags;
    handles[fd].cloexec = !!cloexec;
    return 0;
}

static int bpf_wrap_dir_fd(const char *dir_path, uint32_t mode, uint32_t open_flags, uint64_t ino) {
    int fd = bpf_fd_free_slot();
    if (fd < 0)
        return fd;
    if ((open_flags & 3U) != 0U && !(open_flags & BPF_GLUE_O_PATH))
        return -BPF_ERR_EISDIR;
    bpf_open_t *o = (bpf_open_t *)calloc(1, sizeof *o);
    if (!o)
        return -BPF_ERR_ENOMEM;
    size_t plen = strlen(dir_path) + 1U;
    o->owned_path = (char *)malloc(plen);
    if (!o->owned_path) {
        free(o);
        return -BPF_ERR_ENOMEM;
    }
    memcpy(o->owned_path, dir_path, plen);
    o->kind = BPF_OPEN_DIR;
    o->node.path = o->owned_path;
    o->node.data = &bpf_fd_marker;
    o->node.size = 0;
    o->node.mode = mode;
    o->obj_id = ino;
    fd_set_file((unsigned)fd, &o->node);
    handles[fd].flags = open_flags;
    handles[fd].cloexec = (open_flags & BPF_GLUE_O_CLOEXEC) ? 1 : 0;
    handles[fd].pos = 0;
    return fd;
}

static void bpf_fill_stat_words(uint64_t *st, uint32_t mode, uint64_t ino, uint32_t nlink,
                                uint64_t size) {
    memset(st, 0, 16 * sizeof(uint64_t));
    st[0] = 0x425046;
    st[1] = ino;
    st[2] = (uint64_t)mode | ((uint64_t)(nlink ? nlink : 1U) << 32);
    st[3] = 0; /* root uid/gid */
    st[6] = size;
    st[7] = 4096;
    st[8] = (size + 511) / 512;
}

static uint32_t bpf_guest_nr_cpus(void) {
    uint32_t n = zx_system_get_num_cpus();
    if (!n)
        n = 4;
    if (n > BPF_MAP_NR_CPUS_MAX)
        n = BPF_MAP_NR_CPUS_MAX;
    return n;
}

static int bpf_map_can_read_fd(bpf_open_t *o, long fd) {
    unsigned d = description((unsigned)fd);
    uint32_t acc = handles[d].flags & 3U;
    bpf_map_hdr *h = (bpf_map_hdr *)o->mapped;
    if (acc == 1U || (h->map_flags & BPF_F_WRONLY))
        return 0;
    return 1;
}

static int bpf_map_can_write_fd(bpf_open_t *o, long fd) {
    unsigned d = description((unsigned)fd);
    uint32_t acc = handles[d].flags & 3U;
    bpf_map_hdr *h = (bpf_map_hdr *)o->mapped;
    if (acc == 0U || (h->map_flags & BPF_F_RDONLY) || h->frozen)
        return 0;
    return 1;
}

/* Convert fd-valued map elements (prog_array / map-in-map) between guest fds and IDs. */
static int bpf_fdval_store(bpf_open_t *map_o, uint8_t *val_buf) {
    uint32_t mt = ((bpf_map_hdr *)map_o->mapped)->map_type;
    uint32_t fdv = 0;
    memcpy(&fdv, val_buf, sizeof fdv);
    if (mt == BPF_MAP_TYPE_PROG_ARRAY) {
        bpf_open_t *po = bpf_open_from_fd((int)(int32_t)fdv, BPF_OPEN_PROG);
        if (!po)
            return -BPF_ERR_EBADF;
        uint32_t pid = ((bpf_prog_hdr *)po->mapped)->id;
        memcpy(val_buf, &pid, sizeof pid);
        return 0;
    }
    if (mt == BPF_MAP_TYPE_ARRAY_OF_MAPS || mt == BPF_MAP_TYPE_HASH_OF_MAPS) {
        bpf_open_t *mo = bpf_open_from_fd((int)(int32_t)fdv, BPF_OPEN_MAP);
        if (!mo)
            return -BPF_ERR_EBADF;
        uint32_t mid = ((bpf_map_hdr *)mo->mapped)->id;
        memcpy(val_buf, &mid, sizeof mid);
        return 0;
    }
    return 0;
}

static int bpf_fdval_expand(bpf_open_t *map_o, uint8_t *val_buf) {
    uint32_t mt = ((bpf_map_hdr *)map_o->mapped)->map_type;
    if (mt != BPF_MAP_TYPE_PROG_ARRAY && mt != BPF_MAP_TYPE_ARRAY_OF_MAPS &&
        mt != BPF_MAP_TYPE_HASH_OF_MAPS)
        return 0;
    uint32_t oid = 0;
    memcpy(&oid, val_buf, sizeof oid);
    uint32_t want_kind = mt == BPF_MAP_TYPE_PROG_ARRAY ? BPF_OBJ_KIND_PROG : BPF_OBJ_KIND_MAP;
    if (!oid)
        return -BPF_ERR_ENOENT;
    bpf_rpc_req req;
    bpf_rpc_meta fields;
    zx_handle_t vh = 0;
    memset(&req, 0, sizeof req);
    req.op = BPF_RPC_GET_OBJ_BY_ID;
    req.kind = want_kind;
    req.obj_id = oid;
    req.open_flags = 2;
    int rc = bpf_rpc_get_vmo(&req, 0, &fields, &vh);
    if (rc)
        return rc;
    int fd = bpf_wrap_vmo_fd(want_kind == BPF_OBJ_KIND_PROG ? BPF_OPEN_PROG : BPF_OPEN_MAP,
                             fields.obj_id, vh, 2);
    if (fd < 0)
        return fd;
    memcpy(val_buf, &fd, sizeof fd);
    return 0;
}

static int bpf_handle_elem_command(unsigned long cmd, const bpf_attr_t *a, long attr_ptr, size_t attr_size) {
    (void)attr_ptr;
    (void)attr_size;
    if (cmd == BPF_MAP_CREATE) {
        uint64_t need_bytes = 0;
        uint32_t nr_cpus = bpf_guest_nr_cpus();
        int rc = bpf_map_check_create_bytes(&a->map_create, nr_cpus, &need_bytes);
        if (rc)
            return rc;
        uint32_t mt = a->map_create.map_type;
        if (mt == BPF_MAP_TYPE_ARRAY_OF_MAPS || mt == BPF_MAP_TYPE_HASH_OF_MAPS) {
            if (!bpf_open_from_fd((int)a->map_create.inner_map_fd, BPF_OPEN_MAP))
                return -BPF_ERR_EBADF;
        }
        uint32_t f_flags = 2;
        if (a->map_create.map_flags & BPF_F_RDONLY)
            f_flags = 0;
        else if (a->map_create.map_flags & BPF_F_WRONLY)
            f_flags = 1;

        int free_fd_check = bpf_fd_free_slot();
        if (free_fd_check < 0)
            return free_fd_check;
        uint64_t vmo_size = (need_bytes + 4095ULL) & ~4095ULL;
        zx_handle_t vmo = 0;
        if (zx_vmo_create((size_t)vmo_size, 0, &vmo))
            return -BPF_ERR_ENOMEM;
        uintptr_t base = 0;
        if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, vmo, 0,
                        (size_t)vmo_size, &base)) {
            (void)zx_handle_close(vmo);
            return -BPF_ERR_ENOMEM;
        }
        rc = bpf_map_hdr_init((uint8_t *)base, vmo_size, &a->map_create, 0, nr_cpus);
        if (rc) {
            (void)zx_vmar_unmap(zx_vmar_root_self(), base, (size_t)vmo_size);
            (void)zx_handle_close(vmo);
            return rc;
        }
        bpf_rpc_req req;
        memset(&req, 0, sizeof req);
        req.op = BPF_RPC_REG_OBJ;
        req.kind = BPF_OBJ_KIND_MAP;
        bpf_rpc_meta fields;
        memset(&fields, 0, sizeof fields);
        rc = bpf_rpc_status(&req, vmo, &fields);
        if (rc) {
            (void)zx_vmar_unmap(zx_vmar_root_self(), base, (size_t)vmo_size);
            (void)zx_handle_close(vmo);
            return rc;
        }
        uint32_t obj_id = (uint32_t)fields.obj_id;
        /* Drop temporary mapping and wrap once cleanly (open_refs stays 1 from hdr_init). */
        (void)zx_vmar_unmap(zx_vmar_root_self(), base, (size_t)vmo_size);
        int wfd = bpf_wrap_vmo_fd(BPF_OPEN_MAP, obj_id, vmo, f_flags);
        if (wfd < 0)
            return wfd;
        return wfd;
    }

    uint32_t mfd = a->elem.map_fd;
    if ((int32_t)mfd < 0 || (long)(int32_t)mfd >= MAXFD || !by_fd((long)(int32_t)mfd))
        return -BPF_ERR_EBADF;
    bpf_open_t *o = bpf_open_from_fd((long)(int32_t)mfd, BPF_OPEN_MAP);
    if (!o)
        return -BPF_ERR_EINVAL;
    if (handles[description((unsigned)(int32_t)mfd)].flags & BPF_GLUE_O_PATH)
        return -BPF_ERR_EBADF;
    bpf_map_hdr *h = (bpf_map_hdr *)o->mapped;
    uint32_t ks = h->key_size, vs = bpf_map_syscall_value_bytes(&o->map_view);
    uint8_t keybuf[BPF_MAX_KEY_SIZE];
    uint8_t small_val[512];

    if (cmd == BPF_MAP_LOOKUP_ELEM) {
        if (!bpf_map_can_read_fd(o, (int32_t)mfd))
            return -BPF_ERR_EPERM;
        if (a->elem.flags != 0)
            return -BPF_ERR_EINVAL;
        if (ks && __arch_copy_from_user(keybuf, (const void *)(uintptr_t)a->elem.key, ks))
            return -BPF_ERR_EFAULT;
        if (!ks)
            memset(keybuf, 0, sizeof keybuf);
        uint8_t *vbuf = vs <= sizeof small_val ? small_val : (uint8_t *)malloc(vs);
        if (!vbuf)
            return -BPF_ERR_ENOMEM;
        int rc = bpf_map_lookup(&o->map_view, keybuf, vbuf, a->elem.flags);
        int expanded_fd = -1;
        if (!rc && vs == 4U) {
            /* Expand stored program/map ID into an fd for FD-valued maps. */
            int erc = bpf_fdval_expand(o, vbuf);
            if (erc) {
                rc = erc;
            } else {
                uint32_t mt = h->map_type;
                if (mt == BPF_MAP_TYPE_PROG_ARRAY || mt == BPF_MAP_TYPE_ARRAY_OF_MAPS ||
                    mt == BPF_MAP_TYPE_HASH_OF_MAPS)
                    memcpy(&expanded_fd, vbuf, sizeof expanded_fd);
            }
        }
        if (!rc && copyout((long)a->elem.value, vbuf, vs) < 0) {
            rc = -BPF_ERR_EFAULT;
            if (expanded_fd >= 0) {
                const struct file *nf = by_fd(expanded_fd);
                if (nf && bpf_node_is(nf)) {
                    fd_clear((unsigned)expanded_fd);
                    bpf_close_fd(expanded_fd, nf);
                }
            }
        }
        if (vbuf != small_val)
            free(vbuf);
        return rc;
    }
    if (cmd == BPF_MAP_UPDATE_ELEM) {
        if (!bpf_map_can_write_fd(o, (int32_t)mfd))
            return -BPF_ERR_EPERM;
        if (ks && __arch_copy_from_user(keybuf, (const void *)(uintptr_t)a->elem.key, ks))
            return -BPF_ERR_EFAULT;
        if (!ks)
            memset(keybuf, 0, sizeof keybuf);
        uint8_t *vbuf = vs <= sizeof small_val ? small_val : (uint8_t *)malloc(vs);
        if (!vbuf)
            return -BPF_ERR_ENOMEM;
        int rc = 0;
        if (__arch_copy_from_user(vbuf, (const void *)(uintptr_t)a->elem.value, vs)) {
            rc = -BPF_ERR_EFAULT;
        } else {
            uint32_t mt = h->map_type;
            int is_fdval = mt == BPF_MAP_TYPE_PROG_ARRAY || mt == BPF_MAP_TYPE_ARRAY_OF_MAPS ||
                           mt == BPF_MAP_TYPE_HASH_OF_MAPS;
            if (is_fdval)
                rc = bpf_fdval_store(o, vbuf);
            if (!rc)
                rc = bpf_map_update(&o->map_view, keybuf, vbuf, a->elem.flags);
        }
        if (vbuf != small_val)
            free(vbuf);
        return rc;
    }
    if (cmd == BPF_MAP_DELETE_ELEM) {
        if (!bpf_map_can_write_fd(o, (int32_t)mfd))
            return -BPF_ERR_EPERM;
        if (a->elem.flags != 0)
            return -BPF_ERR_EINVAL;
        if (ks && __arch_copy_from_user(keybuf, (const void *)(uintptr_t)a->elem.key, ks))
            return -BPF_ERR_EFAULT;
        return bpf_map_delete(&o->map_view, keybuf, 0);
    }
    if (cmd == BPF_MAP_GET_NEXT_KEY) {
        if (!bpf_map_can_read_fd(o, (int32_t)mfd))
            return -BPF_ERR_EPERM;
        if (a->elem.flags != 0)
            return -BPF_ERR_EINVAL;
        const void *kptr = NULL;
        if (a->elem.key) {
            if (__arch_copy_from_user(keybuf, (const void *)(uintptr_t)a->elem.key, ks))
                return -BPF_ERR_EFAULT;
            kptr = keybuf;
        }
        uint8_t nextbuf[BPF_MAX_KEY_SIZE];
        int rc = bpf_map_get_next_key(&o->map_view, kptr, nextbuf);
        if (rc)
            return rc;
        if (copyout((long)a->elem.next_key, nextbuf, ks) < 0)
            return -BPF_ERR_EFAULT;
        return 0;
    }
    if (cmd == BPF_MAP_LOOKUP_AND_DELETE_ELEM) {
        if (!bpf_map_can_read_fd(o, (int32_t)mfd) || !bpf_map_can_write_fd(o, (int32_t)mfd))
            return -BPF_ERR_EPERM;
        if (a->elem.flags != 0)
            return -BPF_ERR_EINVAL;
        if (ks && __arch_copy_from_user(keybuf, (const void *)(uintptr_t)a->elem.key, ks))
            return -BPF_ERR_EFAULT;
        uint8_t *vbuf = vs <= sizeof small_val ? small_val : (uint8_t *)malloc(vs);
        if (!vbuf)
            return -BPF_ERR_ENOMEM;
        int rc = bpf_map_lookup_and_delete(&o->map_view, keybuf, vbuf, a->elem.flags);
        if (!rc && copyout((long)a->elem.value, vbuf, vs) < 0)
            rc = -BPF_ERR_EFAULT;
        if (vbuf != small_val)
            free(vbuf);
        return rc;
    }
    if (cmd == BPF_MAP_FREEZE) {
        if (!bpf_map_can_write_fd(o, (int32_t)mfd))
            return -BPF_ERR_EPERM;
        return bpf_map_freeze(&o->map_view);
    }
    return -BPF_ERR_EINVAL;
}

static int bpf_handle_batch_command(unsigned long cmd, const bpf_attr_t *a, uintptr_t user_attr) {
    if (a->batch.flags != 0)
        return -BPF_ERR_EINVAL;
    uint64_t ef = a->batch.elem_flags;
    if ((cmd == BPF_MAP_UPDATE_BATCH && ((ef & ~7ULL) || (ef & BPF_F_LOCK) || (ef & 3U) > BPF_EXIST)) ||
        (cmd != BPF_MAP_UPDATE_BATCH && ef != 0))
        return -BPF_ERR_EINVAL;

    long bfm = (long)(int32_t)a->batch.map_fd;
    if (bfm < 0 || bfm >= MAXFD || !by_fd(bfm))
        return -BPF_ERR_EBADF;
    bpf_open_t *o = bpf_open_from_fd(bfm, BPF_OPEN_MAP);
    if (!o)
        return -BPF_ERR_EINVAL;
    long mfd = (long)(int32_t)a->batch.map_fd;
    if (handles[description((unsigned)mfd)].flags & BPF_GLUE_O_PATH)
        return -BPF_ERR_EBADF;
    int has_read = cmd == BPF_MAP_LOOKUP_BATCH || cmd == BPF_MAP_LOOKUP_AND_DELETE_BATCH;
    int has_write = cmd != BPF_MAP_LOOKUP_BATCH;
    if (has_read && !bpf_map_can_read_fd(o, mfd))
        return -BPF_ERR_EPERM;
    if (has_write && !bpf_map_can_write_fd(o, mfd))
        return -BPF_ERR_EPERM;

    uint32_t max_count = a->batch.count;
    if (!max_count)
        return 0;
    uint32_t ks = ((bpf_map_hdr *)o->mapped)->key_size;
    uint32_t vs = bpf_map_syscall_value_bytes(&o->map_view);
    uint32_t chunk_cap = 64U;
    if (vs) {
        uint32_t by_bytes = (1024U * 1024U) / vs;
        if (by_bytes && by_bytes < chunk_cap)
            chunk_cap = by_bytes;
        if (!by_bytes)
            chunk_cap = 1U;
    }
    if (chunk_cap && ks > 0 && ks * chunk_cap > (256U * 1024U))
        chunk_cap = (256U * 1024U) / ks ? (256U * 1024U) / ks : 1U;
    size_t kbytes = (size_t)ks * chunk_cap + 8U, vbytes = (size_t)vs * chunk_cap + 8U;
    uint8_t *kb = (uint8_t *)malloc(kbytes);
    uint8_t *vb = (uint8_t *)malloc(vbytes);
    if (!kb || !vb) {
        free(kb);
        free(vb);
        return -BPF_ERR_ENOMEM;
    }

    uint32_t done_total = 0;
    int rc = 0;
    size_t count_off = offsetof(bpf_attr_t, batch.count);

    if (cmd == BPF_MAP_UPDATE_BATCH || cmd == BPF_MAP_DELETE_BATCH) {
        for (; done_total < max_count;) {
            uint32_t c = max_count - done_total;
            if (c > chunk_cap)
                c = chunk_cap;
            uint32_t c_done = 0;
            uintptr_t ku = a->batch.keys + (uint64_t)done_total * ks;
            uintptr_t vu = a->batch.values + (uint64_t)done_total * vs;
            if (__arch_copy_from_user(kb, (const void *)ku, (size_t)ks * c)) {
                rc = -BPF_ERR_EFAULT;
                break;
            }
            if (cmd == BPF_MAP_UPDATE_BATCH) {
                if (__arch_copy_from_user(vb, (const void *)vu, (size_t)vs * c)) {
                    rc = -BPF_ERR_EFAULT;
                    break;
                }
                rc = bpf_map_batch_update(&o->map_view, kb, vb, c, ef, &c_done);
            } else {
                rc = bpf_map_batch_delete(&o->map_view, kb, c, &c_done);
            }
            done_total += c_done;
            if (rc)
                break;
        }
        if (copyout((long)(user_attr + count_off), &done_total, sizeof done_total) < 0)
            rc = -BPF_ERR_EFAULT;
        free(kb);
        free(vb);
        return rc;
    }

    uint8_t cursor[512], last_key[512];
    const uint8_t *cur_ptr = NULL;
    if (a->batch.in_batch) {
        if (__arch_copy_from_user(cursor, (const void *)(uintptr_t)a->batch.in_batch, ks)) {
            free(kb);
            free(vb);
            return -BPF_ERR_EFAULT;
        }
        cur_ptr = cursor;
    }
    for (; done_total < max_count;) {
        uint32_t c = max_count - done_total;
        if (c > chunk_cap)
            c = chunk_cap;
        uint32_t c_done = 0;
        int lrc = bpf_map_batch_lookup(&o->map_view, cur_ptr, last_key, kb, vb, c, &c_done,
                                       cmd == BPF_MAP_LOOKUP_AND_DELETE_BATCH ? 1 : 0);
        if (c_done) {
            uintptr_t ku = a->batch.keys + (uint64_t)done_total * ks;
            uintptr_t vu = a->batch.values + (uint64_t)done_total * vs;
            if (__arch_copy_to_user((void *)ku, kb, (size_t)ks * c_done) ||
                __arch_copy_to_user((void *)vu, vb, (size_t)vs * c_done)) {
                done_total += c_done;
                rc = -BPF_ERR_EFAULT;
                break;
            }
            memcpy(cursor, last_key, ks);
            cur_ptr = cursor;
            done_total += c_done;
        }
        if (lrc) {
            rc = lrc;
            break;
        }
        if (!c_done) {
            rc = -BPF_ERR_ENOENT;
            break;
        }
    }
    if (done_total > 0 && rc != -BPF_ERR_EFAULT && a->batch.out_batch) {
        if (copyout((long)a->batch.out_batch, cursor, ks) < 0)
            rc = -BPF_ERR_EFAULT;
    } else if (done_total > 0 && !a->batch.out_batch) {
        rc = -BPF_ERR_EFAULT;
    }
    if (copyout((long)(user_attr + count_off), &done_total, sizeof done_total) < 0)
        rc = -BPF_ERR_EFAULT;
    free(kb);
    free(vb);
    return rc;
}

static int bpf_glue_prog_map_fd_cb(void *ctx, uint32_t map_fd, uint32_t *map_id_out,
                                   uint32_t *mt, uint32_t *ks, uint32_t *vs) {
    (void)ctx;
    bpf_open_t *mo = bpf_open_from_fd((long)(int32_t)map_fd, BPF_OPEN_MAP);
    if (!mo)
        return -BPF_ERR_EBADF;
    const bpf_map_hdr *h = (const bpf_map_hdr *)mo->mapped;
    *map_id_out = h->id;
    *mt = h->map_type;
    *ks = h->key_size;
    *vs = h->value_size;
    return 0;
}

static uint64_t bpf_glue_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int bpf_read_license(uintptr_t uptr, char *out, size_t cap) {
    if (!uptr || cap < 2U)
        return -BPF_ERR_EFAULT;
    for (size_t i = 0; i < cap; ++i) {
        char c = 0;
        if (__arch_copy_from_user(&c, (const void *)(uptr + i), 1))
            return -BPF_ERR_EFAULT;
        out[i] = c;
        if (!c)
            return i == 0 ? -BPF_ERR_EINVAL : 0;
    }
    return -BPF_ERR_EINVAL;
}

static int bpf_handle_prog_load(const bpf_attr_t *a, uintptr_t user_attr, size_t attr_size) {
    uint32_t log_level = a->prog_load.log_level, log_size = a->prog_load.log_size;
    uint64_t log_buf = a->prog_load.log_buf;
    if ((log_buf != 0) != (log_size != 0))
        return -BPF_ERR_EINVAL;
    if (log_level && (!log_buf || !log_size || log_size > (16U << 20)))
        return -BPF_ERR_EINVAL;
    if (!log_level && log_buf)
        return -BPF_ERR_EINVAL;

    char lic[65];
    int lrc = bpf_read_license(a->prog_load.license, lic, sizeof lic);
    if (lrc)
        return lrc;
    int nrc = bpf_validate_obj_name(a->prog_load.prog_name);
    if (nrc)
        return nrc;
    uint32_t insn_cnt = a->prog_load.insn_cnt;
    if (!insn_cnt || a->prog_load.insns == 0)
        return insn_cnt ? -BPF_ERR_EFAULT : -BPF_ERR_EINVAL;
    if (insn_cnt > BPF_PROG_MAX_INSNS)
        return -BPF_ERR_E2BIG;
    if (a->prog_load.prog_type == 0 || a->prog_load.prog_type > 31)
        return -BPF_ERR_EINVAL;

    int pre_fd = bpf_fd_free_slot();
    if (pre_fd < 0)
        return pre_fd;

    size_t ins_bytes = (size_t)insn_cnt * sizeof(bpf_insn_t);
    bpf_insn_t *src_ins = (bpf_insn_t *)malloc(ins_bytes);
    bpf_insn_t *dst_ins = (bpf_insn_t *)malloc(ins_bytes);
    size_t log_cap = log_size ? (log_size < 65536U ? log_size : 65536U) : 256U;
    char *klog = (char *)calloc(1, log_cap + 1U);
    if (!src_ins || !dst_ins || !klog) {
        free(src_ins);
        free(dst_ins);
        free(klog);
        return -BPF_ERR_ENOMEM;
    }
    int vrc = 0;
    if (__arch_copy_from_user(src_ins, (const void *)(uintptr_t)a->prog_load.insns, ins_bytes)) {
        vrc = -BPF_ERR_EFAULT;
    }
    uint32_t map_ids[BPF_PROG_MAX_MAPS], map_cnt = 0;
    size_t log_len = 0;
    if (!vrc)
        vrc = bpf_prog_verify(src_ins, insn_cnt, a->prog_load.prog_type, a->prog_load.prog_flags,
                              NULL, bpf_glue_prog_map_fd_cb, dst_ins, map_ids, &map_cnt,
                              klog, log_cap, &log_len);
    if (log_buf) {
        uint32_t true_size = log_len ? (uint32_t)log_len : 1U;
        size_t copy_n = log_len ? log_len : 1U;
        if (copy_n > log_size)
            copy_n = log_size;
        if (klog && log_cap)
            klog[copy_n ? copy_n - 1U : 0] = 0;
        if (copy_n && __arch_copy_to_user((void *)(uintptr_t)log_buf, klog, copy_n))
            vrc = -BPF_ERR_EFAULT;
        if (attr_size >= offsetof(bpf_attr_t, prog_load.log_true_size) + 4U &&
            copyout((long)(user_attr + offsetof(bpf_attr_t, prog_load.log_true_size)),
                    &true_size, sizeof true_size) < 0)
            vrc = -BPF_ERR_EFAULT;
    }
    if (vrc) {
        free(src_ins);
        free(dst_ins);
        free(klog);
        return vrc;
    }
    free(src_ins);
    free(klog);

    uint64_t vmo_size = ((uint64_t)BPF_PROG_INSNS_OFF + ins_bytes + 4095ULL) & ~4095ULL;
    zx_handle_t vmo = 0;
    if (zx_vmo_create((size_t)vmo_size, 0, &vmo)) {
        free(dst_ins);
        return -BPF_ERR_ENOMEM;
    }
    uintptr_t base = 0;
    if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, vmo, 0,
                    (size_t)vmo_size, &base)) {
        (void)zx_handle_close(vmo);
        free(dst_ins);
        return -BPF_ERR_ENOMEM;
    }
    bpf_prog_hdr *ph = (bpf_prog_hdr *)base;
    memset(ph, 0, sizeof *ph);
    ph->magic = BPF_PROG_MAGIC;
    ph->version = BPF_PROG_VERSION;
    ph->obj_kind = BPF_OBJ_KIND_PROG;
    ph->prog_type = a->prog_load.prog_type;
    ph->insn_cnt = insn_cnt;
    ph->prog_flags = a->prog_load.prog_flags;
    ph->expected_attach_type = a->prog_load.expected_attach_type;
    ph->open_refs = 1;
    ph->map_cnt = map_cnt;
    memcpy(ph->map_ids, map_ids, map_cnt * sizeof(uint32_t));
    ph->license_gpl = strstr(lic, "GPL") ? 1U : 0U;
    memcpy(ph->name, a->prog_load.prog_name, BPF_OBJ_NAME_LEN);
    ph->load_time_ns = bpf_glue_now_ns();
    ph->verified = 1;
    ph->verified_insns = insn_cnt;
    unsigned pid_num = 0, uid = 0, gid = 0;
    guest_ids(&pid_num, &uid, &gid);
    ph->uid = uid;
    bpf_prog_tag_bytes(dst_ins, insn_cnt, ph->tag);
    memcpy((uint8_t *)base + BPF_PROG_INSNS_OFF, dst_ins, ins_bytes);
    free(dst_ins);

    bpf_rpc_req req;
    bpf_rpc_meta fields;
    memset(&req, 0, sizeof req);
    req.op = BPF_RPC_REG_OBJ;
    req.kind = BPF_OBJ_KIND_PROG;
    int rc = bpf_rpc_status(&req, vmo, &fields);
    (void)zx_vmar_unmap(zx_vmar_root_self(), base, (size_t)vmo_size);
    if (rc) {
        (void)zx_handle_close(vmo);
        return rc;
    }
    return bpf_wrap_vmo_fd(BPF_OPEN_PROG, fields.obj_id, vmo, 2);
}

static int bpf_resolve_obj_path(uintptr_t upath, uint32_t file_flags, int32_t path_fd,
                                char *norm, size_t norm_sz) {
    char raw[512];
    int rc = getpath(raw, upath);
    if (rc)
        return rc < 0 ? rc : -BPF_ERR_EFAULT;
    if (!raw[0])
        return -BPF_ERR_ENOENT;
    // Resolve paths in the caller's root and mount view, exactly like
    // openat on the same pin. Only canonical backing names enter the RPC.
    int dir = file_flags & BPF_F_PATH_FD ? path_fd : -100;
    rc = fs_view->root[0] ? rooted_path(dir, raw, 1) : resolve_at(dir, raw);
    if (!rc && !fs_view->root[0])
        rc = expand_links(raw, 1);
    return rc ? rc : bpf_pin_path_normalize(raw, norm, norm_sz);
}

static void bpf_pin_sample(unsigned op, const char *norm, int rc) {
    static unsigned samples[2];
    unsigned n = ++samples[op == BPF_RPC_PIN];
    if (n > 16 && (n & (n - 1)))
        return;
    uint32_t key = 2166136261u;
    for (; *norm; ++norm)
        key = (key ^ (unsigned char)*norm) * 16777619u;
    char msg[96];
    snprintf(msg, sizeof msg, "FL_BPFFS op=%s path_id=%08x rc=%d n=%u\n",
             op == BPF_RPC_PIN ? "pin" : "get", key, rc, n);
    zx_debug_write(msg, strlen(msg));
}

static int bpf_handle_obj_pin(const bpf_attr_t *a) {
    if (a->obj.file_flags & ~(uint32_t)BPF_F_PATH_FD)
        return -BPF_ERR_EINVAL;
    if (!(a->obj.file_flags & BPF_F_PATH_FD) && a->obj.path_fd != 0)
        return -BPF_ERR_EINVAL;
    char norm[1024];
    int rc = bpf_resolve_obj_path(a->obj.pathname, a->obj.file_flags, a->obj.path_fd, norm, sizeof norm);
    if (rc)
        return rc;
    bpf_open_t *o = bpf_open_from_fd((long)(int32_t)a->obj.bpf_fd, 0);
    if (!o || (o->kind != BPF_OPEN_MAP && o->kind != BPF_OPEN_PROG))
        return -BPF_ERR_EINVAL;
    if (handles[description((unsigned)(int32_t)a->obj.bpf_fd)].flags & BPF_GLUE_O_PATH)
        return -BPF_ERR_EINVAL;
    bpf_rpc_req req;
    memset(&req, 0, sizeof req);
    req.op = BPF_RPC_PIN;
    req.kind = o->kind == BPF_OPEN_MAP ? BPF_OBJ_KIND_MAP : BPF_OBJ_KIND_PROG;
    req.obj_id = o->obj_id;
    req.mode = o->node.mode & 0777U;
    memcpy(req.path, norm, strlen(norm) + 1U);
    bpf_rpc_meta pin_meta;
    memset(&pin_meta, 0, sizeof pin_meta);
    rc = bpf_rpc_status(&req, 0, &pin_meta);
    bpf_pin_sample(req.op, norm, rc);
    if (rc != 0) {
        static unsigned pin_fails;
        unsigned pn = ++pin_fails;
        if (pn <= 32U || !(pn & (pn - 1))) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            char line[600];
            int ln = snprintf(line, sizeof line,
                              "FL_BPF_OBJ_PIN_FAIL pid=%u rc=%d n=%u path=%.500s\n",
                              pid, rc, pn, norm);
            if (ln > 0)
                zx_debug_write(line, (size_t)ln < sizeof line ? (size_t)ln : sizeof line - 1);
        }
    }
    static unsigned pin_paths;
    if (rc == 0 && pin_paths++ < 32) {
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        char line[600];
        int ln = snprintf(line, sizeof line, "FL_BPF_OBJ_PIN pid=%u binst=%llu path=%.500s\n",
                          pid, (unsigned long long)pin_meta.arg, norm);
        if (ln > 0)
            zx_debug_write(line, (size_t)ln < sizeof line ? (size_t)ln : sizeof line - 1);
    }
    return rc;
}

static int bpf_handle_obj_get(const bpf_attr_t *a) {
    if (a->obj.bpf_fd != 0)
        return -BPF_ERR_EINVAL;
    if (a->obj.file_flags & ~((uint32_t)BPF_OBJ_FLAG_MASK | (uint32_t)BPF_F_PATH_FD))
        return -BPF_ERR_EINVAL;
    if ((a->obj.file_flags & BPF_F_RDONLY) && (a->obj.file_flags & BPF_F_WRONLY))
        return -BPF_ERR_EINVAL;
    if (!(a->obj.file_flags & BPF_F_PATH_FD) && a->obj.path_fd != 0)
        return -BPF_ERR_EINVAL;
    char norm[1024];
    int rc = bpf_resolve_obj_path(a->obj.pathname, a->obj.file_flags, a->obj.path_fd, norm, sizeof norm);
    if (rc)
        return rc;
    uint32_t f_flags = 2;
    if (a->obj.file_flags & BPF_F_RDONLY)
        f_flags = 0;
    else if (a->obj.file_flags & BPF_F_WRONLY)
        f_flags = 1;

    bpf_rpc_req req;
    bpf_rpc_meta fields;
    memset(&req, 0, sizeof req);
    req.op = BPF_RPC_OBJ_GET;
    req.open_flags = f_flags;
    unsigned opid = 0, ouid = 0, ogid = 0;
    guest_ids(&opid, &ouid, &ogid);
    req.caller_pid = opid;
    memcpy(req.path, norm, strlen(norm) + 1U);
    zx_handle_t vmo = 0;
    rc = bpf_rpc_get_vmo(&req, 0, &fields, &vmo);
    bpf_pin_sample(req.op, norm, rc);
    if (rc) {
        static unsigned obj_misses;
        unsigned n = ++obj_misses;
        if (n <= 48 || !(n & (n - 1))) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            char line[640];
            int ln = snprintf(line, sizeof line,
                              "FL_BPF_OBJ_GET_MISS cmd=%u pid=%u rc=%d n=%u binst=%llu path=%.500s\n",
                              (unsigned)BPF_OBJ_GET, pid, rc, n, (unsigned long long)fields.arg, norm);
            if (ln > 0)
                zx_debug_write(line, (size_t)ln < sizeof line ? (size_t)ln : sizeof line - 1);
        }
        return rc;
    }
    uint32_t kind = fields.kind == BPF_OBJ_KIND_PROG ? BPF_OPEN_PROG : BPF_OPEN_MAP;
    return bpf_wrap_vmo_fd(kind, fields.obj_id, vmo, f_flags);
}

static int bpf_handle_info_by_fd(const bpf_attr_t *a, uintptr_t user_attr, size_t attr_size) {
    bpf_open_t *o = bpf_open_from_fd((long)(int32_t)a->info.bpf_fd, 0);
    if (!o || (o->kind != BPF_OPEN_MAP && o->kind != BPF_OPEN_PROG))
        return -BPF_ERR_EBADFD;
    uint32_t info_len = a->info.info_len;
    uintptr_t info_ptr = (uintptr_t)a->info.info;
    if (!info_len)
        return 0;
    if (!info_ptr)
        return -BPF_ERR_EFAULT;

    if (o->kind == BPF_OPEN_MAP) {
        bpf_map_info_t mi;
        memset(&mi, 0, sizeof mi);
        uint32_t copy_len = info_len < sizeof mi ? info_len : (uint32_t)sizeof mi;
        if (__arch_copy_from_user(&mi, (const void *)info_ptr, copy_len))
            return -BPF_ERR_EFAULT;
        const bpf_map_hdr *h = (const bpf_map_hdr *)o->mapped;
        mi.type = h->map_type;
        mi.id = h->id;
        mi.key_size = h->key_size;
        mi.value_size = h->value_size;
        mi.max_entries = h->max_entries;
        mi.map_flags = h->map_flags;
        memcpy(mi.name, h->map_name, BPF_OBJ_NAME_LEN);
        if (__arch_copy_to_user((void *)info_ptr, &mi, copy_len))
            return -BPF_ERR_EFAULT;
        if (copyout((long)(user_attr + offsetof(bpf_attr_t, info.info_len)), &copy_len, sizeof copy_len) < 0)
            return -BPF_ERR_EFAULT;
        (void)attr_size;
        return 0;
    }

    bpf_prog_info_t pi;
    memset(&pi, 0, sizeof pi);
    uint32_t copy_len = info_len < sizeof pi ? info_len : (uint32_t)sizeof pi;
    if (__arch_copy_from_user(&pi, (const void *)info_ptr, copy_len))
        return -BPF_ERR_EFAULT;
    const bpf_prog_hdr *ph = (const bpf_prog_hdr *)o->mapped;
    pi.type = ph->prog_type;
    pi.id = ph->id;
    memcpy(pi.tag, ph->tag, BPF_TAG_SIZE);
    memcpy(pi.name, ph->name, BPF_OBJ_NAME_LEN);
    pi.load_time = ph->load_time_ns;
    pi.run_cnt = ph->run_cnt;
    pi.run_time_ns = ph->run_time_ns;
    pi.verified_insns = ph->verified_insns;
    pi.flags_word = ph->license_gpl ? 1U : 0U;
    uint64_t user_ins_ptr = pi.xlated_prog_insns, user_map_ids_ptr = pi.map_ids;
    uint32_t user_ins_cap = pi.xlated_prog_len, user_map_cap = pi.nr_map_ids;
    uint32_t full_ins_bytes = ph->insn_cnt * (uint32_t)sizeof(bpf_insn_t);
    pi.xlated_prog_len = full_ins_bytes;
    pi.nr_map_ids = ph->map_cnt;
    if (user_ins_cap && user_ins_ptr) {
        uint32_t n = user_ins_cap < full_ins_bytes ? user_ins_cap : full_ins_bytes;
        const uint8_t *ins_ptr = o->mapped + BPF_PROG_INSNS_OFF;
        if (__arch_copy_to_user((void *)(uintptr_t)user_ins_ptr, ins_ptr, n))
            return -BPF_ERR_EFAULT;
    }
    if (user_map_ids_ptr && user_map_cap && ph->map_cnt) {
        uint32_t n = user_map_cap < ph->map_cnt ? user_map_cap : ph->map_cnt;
        if (__arch_copy_to_user((void *)(uintptr_t)user_map_ids_ptr, ph->map_ids, n * sizeof(uint32_t)))
            return -BPF_ERR_EFAULT;
    }
    if (__arch_copy_to_user((void *)info_ptr, &pi, copy_len))
        return -BPF_ERR_EFAULT;
    if (copyout((long)(user_attr + offsetof(bpf_attr_t, info.info_len)), &copy_len, sizeof copy_len) < 0)
        return -BPF_ERR_EFAULT;
    return 0;
}

static int bpf_handle_get_next_id(const bpf_attr_t *a, uintptr_t user_attr, int is_map) {
    if (a->id.start_id >= 0x7fffffffU)
        return -BPF_ERR_EINVAL;
    bpf_rpc_req req;
    bpf_rpc_meta fields;
    memset(&req, 0, sizeof req);
    req.op = BPF_RPC_NEXT_ID;
    req.kind = is_map ? BPF_OBJ_KIND_MAP : BPF_OBJ_KIND_PROG;
    req.start_id = a->id.start_id;
    int rc = bpf_rpc_status(&req, 0, &fields);
    if (rc)
        return rc;
    uint32_t next_id = (uint32_t)fields.obj_id;
    if (copyout((long)(user_attr + offsetof(bpf_attr_t, id.next_id)), &next_id, sizeof next_id) < 0)
        return -BPF_ERR_EFAULT;
    return 0;
}

static int bpf_handle_get_fd_by_id(const bpf_attr_t *a, int is_map) {
    if (a->id.next_id != 0)
        return -BPF_ERR_EINVAL;
    uint32_t of = a->id.open_flags, f_flags = 2;
    if (of == BPF_F_RDONLY)
        f_flags = 0;
    else if (of == BPF_F_WRONLY)
        f_flags = 1;
    else if (of != 0)
        return -BPF_ERR_EINVAL;
    bpf_rpc_req req;
    bpf_rpc_meta fields;
    memset(&req, 0, sizeof req);
    req.op = BPF_RPC_GET_OBJ_BY_ID;
    req.kind = is_map ? BPF_OBJ_KIND_MAP : BPF_OBJ_KIND_PROG;
    req.obj_id = is_map ? a->id.map_id : a->id.prog_id;
    req.open_flags = f_flags;
    zx_handle_t vmo = 0;
    int rc = bpf_rpc_get_vmo(&req, 0, &fields, &vmo);
    if (rc)
        return rc;
    return bpf_wrap_vmo_fd(is_map ? BPF_OPEN_MAP : BPF_OPEN_PROG, fields.obj_id, vmo, f_flags);
}

typedef struct {
    uint32_t count;
    uint32_t map_ids[BPF_PROG_MAX_MAPS];
    bpf_map_view views[BPF_PROG_MAX_MAPS];
    uint8_t *mapped[BPF_PROG_MAX_MAPS];
    uint64_t vmo_size[BPF_PROG_MAX_MAPS];
    zx_handle_t vmo[BPF_PROG_MAX_MAPS];
} bpf_run_map_ctx;

static void bpf_glue_release_run_maps(bpf_run_map_ctx *c) {
    for (uint32_t i = 0; i < c->count; ++i) {
        if (c->mapped[i])
            (void)zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)c->mapped[i], (size_t)c->vmo_size[i]);
        if (c->vmo[i])
            (void)zx_handle_close(c->vmo[i]);
        if (c->map_ids[i])
            bpf_send_release(BPF_OBJ_KIND_MAP, c->map_ids[i]);
    }
    memset(c, 0, sizeof *c);
}

static int bpf_glue_prepare_run_maps(const uint32_t *map_ids, uint32_t map_cnt, bpf_run_map_ctx *c) {
    memset(c, 0, sizeof *c);
    for (uint32_t i = 0; i < map_cnt; ++i) {
        bpf_rpc_req req;
        bpf_rpc_meta fields;
        memset(&req, 0, sizeof req);
        req.op = BPF_RPC_GET_MAP_HANDLE;
        req.map_id = map_ids[i];
        zx_handle_t vh = 0;
        int rc = bpf_rpc_get_vmo(&req, 0, &fields, &vh);
        if (rc) {
            bpf_glue_release_run_maps(c);
            return rc;
        }
        uint64_t vsz = 0;
        if (zx_vmo_get_size(vh, &vsz) || !vsz) {
            (void)zx_handle_close(vh);
            bpf_send_release(BPF_OBJ_KIND_MAP, map_ids[i]);
            bpf_glue_release_run_maps(c);
            return -BPF_ERR_EINVAL;
        }
        uintptr_t base = 0;
        if (zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, vh, 0,
                        (size_t)vsz, &base)) {
            (void)zx_handle_close(vh);
            bpf_send_release(BPF_OBJ_KIND_MAP, map_ids[i]);
            bpf_glue_release_run_maps(c);
            return -BPF_ERR_ENOMEM;
        }
        bpf_map_view mv = {0};
        if (bpf_map_hdr_check((void *)base, vsz, &mv)) {
            (void)zx_vmar_unmap(zx_vmar_root_self(), base, (size_t)vsz);
            (void)zx_handle_close(vh);
            bpf_send_release(BPF_OBJ_KIND_MAP, map_ids[i]);
            bpf_glue_release_run_maps(c);
            return -BPF_ERR_EINVAL;
        }
        c->map_ids[c->count] = map_ids[i];
        c->views[c->count] = mv;
        c->mapped[c->count] = (uint8_t *)base;
        c->vmo_size[c->count] = vsz;
        c->vmo[c->count] = vh;
        c->count++;
    }
    return 0;
}

static int bpf_glue_run_get_map_view(void *user_ctx, uint32_t map_id, bpf_map_view *view_out) {
    bpf_run_map_ctx *c = (bpf_run_map_ctx *)user_ctx;
    for (uint32_t i = 0; i < c->count; ++i) {
        if (c->map_ids[i] == map_id) {
            *view_out = c->views[i];
            return 0;
        }
    }
    return -BPF_ERR_ENOENT;
}

static uint64_t bpf_glue_test_pid_tgid(void *ctx) {
    (void)ctx;
    unsigned pid = 0, uid = 0, gid = 0;
    guest_ids(&pid, &uid, &gid);
    return ((uint64_t)pid << 32) | pid;
}

static uint64_t bpf_glue_test_uid_gid(void *ctx) {
    (void)ctx;
    unsigned pid = 0, uid = 0, gid = 0;
    guest_ids(&pid, &uid, &gid);
    return (uint64_t)uid | ((uint64_t)gid << 32);
}

static int bpf_handle_prog_test_run(const bpf_attr_t *a, uintptr_t user_attr, size_t attr_size) {
    if (a->test.flags & ~1U)
        return -BPF_ERR_EINVAL;
    if ((a->test.ctx_size_in && !a->test.ctx_in) || (!a->test.ctx_size_in && a->test.ctx_in))
        return -BPF_ERR_EINVAL;
    if ((a->test.ctx_size_out && !a->test.ctx_out) || (!a->test.ctx_size_out && a->test.ctx_out))
        return -BPF_ERR_EINVAL;
    long pfd = (long)(int32_t)a->test.prog_fd;
    bpf_open_t *o = bpf_open_from_fd(pfd, BPF_OPEN_PROG);
    if (!o || (handles[description((unsigned)pfd)].flags & BPF_GLUE_O_PATH))
        return -BPF_ERR_EBADF;
    uint32_t data_in_sz = a->test.data_size_in, data_out_cap = a->test.data_size_out;
    uint32_t ctx_in_sz = a->test.ctx_size_in, ctx_out_cap = a->test.ctx_size_out;
    if (data_in_sz > (1U << 20) || data_out_cap > (1U << 20) || ctx_in_sz > (1U << 20) || ctx_out_cap > (1U << 20))
        return -BPF_ERR_E2BIG;
    if (data_in_sz && !a->test.data_in)
        return -BPF_ERR_EFAULT;

    uint8_t *data_in_k = (uint8_t *)calloc(1, data_in_sz ? data_in_sz : 1U);
    uint8_t *ctx_in_k = (uint8_t *)calloc(1, ctx_in_sz ? ctx_in_sz : 1U);
    uint8_t *data_out_k = (uint8_t *)calloc(1, data_out_cap ? data_out_cap : 1U);
    uint8_t *ctx_out_k = (uint8_t *)calloc(1, ctx_out_cap ? ctx_out_cap : 1U);
    if (!data_in_k || !ctx_in_k || !data_out_k || !ctx_out_k) {
        free(data_in_k); free(ctx_in_k); free(data_out_k); free(ctx_out_k);
        return -BPF_ERR_ENOMEM;
    }
    int rc = 0;
    if (data_in_sz && __arch_copy_from_user(data_in_k, (const void *)(uintptr_t)a->test.data_in, data_in_sz))
        rc = -BPF_ERR_EFAULT;
    if (!rc && ctx_in_sz && __arch_copy_from_user(ctx_in_k, (const void *)(uintptr_t)a->test.ctx_in, ctx_in_sz))
        rc = -BPF_ERR_EFAULT;
    if (rc) {
        free(data_in_k); free(ctx_in_k); free(data_out_k); free(ctx_out_k);
        return rc;
    }

    const bpf_prog_hdr *ph = (const bpf_prog_hdr *)o->mapped;
    bpf_run_map_ctx maps_ctx;
    rc = bpf_glue_prepare_run_maps(ph->map_ids, ph->map_cnt, &maps_ctx);
    if (rc) {
        free(data_in_k); free(ctx_in_k); free(data_out_k); free(ctx_out_k);
        return rc;
    }
    bpf_exec_env env;
    memset(&env, 0, sizeof env);
    env.user_ctx = &maps_ctx;
    env.get_map_view = bpf_glue_run_get_map_view;
    env.pid_tgid = bpf_glue_test_pid_tgid;
    env.uid_gid = bpf_glue_test_uid_gid;
    env.cpu_index = a->test.cpu;

    uint32_t data_size_out_v = data_out_cap, ctx_size_out_v = ctx_out_cap, run_rv = 0, duration = 0;
    int run_rc = bpf_prog_test_run_mem(o->mapped, o->mapped_size, &env,
                                       data_in_k, data_in_sz, data_out_k, &data_size_out_v,
                                       ctx_in_sz ? (const void *)ctx_in_k : NULL, ctx_in_sz,
                                       ctx_out_cap ? ctx_out_k : NULL, ctx_out_cap ? &ctx_size_out_v : NULL,
                                       a->test.repeat, &run_rv, &duration);
    bpf_glue_release_run_maps(&maps_ctx);
    free(data_in_k);
    free(ctx_in_k);

    if (data_out_cap && a->test.data_out) {
        uint32_t n = data_out_cap < data_size_out_v ? data_out_cap : data_size_out_v;
        if (n && __arch_copy_to_user((void *)(uintptr_t)a->test.data_out, data_out_k, n) && !run_rc)
            run_rc = -BPF_ERR_EFAULT;
    }
    if (ctx_out_cap && a->test.ctx_out) {
        uint32_t n = ctx_out_cap < ctx_size_out_v ? ctx_out_cap : ctx_size_out_v;
        if (n && __arch_copy_to_user((void *)(uintptr_t)a->test.ctx_out, ctx_out_k, n) && !run_rc)
            run_rc = -BPF_ERR_EFAULT;
    }
    free(data_out_k);
    free(ctx_out_k);

    bpf_attr_t out_a = *a;
    out_a.test.retval = run_rv;
    out_a.test.data_size_out = data_size_out_v;
    out_a.test.duration = duration;
    if (ctx_out_cap)
        out_a.test.ctx_size_out = ctx_size_out_v;
    size_t wb = attr_size < BPF_ATTR_SIZE ? attr_size : BPF_ATTR_SIZE;
    if (wb && __arch_copy_to_user((void *)user_attr, &out_a, wb))
        return -BPF_ERR_EFAULT;
    return run_rc;
}

long guest_bpf(unsigned long cmd, uintptr_t attr, size_t size) {
    uint32_t sz32 = (uint32_t)size;
    if (sz32 > BPF_ATTR_MAX_SYSCALL_SIZE)
        return -BPF_ERR_E2BIG;
    bpf_attr_t a;
    memset(&a, 0, sizeof a);
    if (sz32) {
        if (!attr)
            return -BPF_ERR_EFAULT;
        size_t first = sz32 < BPF_ATTR_SIZE ? sz32 : (size_t)BPF_ATTR_SIZE;
        if (__arch_copy_from_user(a.raw, (const void *)attr, first))
            return -BPF_ERR_EFAULT;
    }
    if (sz32 > BPF_ATTR_SIZE) {
        size_t off = BPF_ATTR_SIZE;
        uint8_t tail[256];
        while (off < sz32) {
            size_t chunk = sz32 - off;
            if (chunk > sizeof tail)
                chunk = sizeof tail;
            if (__arch_copy_from_user(tail, (const void *)(attr + off), chunk))
                return -BPF_ERR_EFAULT;
            for (size_t i = 0; i < chunk; ++i)
                if (tail[i])
                    return -BPF_ERR_E2BIG;
            off += chunk;
        }
    }
    int crc = bpf_check_attr_unused(a.raw, (unsigned)cmd);
    if (crc)
        return crc;

    switch (cmd) {
    case BPF_MAP_CREATE:
    case BPF_MAP_LOOKUP_ELEM:
    case BPF_MAP_UPDATE_ELEM:
    case BPF_MAP_DELETE_ELEM:
    case BPF_MAP_GET_NEXT_KEY:
    case BPF_MAP_LOOKUP_AND_DELETE_ELEM:
    case BPF_MAP_FREEZE:
        return bpf_handle_elem_command(cmd, &a, (long)attr, sz32);
    case BPF_MAP_LOOKUP_BATCH:
    case BPF_MAP_LOOKUP_AND_DELETE_BATCH:
    case BPF_MAP_UPDATE_BATCH:
    case BPF_MAP_DELETE_BATCH:
        return bpf_handle_batch_command(cmd, &a, attr);
    case BPF_PROG_LOAD:
        return bpf_handle_prog_load(&a, attr, sz32);
    case BPF_OBJ_PIN:
        return bpf_handle_obj_pin(&a);
    case BPF_OBJ_GET:
        return bpf_handle_obj_get(&a);
    case BPF_OBJ_GET_INFO_BY_FD:
        return bpf_handle_info_by_fd(&a, attr, sz32);
    case BPF_PROG_TEST_RUN:
        return bpf_handle_prog_test_run(&a, attr, sz32);
    case BPF_PROG_GET_NEXT_ID:
    case BPF_MAP_GET_NEXT_ID:
        return bpf_handle_get_next_id(&a, attr, cmd == BPF_MAP_GET_NEXT_ID);
    case BPF_PROG_GET_FD_BY_ID:
    case BPF_MAP_GET_FD_BY_ID:
        return bpf_handle_get_fd_by_id(&a, cmd == BPF_MAP_GET_FD_BY_ID);
    default:
        return cmd > BPF_PROG_BIND_MAP ? -BPF_ERR_EINVAL : -BPF_ERR_EOPNOTSUPP;
    }
}

void bpf_close_fd(int fd, const struct file *file) {
    if (!bpf_node_is(file))
        return;
    FOR_OPEN_FD(int, i, 0) {
        if (i != fd && handles[i].file == file)
            return;
    }
    bpf_open_t *o = (bpf_open_t *)file;
    if (o->kind == BPF_OPEN_MAP || o->kind == BPF_OPEN_PROG)
        bpf_send_release(o->kind, o->obj_id);
    if (o->mapped)
        (void)zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)o->mapped, (size_t)o->mapped_size);
    if (o->vmo)
        (void)zx_handle_close(o->vmo);
    free(o->owned_path);
    free(o);
}

static uint64_t bpf_ino_for_dir_path(const char *path) {
    uint64_t h = 1469598103934665603ULL;
    for (const char *p = path ? path : ""; *p; ++p) {
        h ^= (unsigned char)*p;
        h *= 1099511628211ULL;
    }
    return h ? h : 1;
}

static size_t bpf_pack_dirent(uint8_t *dst, uint64_t ino, uint64_t off, const char *name, uint8_t type) {
    size_t nlen = strlen(name);
    size_t reclen = (19U + nlen + 8U) & ~7U;
    memset(dst, 0, reclen);
    uint64_t ino_le = ino, off_le = off;
    uint16_t rlen16 = (uint16_t)reclen;
    memcpy(dst, &ino_le, 8);
    memcpy(dst + 8, &off_le, 8);
    memcpy(dst + 16, &rlen16, 2);
    dst[18] = type;
    memcpy(dst + 19, name, nlen);
    return reclen;
}

long bpf_fd(const struct file *file, int fd, long nr, uint64_t *x) {
    if (!bpf_node_is(file))
        return -38;
    if (fd < 0 || fd >= MAXFD)
        return -BPF_ERR_EBADF;
    bpf_open_t *o = (bpf_open_t *)file;
    unsigned d = description((unsigned)fd);
    uint32_t hf = handles[d].flags;

    if (nr == FL_fstat) {
        uint64_t st[16];
        uint32_t mode = file->mode ? file->mode : 0100600U;
        uint32_t nlink = o->kind == BPF_OPEN_DIR ? 2U : 1U;
        uint64_t ino = o->obj_id ? (uint64_t)o->obj_id : bpf_ino_for_dir_path(file->path);
        bpf_fill_stat_words(st, mode, ino, nlink, 0);
        return copyout((long)x[1], st, sizeof st) < 0 ? -BPF_ERR_EFAULT : 0;
    }
    if (nr == FL_fstatfs) {
        uint32_t magic = o->kind == BPF_OPEN_DIR ? (uint32_t)BPF_FS_MAGIC : 0x09041434U;
        struct guest_statfs info = fs_info(magic, 0, 0, 0, 0, 0);
        if (copyout((long)x[1], &info, sizeof info) < 0)
            return -BPF_ERR_EFAULT;
        return 0;
    }
    if (nr == FL_getdents64) {
        if (o->kind != BPF_OPEN_DIR)
            return -BPF_ERR_ENOTDIR;
        if ((hf & BPF_GLUE_O_PATH) || (hf & 3U) == 1U)
            return -BPF_ERR_EBADF;
        size_t cap = (size_t)x[2];
        if (!cap)
            return 0;
        size_t kcap = cap > 65536U ? 65536U : cap;
        uint8_t *kbuf = (uint8_t *)malloc(kcap);
        bpf_rpc_reply *rep = (bpf_rpc_reply *)calloc(1, sizeof *rep);
        if (!kbuf || !rep) {
            free(kbuf);
            free(rep);
            return -BPF_ERR_ENOMEM;
        }
        size_t used = 0, pos = handles[d].pos;
        int stop = 0, first_too_small = 0;
        while (pos < 2U && !stop) {
            const char *dn = pos == 0U ? "." : "..";
            size_t rl = (19U + strlen(dn) + 8U) & ~7U;
            if (rl > kcap - used) {
                if (!used)
                    first_too_small = 1;
                stop = 1;
                break;
            }
            used += bpf_pack_dirent(kbuf + used, (uint64_t)o->obj_id, pos + 1U, dn, 4);
            pos++;
        }
        while (!stop && !first_too_small) {
            uint32_t ordinal = (uint32_t)(pos - 2U);
            bpf_rpc_req req;
            memset(&req, 0, sizeof req);
            req.op = BPF_RPC_LIST;
            req.start_id = ordinal;
            req.max_entries = BPF_RPC_LIST_MAX;
            size_t plen = strlen(file->path ? file->path : "/");
            if (plen >= sizeof req.path) {
                stop = 1;
                break;
            }
            memcpy(req.path, file->path, plen + 1U);
            int lrc = bpf_rpc_call(&req, 0, rep, NULL);
            if (lrc) {
                if (!used && pos >= 2U) {
                    free(kbuf);
                    free(rep);
                    return lrc == -38 ? 0L : (long)lrc;
                }
                break;
            }
            if (rep->count == 0U)
                break;
            for (uint32_t i = 0; i < rep->count; ++i) {
                const bpf_pin_dirent *e = &rep->u.entries[i];
                size_t rl = (19U + strlen(e->name) + 8U) & ~7U;
                if (rl > kcap - used) {
                    if (!used)
                        first_too_small = 1;
                    stop = 1;
                    break;
                }
                used += bpf_pack_dirent(kbuf + used, e->ino, pos + 1U, e->name,
                                        e->is_dir ? 4U : 8U);
                pos++;
            }
            if (!stop && (ordinal + rep->count >= (uint32_t)rep->arg || rep->count < BPF_RPC_LIST_MAX))
                stop = 1;
        }
        free(rep);
        if (first_too_small && !used) {
            free(kbuf);
            return -BPF_ERR_EINVAL;
        }
        if (used) {
            if (copyout((long)x[1], kbuf, used) < 0) {
                free(kbuf);
                return -BPF_ERR_EFAULT;
            }
            handles[d].pos = pos;
        }
        free(kbuf);
        return (long)used;
    }
    if (nr == FL_lseek) {
        if (hf & BPF_GLUE_O_PATH)
            return -BPF_ERR_EBADF;
        if (o->kind != BPF_OPEN_DIR)
            return -BPF_ERR_ESPIPE;
        int64_t off = (int64_t)x[1], np = 0;
        if (x[2] == 0U) {
            np = off;
        } else if (x[2] == 1U) {
            if (__builtin_add_overflow((int64_t)handles[d].pos, off, &np))
                return -BPF_ERR_EINVAL;
        } else {
            return -BPF_ERR_EINVAL;
        }
        if (np < 0)
            return -BPF_ERR_EINVAL;
        handles[d].pos = (size_t)np;
        return np;
    }
    if (nr == FL_read || nr == FL_pread64 || nr == FL_readv || nr == FL_preadv) {
        if ((hf & BPF_GLUE_O_PATH) || (hf & 3U) == 1U)
            return -BPF_ERR_EBADF;
        return o->kind == BPF_OPEN_DIR ? -BPF_ERR_EISDIR : -BPF_ERR_EINVAL;
    }
    if (nr == FL_write || nr == FL_pwrite64 || nr == FL_writev || nr == FL_pwritev) {
        if ((hf & BPF_GLUE_O_PATH) || o->kind == BPF_OPEN_DIR)
            return -BPF_ERR_EBADF;
        return -BPF_ERR_EINVAL;
    }
    if (nr == FL_fsync || nr == FL_fdatasync)
        return (hf & BPF_GLUE_O_PATH) ? -BPF_ERR_EBADF : 0L;
    if (nr == FL_ioctl)
        return -BPF_ERR_ENOTTY;
    return -38; /* generic descriptor operations (fcntl, dup, close...) */
}

long bpf_path(const char *path, long nr, uint64_t *x) {
    if (!bpf_maybe_bpffs_path(path))
        return -38;

    bpf_rpc_req sreq;
    memset(&sreq, 0, sizeof sreq);
    sreq.op = BPF_RPC_STAT;
    size_t plen = strlen(path);
    if (plen >= sizeof sreq.path)
        return -BPF_ERR_ENAMETOOLONG;
    memcpy(sreq.path, path, plen + 1U);
    bpf_rpc_meta stf;
    memset(&stf, 0, sizeof stf);
    int src = bpf_rpc_status(&sreq, 0, &stf);
    if (src == -38)
        return -38; /* outside any broker-known bpffs mount */

    if (nr == FL_openat) {
        uint32_t oflags = (uint32_t)x[2];
        if ((oflags & 3U) == 3U)
            return -BPF_ERR_EINVAL;
        if ((oflags & BPF_GLUE_O_CREAT) && (oflags & BPF_GLUE_O_EXCL) && !src)
            return -BPF_ERR_EEXIST;
        if (src) {
            if (src == -BPF_ERR_ENOENT && (oflags & BPF_GLUE_O_CREAT))
                return -BPF_ERR_EACCES;
            return src;
        }
        if (oflags & BPF_GLUE_O_TMP)
            return -BPF_ERR_EINVAL;
        if (stf.is_dir) {
            if ((oflags & BPF_GLUE_O_CREAT) && (oflags & BPF_GLUE_O_EXCL))
                return -BPF_ERR_EEXIST;
            int fd = bpf_wrap_dir_fd(path, stf.mode, oflags, stf.ino);
            return fd;
        }
        if (oflags & BPF_GLUE_O_DIRECTORY)
            return -BPF_ERR_ENOTDIR;
        if (oflags & BPF_GLUE_O_TRUNC)
            return -BPF_ERR_EACCES;
        bpf_rpc_req oreq;
        memset(&oreq, 0, sizeof oreq);
        oreq.op = BPF_RPC_OBJ_GET;
        oreq.open_flags = oflags & 3U;
        memcpy(oreq.path, path, plen + 1U);
        bpf_rpc_meta ofields;
        zx_handle_t vmo = 0;
        int orc = bpf_rpc_get_vmo(&oreq, 0, &ofields, &vmo);
        if (orc)
            return orc;
        uint32_t kind = ofields.kind == BPF_OBJ_KIND_PROG ? BPF_OPEN_PROG : BPF_OPEN_MAP;
        return bpf_wrap_vmo_fd(kind, ofields.obj_id, vmo, oflags & 3U);
    }
    if (nr == FL_newfstatat) {
        if (src)
            return src;
        uint64_t st[16];
        uint64_t ino = stf.ino ? stf.ino : bpf_ino_for_dir_path(path);
        bpf_fill_stat_words(st, stf.mode, ino, stf.nlink, stf.size);
        return copyout((long)x[2], st, sizeof st) < 0 ? -BPF_ERR_EFAULT : 0;
    }
    if (nr == FL_faccessat) {
        uint32_t amode = (uint32_t)x[2];
        if (amode & ~7U)
            return -BPF_ERR_EINVAL;
        if (src)
            return src;
        if ((amode & 1U) && !stf.is_dir)
            return -BPF_ERR_EACCES;
        return 0;
    }
    return -38;
}

static int bpf_parse_octal_u32(const char *s, uint32_t *out) {
    if (!s || !*s)
        return -BPF_ERR_EINVAL;
    uint32_t v = 0, digits = 0;
    for (const char *p = s; *p; ++p) {
        if (*p < '0' || *p > '7')
            return -BPF_ERR_EINVAL;
        v = v * 8U + (uint32_t)(*p - '0');
        if (++digits > 4U || v > 07777U)
            return -BPF_ERR_EINVAL;
    }
    *out = v;
    return 0;
}

static int bpf_parse_dec_u32(const char *s, uint32_t *out) {
    if (!s || !*s)
        return -BPF_ERR_EINVAL;
    uint32_t v = 0;
    for (const char *p = s; *p; ++p) {
        if (*p < '0' || *p > '9')
            return -BPF_ERR_EINVAL;
        uint32_t nv = v * 10U + (uint32_t)(*p - '0');
        if (nv < v)
            return -BPF_ERR_EINVAL;
        v = nv;
    }
    *out = v;
    return 0;
}

int bpf_mount_bpffs_flags(const char *target, unsigned long flags, const char *options) {
    if (!target || target[0] != '/')
        return -BPF_ERR_EINVAL;
    char root[1024];
    int rc = bpf_pin_path_normalize(target, root, sizeof root);
    if (rc)
        return rc;
    const unsigned long allowed_flags = 1UL | 2UL | 4UL | 8UL | 1024UL | 2048UL | 32768UL | 2097152UL;
    if (flags & ~allowed_flags)
        return -BPF_ERR_EINVAL;

    uint32_t root_mode = 0777U, dummy = 0;
    if (options && options[0]) {
        char opts[512];
        size_t on = strlen(options);
        if (on >= sizeof opts)
            return -BPF_ERR_EINVAL;
        memcpy(opts, options, on + 1U);
        char *p = opts;
        while (*p) {
            char *comma = strchr(p, ',');
            if (comma)
                *comma = 0;
            if (*p) {
                if (!strcmp(p, "rw") || !strcmp(p, "ro") || !strcmp(p, "nodev") ||
                    !strcmp(p, "nosuid") || !strcmp(p, "noexec") || !strcmp(p, "relatime") ||
                    !strcmp(p, "noatime") || !strcmp(p, "nodiratime") || !strcmp(p, "strictatime")) {
                    /* VFS mount option flags already carried in flags. */
                } else if (!strncmp(p, "mode=", 5)) {
                    rc = bpf_parse_octal_u32(p + 5, &root_mode);
                    if (rc)
                        return rc;
                } else if (!strncmp(p, "uid=", 4)) {
                    rc = bpf_parse_dec_u32(p + 4, &dummy);
                    if (rc)
                        return rc;
                } else if (!strncmp(p, "gid=", 4)) {
                    rc = bpf_parse_dec_u32(p + 4, &dummy);
                    if (rc)
                        return rc;
                } else {
                    return -BPF_ERR_EOPNOTSUPP;
                }
            }
            if (!comma)
                break;
            p = comma + 1;
        }
    }

    bpf_rpc_req req;
    memset(&req, 0, sizeof req);
    req.op = BPF_RPC_MOUNT_ADD;
    req.mode = root_mode;
    req.flags = (uint32_t)(flags & 0xffffffffUL);
    memcpy(req.path, root, strlen(root) + 1U);
    rc = bpf_rpc_status(&req, 0, NULL);
    if (rc)
        return rc;

    bpf_local_state_t *ls = bpf_glue_local_state_ptr();
    uint32_t slot = ls->mount_count;
    for (uint32_t i = 0; i < ls->mount_count; ++i) {
        if (!strcmp(ls->mounts[i].root, root)) {
            slot = i;
            break;
        }
    }
    if (slot < BPF_LOCAL_MAX_MOUNTS) {
        if (slot == ls->mount_count)
            ls->mount_count++;
        strcpy(ls->mounts[slot].root, root);
        ls->mounts[slot].mode = root_mode;
        ls->mounts[slot].flags = (uint32_t)flags;
    }
    ls->cache_synced = 1;
    for (uint32_t i = 0; i < ls->cache_count; ++i) {
        if (!strcmp(ls->cache_mounts[i].root, root)) {
            ls->cache_mounts[i].mode = root_mode;
            ls->cache_mounts[i].flags = (uint32_t)flags;
            return 0;
        }
    }
    if (ls->cache_count < BPF_LOCAL_MAX_MOUNTS) {
        bpf_rpc_mount_entry *ce = &ls->cache_mounts[ls->cache_count++];
        strcpy(ce->root, root);
        ce->mode = root_mode;
        ce->flags = (uint32_t)flags;
    }
    return 0;
}

int bpf_mount_bpffs(const char *target, const uint64_t *x) {
    unsigned long flags = x ? (unsigned long)x[3] : 0UL;
    char opts[512];
    const char *optp = NULL;
    if (x && x[4]) {
        int grc = getpath(opts, (uintptr_t)x[4]);
        if (grc)
            return grc < 0 ? grc : -BPF_ERR_EFAULT;
        optp = opts;
    }
    return bpf_mount_bpffs_flags(target, flags, optp);
}

int bpf_statfs(const char *path) {
    return bpf_maybe_bpffs_path(path) ? 1 : 0;
}

long bpf_unlink_path_ex(const char *path, unsigned flags, unsigned caller_pid, long dirfd) {
    if (!path || !bpf_maybe_bpffs_path(path))
        return -38;
    if (flags & ~0x200U)
        return -BPF_ERR_EINVAL;
    bpf_rpc_req req;
    memset(&req, 0, sizeof req);
    req.op = BPF_RPC_UNLINK;
    req.flags = flags;
    if (!caller_pid) {
        unsigned uid = 0, gid = 0;
        guest_ids(&caller_pid, &uid, &gid);
    }
    req.caller_pid = caller_pid;
    req.caller_dirfd = (uint32_t)(int32_t)dirfd;
    size_t n = strlen(path);
    if (n >= sizeof req.path)
        return -BPF_ERR_ENAMETOOLONG;
    memcpy(req.path, path, n + 1U);
    int rc = bpf_rpc_status(&req, 0, NULL);
    return rc;
}

long bpf_unlink_path(const char *path, unsigned flags) {
    return bpf_unlink_path_ex(path, flags, 0, -100);
}

long bpf_mkdir_path(const char *path, unsigned mode) {
    if (!path || !bpf_maybe_bpffs_path(path))
        return -38;
    bpf_rpc_req req;
    memset(&req, 0, sizeof req);
    req.op = BPF_RPC_MKDIR;
    req.mode = mode;
    size_t n = strlen(path);
    if (n >= sizeof req.path)
        return -BPF_ERR_ENAMETOOLONG;
    memcpy(req.path, path, n + 1U);
    int mrc = bpf_rpc_status(&req, 0, NULL);
    if (mrc) {
        static unsigned mk_fail;
        unsigned c = ++mk_fail;
        if (c <= 16 || !(c & (c - 1))) {
            char line[128];
            int w = snprintf(line, sizeof line, "FL_BPF_MKDIR rc=%d path=%.80s n=%u\n", mrc, path, c);
            if (w > 0)
                zx_debug_write(line, (size_t)w < sizeof line ? (size_t)w : sizeof line - 1);
        }
    }
    return mrc;
}

#ifdef FL_BPF_HOST_MOCK
static void bpf_glue_mock_pump_sock_handle(zx_handle_t rx_sock) {
    extern bpf_broker_t *bpf_mock_broker_registry[8];
    extern uint32_t bpf_mock_broker_registry_n;
    bpf_broker_t *owner = NULL;
    for (uint32_t i = 0; i < bpf_mock_broker_registry_n; ++i) {
        if (bpf_mock_broker_registry[i] && bpf_mock_broker_registry[i]->rx_sock == rx_sock) {
            owner = bpf_mock_broker_registry[i];
            break;
        }
    }
    if (!owner)
        return;
    for (int round = 0; round < 512; ++round) {
        size_t got = 0;
        uint64_t ticket = 0;
        zx_status_t rrc = zx_socket_read(owner->rx_sock, 0, &ticket, sizeof ticket, &got);
        if (rrc || got != sizeof ticket)
            return;
        bpf_broker_serve_ticket(owner, ticket);
    }
}
#endif
