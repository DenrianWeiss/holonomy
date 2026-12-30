#include "ramfb.h"
#include "appspawn-files.h"
#include "memory-abi.h"
#include "fs28-fifo-core.h"
#include "ashmem.h"
#include "dma.h"
#include "fsinfo.h"
#include "policy.h"
#include "native.h"
#include <zircon/syscalls/port.h>
#include <zircon/process.h>
#include "guest.h"
#include "device.h"
#include "../binder/el5-trace.h"
#include "hub.h"
#include "fl_abi.h"
#include "../ipc/inet.h"
#include <liblinux/fl_port.h>
#include <liblinux/terminal.h>
#include <liblinux/rtc.h>
#include <string.h>
#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>
#define MAXFD FL_NOFILE_MAX
#ifdef FL_CORE_IMAGES
_Thread_local int fl_install_statx;
static const struct file qos_node = {"/proc/thread-self/sched_qos_ctrl", NULL, 0, 0100666};
#endif
#ifdef FL_TEE_SIM
#include "../tee-sim/agent.h"
static const struct file tc_node = {"/dev/tc_ns_client", NULL, 0, 0020666};
static const struct file tc_private = {"/dev/tc_private", NULL, 0, 0020600};
#endif
// Only the description leader owns this mapping. Never map it in a guest VMAR.
struct event_state {
    _Atomic uint64_t count;
    _Atomic unsigned flags;
    _Atomic uint64_t remaining;
    atomic_uint send_busy, recv_busy, label_busy;
    char socket_label[256];
    _Atomic unsigned file_pos_magic;
    atomic_uint file_pos_guard;
    _Atomic uint64_t file_pos;
    uint64_t present_point;
    atomic_uint present_state;
    // Supervisor-only description state. Keep all existing offsets unchanged.
    _Atomic int64_t inet_timeout[2];
    unsigned inet_family;
    char inet_owner[128];
};
_Static_assert(sizeof(struct event_state) <= 4096, "shared description fits in one page");
struct epoll_shared;
#include "bms-param.inc"
struct guest_handle {
    const struct file *file;
    struct peer_cmdline *peer_args;
    unsigned snapshot_leader;
    void *linux_file;
    void *kmsg_open;
#ifdef FL_TEE_SIM
    struct guest_tc_description *tc;
#endif
#ifdef FL_CORE_IMAGES
    unsigned sign_slot;
#endif
    struct guest_memfd *memfd;
    struct guest_mount_file *mount_file;
    struct fl_socket_watch *watch;
    void (*socket_get)(void *);
    size_t pos;
    int cloexec;
    struct ashmem ash;
    struct fl_dma dma, *dma_alias;
    char buffer_owner[128];
    struct file buffer;
    unsigned flock_mode, ws_ofd;
    zx_handle_t port, event, pending, connected, datagram, listener, spawn_control, inet_ch;
    int64_t timer_period, timer_next;
    struct peer_info peer;
    unsigned ref, passcred, sndbuf, rcvbuf, paired, connected_hilog;
    struct bms_param_watch bms_watch;
    int oom_pid;
    unsigned oom_generation;
    struct guest_pidfd_ref pidfd;
#ifdef FL_NVE
    zx_handle_t oem_volume;
#endif
    unsigned flags, pipe_end, kind, listening, mode, uid, gid, spawn_side;
    unsigned netlink, nl_port, rd_shutdown, wr_shutdown, unix_netns;
    int64_t timeout[2];
    unsigned char address[108];
    size_t length;
    uint64_t counter;
    zx_handle_t event_vmo;
    struct event_state *event_state;
    struct epoll_shared *epoll;
    zx_handle_t epoll_vmo;
    void *rights_pending;
    size_t stream_left;
    void *fifo_ctx;
};
#include "fd-table.inc"
#include "linux-files.inc"
#include "storage-path.h"
// Linux AArch64 stat order. Track valid fields separately so a real epoch
// timestamp is distinct from an unknown time on an indexed image.
struct workspace_times {
    int64_t sec[3];
    uint32_t nsec[3], mask;
};
_Thread_local uint32_t fl_stat_time_mask;
static struct {
    char path[512];
    struct file file;
    zx_handle_t vmo;
    zx_koid_t shared;
#ifdef FL_CORE_IMAGES
    struct hub_pin pin;
    int sealed;
#endif
    unsigned uid, gid, project, inherit, hmfs_flags;
    struct workspace_times times;
    // Inode state, independent of its current pathname or open descriptors.
    unsigned installer_inode : 1, private_file : 1, private_label : 1, published : 1, ws_shared : 1;
    unsigned fifo : 1, ws_locked : 1, publication_resized : 1;
    unsigned specnode : 1, registered : 1;
    unsigned ws_prev, ws_next;
    zx_koid_t cold_koid;
    // Process-local lifetime counters. Cleared when the workspace slot is released.
    unsigned dir_opens, dir_reads, dir_entries;
    char label[256];
    unsigned next_path, pool, older_child, newer_child;
    unsigned char target[512];
} *params;
// The high water mark includes holes left by released regular files.
// Keep indices stable for live descriptors, links and directory offsets.
static unsigned workspace_limit;

// The guest gate protects both the slot array and its high water mark.
// An occupied slot has a file.path even after unlink (then path[0] == 0).
// Directory entries and symlinks have no data VMO outside the restart store.
void fl_workspace_handle_counts(unsigned *vmos, unsigned *pins) {
    unsigned files = 0, views = 0;
    for (unsigned i = 0; i < workspace_limit; ++i) {
        files += params[i].vmo != 0;
#ifdef FL_CORE_IMAGES
        views += params[i].pin.vmo != 0;
#endif
    }
    *vmos = files;
    *pins = views;
}
// Account by inode, including an unlinked VMO until its last descriptor
// closes. All mutations run under the guest gate. Never scan every package
// file to decide whether a single write may grow its VMO.
static struct workspace_usage { uint64_t pages; unsigned files; } usage[3];
static int param_index(const struct file *);
static void charge_inode(unsigned i) {
    unsigned pool = params[i].pool = shm_pool(params[i].path);
    usage[pool].pages += fs_pages(params[i].file.size);
    ++usage[pool].files;
}
static void workspace_size(struct file *file, uint64_t size) {
    int i = param_index(file);
    if (i >= 0) {
        if (params[i].published && size != file->size)
            params[i].publication_resized = 1;
        struct workspace_usage *u = &usage[params[i].pool];
        u->pages -= fs_pages(file->size);
        u->pages += fs_pages(size);
    }
    file->size = size;
}
static void inherit_project(unsigned, const char *);
static char domain[128];
static struct file current_context = {"/proc/thread-self/attr/current", (const unsigned char *)domain,
                                      0, 0100600};
static int initial_task(void) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    return pid == 1 && !uid && !strcmp(exe_path, "/system/bin/init");
}
static int init_context_writer(void) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (uid || strcmp(exe_path, "/system/bin/init"))
        return 0;
    if (pid == 1)
        return !*domain;
    return fl_session_parent() == 1 && !strcmp(domain, "u:r:init:s0");
}
static long set_initial_context(uintptr_t ptr, size_t len) {
    int app = native_hap_transition();
    if (!app && !init_context_writer())
        return -13;
    char value[128] = {0};
    if (!len || len >= sizeof value)
        return -22;
    if (__arch_copy_from_user(value, (void *)ptr, len))
        return -14;
    if (value[len - 1] == '\n')
        value[len - 1] = 0;
    int initial = initial_task();
    if (strlen(value) + 1 < len ||
        (app ? security_app_transition(domain, value) :
         initial ? (strcmp(value, "u:r:init:s0") || security_initial_transition(value))
                 : security_subinit_transition(domain, value)))
        return -13;
    strcpy(domain, value);
    current_context.size = strlen(domain) + 1;
    proc_task_domain_changed();
    if (app)
        native_finish_transition();
    const char *marker = app ? "FL_APP_CONTEXT committed\n" : initial ? "FL_INIT_CONTEXT committed\n" : "FL_SUBINIT_CONTEXT committed\n";
    zx_debug_write(marker, strlen(marker));
    return len;
}
static const struct file limits_node = {"/proc/self/limits", NULL, 0, 0100444};
static const struct file status_node = {"/proc/self/status", NULL, 0, 0100444};
static const struct file thread_status_node = {"/proc/thread-self/status", NULL, 0, 0100444};
static const struct file cmdline_node = {"/proc/self/cmdline", NULL, 0, 0100444};
// A peer view is scoped to one accepted connection, not to a PID cache.
// Its descriptor may survive close of the socket but can no longer read it.
struct peer_cmdline {
    struct file node;
    char name[48];
    unsigned refs, socket_fd, length, generation;
    unsigned char bytes[];
};
static int tee_listener_access(void);
static int peer_cmdline_live(const struct peer_cmdline *args) {
    const struct guest_handle *socket = &handles[args->socket_fd];
    unsigned target = socket->peer.ids[0];
    int sid, pgid;
    return socket->peer_args == args && socket->spawn_side == 4 && socket->connected &&
           args->generation && !fl_session_query(target, &sid, &pgid) &&
           args->generation == fl_session_generation(target) &&
           zx_object_wait_one(socket->connected, ZX_SOCKET_PEER_CLOSED, 0, NULL) == ZX_ERR_TIMED_OUT;
}

// Publish before connect returns. The guest has no access to the channel.
// This is the reverse direction from the SCM_RIGHTS reply, and cannot
// appear as application data. The channel endpoint identifies the sender.
static int publish_peer_cmdline(zx_handle_t control) {
    if (!security_proc_read(HUB_TEE_DOMAIN, guest_domain()))
        return 0;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    unsigned generation = fl_session_generation(pid);
    if (!generation)
        return -3;
    unsigned *data = malloc(sizeof generation + HUB_ARG_SPACE);
    if (!data)
        return -12;
    *data = generation;
    long length = guest_cmdline(data + 1, HUB_ARG_SPACE, 0);
    int rc = length < 0 ? (int)length : 0;
    if (!rc) {
        size_t written = 0;
        if (zx_socket_write(control, 0, data, sizeof generation + length, &written) ||
            written != sizeof generation + (size_t)length)
            rc = -32;
    }
    free(data);
    return rc;
}

static struct peer_cmdline *peer_proc_cmdline(const char *path) {
    if (strncmp(path, "/proc/", 6) || path[6] < '1' || path[6] > '9')
        return NULL;
    const char *p = path + 6;
    unsigned target = 0;
    while (*p >= '0' && *p <= '9') {
        target = target * 10 + (*p++ - '0');
        if (target >= FL_PID_LIMIT)
            return NULL;
    }
    if (strcmp(p, "/cmdline") || !tee_listener_access())
        return NULL;
    FOR_OPEN_FD(unsigned, i, 3) {
        struct guest_handle *s = &handles[i];
        if (s->spawn_side != 4 || s->peer.ids[0] != target ||
            !security_proc_read(guest_domain(), s->peer.domain))
            continue;
        if (!s->peer_args && s->spawn_control) {
            size_t size = sizeof(unsigned) + HUB_ARG_SPACE;
            struct peer_cmdline *args = malloc(sizeof *args + HUB_ARG_SPACE);
            if (!args)
                return NULL;
            if (zx_socket_read(s->spawn_control, 0, &args->generation, size, &size) ||
                size < sizeof(unsigned) || size > sizeof(unsigned) + HUB_ARG_SPACE) {
                free(args);
                continue;
            }
            args->length = size - sizeof(unsigned);
            args->socket_fd = i;
            args->refs = 1;
            snprintf(args->name, sizeof args->name, "/proc/%u/cmdline", target);
            args->node = (struct file){args->name, NULL, 0, 0100444};
            s->peer_args = args;
        }
        if (s->peer_args && peer_cmdline_live(s->peer_args))
            return s->peer_args;
    }
    return NULL;
}
static const struct file self_dir = {"/proc/self", NULL, 0, 0040555};
static const struct file *self_proc(const char *path) {
    if (strncmp(path, "/proc/", 6))
        return NULL;
    if (!strcmp(path, cmdline_node.path) || !strcmp(path, "/proc/thread-self/cmdline"))
        return &cmdline_node;
    if (guest_is_limits_path(path + 6))
        return &limits_node;
    if (!strcmp(path, status_node.path))
        return &status_node;
    if (!strcmp(path, thread_status_node.path))
        return &thread_status_node;
    if (!strcmp(path, self_dir.path))
        return &self_dir;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    char name[48];
    int n = snprintf(name, sizeof name, "/proc/%u", pid);
    if (strncmp(path, name, n))
        return NULL;
    if (!path[n])
        return &self_dir;
    if (!strcmp(path + n, "/status"))
        return &status_node;
    return !strcmp(path + n, "/cmdline") ? &cmdline_node : NULL;
}
#include "workspace-index.inc"
#include "workspace-cache.inc"
static int workspace_param_path(const char *path) {
    return path && !strncmp(path, "/dev/__parameters__/", sizeof("/dev/__parameters__/") - 1);
}
static int workspace_param_label(const char *path, char label[256]) {
    static const char context[] = "u:object_r:";
    label[0] = 0;
    if (!workspace_param_path(path))
        return 0;
    const char *base = path + sizeof("/dev/__parameters__/") - 1;
    size_t len = strlen(base);
    if (len <= sizeof context - 1 + 3 || strncmp(base, context, sizeof context - 1) ||
        strcmp(base + len - 3, ":s0") || strchr(base, '/') || len >= 256)
        return 0;
    memcpy(label, base, len + 1);
    return 1;
}
static void workspace_vmo_size_refresh(unsigned i) {
    if (i >= workspace_limit || !params[i].vmo)
        return;
    uint64_t size = 0;
    if (!zx_vmo_get_size(params[i].vmo, &size))
        workspace_size(&params[i].file, size);
}
void fl_workspace_vmo_size_sync(const struct file *file, uint64_t size) {
    int i = param_index(file);
    if (i >= 0 && params[i].vmo && workspace_param_path(params[i].path))
        workspace_size(&params[i].file, size);
}
static int general_tmpfs_child(const char *path);
static int devtmpfs_view_contains(const char *path);
static int spec_parent_dir_access(const char *parent, const struct file *dir);
#ifdef FL_CORE_IMAGES
static const char *bundle_group(const char *path);
static int bundle_config_scope(const char *path);
static int bundle_config_visible(void);
#endif
static struct file *workspace_result(const char *path, int create, int *error) {
    *error = -30;
    if (!strcmp(path, "/proc/thread-self/attr/current") ||
        !strcmp(path, "/proc/self/attr/current") ||
        (!strcmp(path, "/proc/self/task/1/attr/current") && initial_task())) {
        if (!*domain && !initial_task())
            return NULL;
        current_context.size = *domain ? strlen(domain) + 1 : 0;
        return &current_context;
    }
    // An inherited descriptor can outlive the directory entry. Allocate
    // its inode without looking up or publishing an empty pathname.
    int detached = create == WS_IMPORT && !*path;
    int attr = !strncmp(path, "/proc/", 6) && strstr(path, "/attr/") != NULL;
    if (attr)
        create = 1;
#ifdef FL_CORE_IMAGES
    if (bundle_config_scope(path) && !bundle_group(path)) {
        *error = -ENOENT;
        return NULL;
    }
    if (bundle_group(path)) {
        if (create != CONFIGFS_DIR && (create || !bundle_config_visible()))
            return NULL;
    } else
#endif
    if (!detached && !attr && strncmp(path, "/dev/", 5) && !storage_tree(path) &&
        strncmp(path, "/tmp/", 5) && strcmp(path, "/tmp") &&
        !general_tmpfs_child(path))
        return NULL;
    int present = detached ? -1 : workspace_find(path, strlen(path));
    if (present >= 0) {
        if (params[present].registered) {
            *error = ws_restore(present);
            if (*error)
                return NULL;
        }
        if (workspace_param_path(path)) {
            workspace_vmo_size_refresh((unsigned)present);
            char plabel[256];
            if (!params[present].label[0] && workspace_param_label(path, plabel))
                strcpy(params[present].label, plabel);
        }
        return &params[present].file;
    }
    while (available_slot < workspace_limit && params[available_slot].file.path)
        ++available_slot;
    unsigned i = available_slot;
    if (i == HUB_DIR_LIMIT) {
        *error = -28;
        if (create)
            workspace_sample(i, *error);
        return NULL;
    }
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);

    int tagged = !strncmp(path, "/dev/__parameters__/u:object_r:",
                          sizeof("/dev/__parameters__/u:object_r:") - 1);
    int parameter = tagged || !strcmp(path, "/dev/__parameters__/param_sec_dac") ||
                    !strcmp(path, "/dev/__parameters__/param_selinux");
    if (!params) {
        if (!create && !(parameter && pid != 1))
            return NULL;
        params = hub_slot_storage(sizeof *params);
        if (!params) {
            *error = -12;
            workspace_sample(0, *error);
            return NULL;
        }
    }
    if (parameter && pid != 1) {
        if (create)
            return NULL;
        params[i].vmo = hub_parameter_lookup(path, error);
        if (!params[i].vmo)
            return NULL;
    } else {
        if (!create)
            return NULL;
        int metadata = (create == WS_METADATA || create == CONFIGFS_DIR) &&
                       strncmp(path, HUB_WORKSPACE_ROOT, sizeof HUB_WORKSPACE_ROOT - 1);
        zx_status_t status = 0;
        if (parameter || (!metadata && create != WS_IMPORT))
            status = zx_vmo_create(0, ZX_VMO_RESIZABLE, &params[i].vmo);
        if (status) {
            *error = status == ZX_ERR_NO_MEMORY ? -12 : status == ZX_ERR_NO_RESOURCES ? -23 : -5;
            workspace_sample(workspace_limit, *error);
            return NULL;
        }
        if (parameter)
            hub_publish(path, params[i].vmo);
    }
    if (parameter) {
        zx_info_handle_basic_t info;
        if (!zx_object_get_info(params[i].vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info,
                                NULL, NULL))
            params[i].shared = info.koid;
    }
    params[i].uid = parameter && pid != 1 ? 0 : uid;
    params[i].gid = parameter && pid != 1 ? 0 : gid;
    if (!detached) inherit_project(i, path);
    strcpy(params[i].path, path);
    params[i].file = (struct file){params[i].path, NULL, 0, 0100660};
    if (parameter && pid != 1) {
        params[i].file.mode = 0100444;
        params[i].label[0] = 0;
        (void)workspace_param_label(path, params[i].label);
        workspace_vmo_size_refresh(i);
    }
    charge_inode(i);
    if (!detached) workspace_index(i);
    if (i == workspace_limit)
        workspace_sample(++workspace_limit, 0);
    return &params[i].file;
}
static struct file *workspace(const char *path, int create) {
    int ignored;
    return workspace_result(path, create, &ignored);
}

// An unpublished parameter can still be resolved by the normal path
// fallbacks. A denied or failed registry lookup must stop the walk, even
// with O_CREAT. -EROFS is workspace_result's default for unhandled paths.
static struct file *workspace_lookup(const char *path, int *error) {
    struct file *f = workspace_result(path, 0, error);
    if (f || *error == -EROFS || *error == -ENOENT ||
        (!workspace_param_path(path) && *error == -ENOSPC))
        *error = 0;
    return f;
}

static int wsfile_shareable(const char *path) {
    if (!path || !path[0] || strlen(path) >= 512 || !storage_tree(path) || hub_bundle_path(path) ||
        !strcmp(path, HUB_NATIVE_FILE) ||
        !strncmp(path, HUB_WORKSPACE_ROOT, sizeof HUB_WORKSPACE_ROOT - 1))
        return 0;
    return 1;
}

static int publish_wsfile(struct file *f, int create_only) {
    if (!f || (f->mode >> 12) != 8 || !wsfile_shareable(f->path))
        return 0;
    int i = param_index(f);
    if (i < 0 || !params[i].vmo)
        return 0;
    struct hub_wsfile info = {.mode = f->mode, .uid = params[i].uid, .gid = params[i].gid,
                              .size = f->size, .create_only = create_only};
    memcpy(info.label, params[i].label, sizeof info.label);
    info.label[sizeof info.label - 1] = 0;
    int rc = hub_wsfile_publish(f->path, params[i].vmo, &info);
    if (!rc) {
        params[i].registered = params[i].ws_shared = 1;
        ws_touch(i);
    }
    return rc;
}
static void share_wsfile(struct file *f) {
    (void)publish_wsfile(f, 0);
}

// Brief negative cache keeps loader probes of absent paths from issuing a
// hub RPC per attempt. Every read or update runs with the guest gate held.
static struct { char path[512]; uint64_t until; } wsfile_neg[16];
static unsigned wsfile_neg_pos;

static int wsfile_neg_hit(const char *path, uint64_t now) {
    for (unsigned i = 0; i < sizeof wsfile_neg / sizeof wsfile_neg[0]; ++i)
        if (wsfile_neg[i].path[0] && !strcmp(wsfile_neg[i].path, path)) {
            if (now < wsfile_neg[i].until)
                return 1;
            wsfile_neg[i].path[0] = 0;
            break;
        }
    return 0;
}

static void wsfile_neg_add(const char *path, uint64_t now) {
    unsigned slot = wsfile_neg_pos++ % (sizeof wsfile_neg / sizeof wsfile_neg[0]);
    strcpy(wsfile_neg[slot].path, path);
    wsfile_neg[slot].until = now + 200;
}

static int fl_fifo_import_if_magic(const struct hub_wsfile *info, zx_handle_t vmo);
static int fl_fifo_install_imported(struct file *f, unsigned idx, const struct hub_wsfile *info,
                                    zx_handle_t vmo);

// Caller holds the gate. Consumes vmo, closing it on failure.
static struct file *import_wsfile_install(const char *path, const struct hub_wsfile *info,
                                          zx_handle_t vmo, int *error) {
    if (!vmo) {
        *error = -EIO;
        return NULL;
    }
    struct file *f = workspace_result(path, WS_IMPORT, error);
    if (f)
        *error = 0;
    int idx = param_index(f);
    if (!f || idx < 0) {
        if (vmo)
            zx_handle_close(vmo);
        return NULL;
    }
    if (fl_fifo_import_if_magic(info, vmo))
        return fl_fifo_install_imported(f, (unsigned)idx, info, vmo) ? f : NULL;
    params[idx].fifo = 0;
    zx_handle_t old = params[idx].vmo;
    params[idx].vmo = vmo;
    if (old)
        zx_handle_close(old);
    uint64_t size = info->size;
    (void)zx_object_get_property(vmo, ZX_PROP_VMO_CONTENT_SIZE, &size, sizeof size);
    workspace_size(f, size);
    f->mode = (info->mode & 07777u) | 0100000u;
    params[idx].uid = info->uid;
    params[idx].gid = info->gid;
    params[idx].private_file = 0;
    params[idx].registered = params[idx].ws_shared = 1;
    ws_touch(idx);
    memcpy(params[idx].label, info->label, sizeof params[idx].label);
    params[idx].label[sizeof params[idx].label - 1] = 0;
    return f;
}

// Kept for mount resolution callers whose gate ownership is not established.
static struct file *import_wsfile_result(const char *path, int *error) {
    *error = 0;
    if (!wsfile_shareable(path) || lookup(path) || workspace(path, 0))
        return NULL;
    // Bind and fanotify requests can immediately follow publication. Do
    // not use the general dispatcher's negative probe cache here.
    struct hub_wsfile info;
    zx_handle_t vmo = 0;
    int rc = hub_wsfile_read(path, &info, &vmo);
    if (rc) {
        *error = rc == -ENOENT ? 0 : rc;
        return NULL;
    }
    return import_wsfile_install(path, &info, vmo, error);
}

static struct file *import_wsfile(const char *path) {
    int ignored;
    return import_wsfile_result(path, &ignored);
}

// file_dispatch enters with exactly one guest gate reference (mtx_plain).
static struct file *import_wsfile_dispatch(const char *path, int *error, int allow_cached_miss) {
    *error = 0;
    if (!wsfile_shareable(path) || lookup(path))
        return NULL;
    struct file *existing = workspace(path, 0);
    if (existing)
        return existing;
    uint64_t now = (uint64_t)(zx_clock_get_monotonic() / 1000000LL);
    if (allow_cached_miss && wsfile_neg_hit(path, now))
        return NULL;
    char key[512];
    strcpy(key, path);
    unlock_guest();
    struct hub_wsfile info;
    zx_handle_t vmo = 0;
    int read_rc = hub_wsfile_read(key, &info, &vmo);
    lock_guest();
    existing = workspace(key, 0);
    if (existing || lookup(key)) {
        if (vmo)
            zx_handle_close(vmo);
        return existing;
    }
    if (read_rc) {
        if (read_rc == -ENOENT)
            wsfile_neg_add(key, (uint64_t)(zx_clock_get_monotonic() / 1000000LL));
        else
            *error = read_rc;
        return NULL;
    }
    return import_wsfile_install(key, &info, vmo, error);
}

static void ws_shared_refresh(struct file *f) {
    int i = param_index(f);
    if (i < 0 || params[i].fifo || !params[i].vmo)
        return;
    if (workspace_param_path(params[i].path)) {
        workspace_vmo_size_refresh((unsigned)i);
        return;
    }
    if (!params[i].ws_shared)
        return;
    // Even changes within a single page must reach remote fstat/read.
    uint64_t size;
    if (!zx_object_get_property(params[i].vmo, ZX_PROP_VMO_CONTENT_SIZE, &size, sizeof size) &&
        size != f->size)
        workspace_size(f, size);
}
static int pathname(char *, uintptr_t);
#include "workspace-links.inc"
#include "boot-dirs.inc"
#ifdef FL_CORE_IMAGES
static int bundle_config_mount(void);
#endif
static int guest_mount_path(int dirfd, char path[512]);
#include "bind-mounts.inc"
// Preserve directories and symlinks provisioned by the original init jobs across fork.
// Only metadata and link targets are copied. Never clone open files or private keys.
struct inherited_dir {
    char name[512], label[256], target[512];
    unsigned mode, uid, gid, project, inherit, hmfs_flags, mount_group, parent_group;
    struct workspace_times times;
    unsigned mount_kind, mount_flags;
};
// Reserve sparse space only for the current high water mark, including
// mounts. No pages are committed for records skipped during serialization.
static int ns_save(uint32_t, uint64_t);
static int ns_restore(uint32_t, uint64_t);
int snapshot_reserve_directories(uint32_t v, uint64_t off) {
    size_t bytes = (workspace_limit + fs_view->mount_count) * sizeof(struct inherited_dir);
    return bytes > UINT64_MAX - off ? -28 : zx_vmo_set_size(v, off + bytes);
}
int snapshot_directories(uint32_t v, uint64_t off, unsigned *count) {
    // Stream bounded, zero-filled chunks. A large guest workspace must not
    // require a full static copy per runner or leak prior snapshot tails.
    static struct inherited_dir dirs[32];
    *count = 0;
    unsigned pending = 0;
    for (unsigned i = 0; i < workspace_limit + fs_view->mount_count; ++i) {
        struct inherited_dir *d = &dirs[pending];
        if (i < workspace_limit) {
            int link = (params[i].file.mode >> 12) == 10 && params[i].path[0];
            int directory = storage_tree(params[i].path);
#ifdef FL_CORE_IMAGES
            directory |= bundle_group(params[i].path) != NULL;
#endif
            if (!link && ((params[i].file.mode >> 12) != 4 || !directory))
                continue;
            *d = (struct inherited_dir){0};
            strcpy(d->name, params[i].path);
            if (link)
                strcpy(d->target, (const char *)params[i].file.data);
            strcpy(d->label, params[i].label);
            d->mode = params[i].file.mode;
            d->uid = params[i].uid;
            d->gid = params[i].gid;
            d->project = params[i].project;
            d->inherit = params[i].inherit;
            d->hmfs_flags = params[i].hmfs_flags;
            d->times = params[i].times;
        } else {
            unsigned m = i - workspace_limit;
            *d = (struct inherited_dir){0};
            d->inherit = fs_view->mounts[m].unbindable;
            d->mount_group = fs_view->mounts[m].group;
            d->parent_group = fs_view->mounts[m].parent;
            d->mount_kind = fs_view->mounts[m].mount_kind;
            d->mount_flags = fs_view->mounts[m].mount_flags;
            strcpy(d->name, fs_view->mounts[m].target);
            strcpy(d->target, fs_view->mounts[m].source);
        }
        if (++pending == sizeof dirs / sizeof *dirs) {
            if (zx_vmo_write(v, dirs, off, sizeof dirs))
                return -28;
            off += sizeof dirs;
            *count += pending;
            pending = 0;
        }
    }
    *count += pending;
    if (pending && zx_vmo_write(v, dirs, off, pending * sizeof *dirs))
        return -28;
    return ns_save(v, off + pending * sizeof *dirs);
}
int inherit_directories(uint32_t v, uint64_t off, unsigned count) {
    if (count > HUB_DIR_LIMIT + sizeof fs_view->mounts / sizeof *fs_view->mounts)
        return -22;
    // Keep the stack bounded and amortize VMO syscalls across adjacent records.
    struct inherited_dir batch[4];
    for (unsigned i = 0; i < count; i++) {
        if (!(i % 4) && zx_vmo_read(v, batch, off + i * sizeof *batch,
                                    (count - i < 4 ? count - i : 4) * sizeof *batch))
            return -EIO;
        const struct inherited_dir d = batch[i % 4];
        if (d.name[511] || d.label[255] || d.target[511] || d.name[0] != '/') {
            sb_preexec_fail("inherit-record", -EINVAL, "invalid directory record");
            return -EINVAL;
        }
        if (!d.mode) {
            int self = !d.parent_group && !strcmp(d.name, d.target);
            int present = 0;
            for (unsigned mi = 0; mi < fs_view->mount_count; ++mi) {
                struct guest_bind *m = &fs_view->mounts[mi];
                if (!strcmp(m->target, d.name) && !strcmp(m->source, d.target) &&
                    m->mount_kind == d.mount_kind && m->group == d.mount_group &&
                    m->parent == d.parent_group) {
                    present = 1;
                    break;
                }
            }
            if (present)
                continue;
            if (d.mount_kind > GM_SHAREFS || d.mount_flags >> 31 || d.inherit > 1 ||
                (d.inherit && d.mount_group) || d.mount_group > 64 || d.parent_group > 64 ||
                (d.mount_group && d.parent_group)) {
                char msg[200];
                int w = snprintf(msg, sizeof msg,
                                 "FL_INHERIT_FAIL badfield kind=%u fl=%x name=%.40s dst=%.40s g=%u p=%u inh=%u mcnt=%u\n",
                                 d.mount_kind, d.mount_flags, d.name, d.target, d.mount_group,
                                 d.parent_group, d.inherit, fs_view->mount_count);
                if (w > 0)
                    zx_debug_write(msg, (size_t)w < sizeof msg ? (size_t)w : sizeof msg - 1);
                return -22;
            }
            if (fs_view->mount_count >= sizeof fs_view->mounts / sizeof *fs_view->mounts)
                return -22;
            struct guest_bind *m = &fs_view->mounts[fs_view->mount_count];
            *m = (struct guest_bind){0};
            strcpy(m->source, d.target);
            strcpy(m->target, d.name);
            m->mount_kind = d.mount_kind;
            m->mount_flags = d.mount_flags;
            m->unbindable = d.inherit;
            m->group = d.mount_group;
            m->parent = d.parent_group;
            if (d.mount_kind != GM_BIND) {
                // A recursive bind translates the destination of typed
                // submounts. Require an already inherited matching source.
                if (!self) {
                    int known = 0;
                    for (unsigned j = 0; j < fs_view->mount_count; ++j) {
                        const struct guest_bind *src = fs_view->mounts + j;
                        if (src->mount_kind == d.mount_kind && !strcmp(src->source, d.target) &&
                            !src->unbindable && src->mount_flags == d.mount_flags) {
                            known = 1;
                            break;
                        }
                    }
                    if (!known || !storage_child(d.name)) {
                        sb_preexec_fail("inherit-submount", -EINVAL, d.name);
                        return -EINVAL;
                    }
                }
                ++fs_view->mount_count;
                continue;
            }
            if (pseudo_type(d.name)) {
                if (covering_mount(d.name, 0)) {
                    continue;
                }
                ++fs_view->mount_count;
                continue;
            }
            if (!d.mount_group && !d.parent_group && !d.inherit &&
                (below(d.name, "/sys") || below(d.name, "/dev"))) {
                ++fs_view->mount_count;
                continue;
            }
            int dir_bind_ok = (storage_child(d.name) || (boot_tmpfs_root(d.name) && self)) &&
                              mount_restore_target(d.name, d.parent_group) &&
                              mount_source(d.target, 0);
            if (!dir_bind_ok) {
                // File bind mounts (hosts, profile, dummyfile) have non-directory
                // sources/targets that mount_source() cannot model. Restore them
                // when the backing source exists, and skip stale binds instead of
                // failing fork with EINVAL (Linux fork inherits namespaces even
                // when a mount source later disappeared).
                int src_is_dir = 0, error = 0;
                const struct file *src_node = d.target[0] == '/'
                                                  ? sb_node_at_result(d.target, &src_is_dir, &error) : NULL;
                if (error) {
                    sb_preexec_fail("inherit-bind-read", error, d.name);
                    return error;
                }
                if (!src_node) {
                    sb_preexec_skip("inherit-bind-stale", -ENOENT, d.name);
                    continue;
                }
            }
            ++fs_view->mount_count;
            continue;
        }
        int config = 0;
#ifdef FL_CORE_IMAGES
        config = bundle_group(d.name) != NULL;
#endif
        if (!(((storage_tree(d.name) || config) && (d.mode >> 12) == 4) ||
                               ((d.mode >> 12) == 10 && d.target[0] &&
                                (storage_tree(d.name) || !strncmp(d.name, "/dev/", 5) ||
                                 !strncmp(d.name, "/tmp/", 5))))) {
            sb_preexec_fail("inherit-node", -EINVAL, d.name);
            return -EINVAL;
        }
        struct file *f = workspace(d.name, config ? CONFIGFS_DIR : WS_METADATA);
        if (!f)
            return -12;
        if ((d.mode >> 12) == 10 && install_link(f, d.target)) {
            sb_preexec_fail("inherit-link", -EINVAL, d.name);
            return -EINVAL;
        }
        f->mode = d.mode;
        unsigned j = ((uintptr_t)f - (uintptr_t)&params[0].file) / sizeof params[0];
        params[j].uid = d.uid;
        params[j].gid = d.gid;
        params[j].project = d.project;
        params[j].inherit = d.inherit;
        params[j].hmfs_flags = d.hmfs_flags;
        params[j].times = d.times;
        strcpy(params[j].label, d.label);
    }
    int rc = ns_restore(v, off + count * sizeof(struct inherited_dir));
    if (rc)
        sb_preexec_fail("inherit-namespace", rc, "namespace fd");
    return rc;
}
// Huawei Linux 6.6 dup_mmap preserves the backing of a live shared
// mapping even after credentials or the domain change. Send only that
// mapping's existing handle, never reopen a parameter by its old name.
void snapshot_parameter_index(struct fork_parameters *set) {
    *set = (struct fork_parameters){0};
    for (size_t i = 0; i < workspace_limit; ++i)
        if (params[i].shared)
            fork_parameter_add(set, params[i].shared);
}
int snapshot_parameter(uint64_t koid, uintptr_t addr, uint32_t *out) {
    return snapshot_parameter_indexed(NULL, koid, addr, out);
}
int snapshot_parameter_indexed(const struct fork_parameters *set, uint64_t koid,
                               uintptr_t addr, uint32_t *out) {
    zx_handle_t *source = NULL;
    const char *path = inherited_parameter(addr, koid, &source);
    if (!path && fork_parameter_possible(set, koid)) {
        for (size_t i = 0; koid && i < workspace_limit; i++) {
            if (params[i].shared != koid)
                continue;
            source = &params[i].vmo;
            path = params[i].path;
            break;
        }
    }
    if (!path)
        return 0;
    if (!source || !*source)
        return -9;
    int rc = zx_handle_duplicate(*source, ZX_RIGHT_SAME_RIGHTS, out);
    if (!rc)
        return 1;
    if (rc != ZX_ERR_ACCESS_DENIED || !*path)
        return -12;
    rc = hub_parameter_fork(path, source, out);
    return rc ? rc : 1;
}
static int param_index(const struct file *file) {
    if (!params)
        return -1;
    uintptr_t delta = (uintptr_t)file - (uintptr_t)&params[0].file;
    if (delta >= workspace_limit * sizeof *params || delta % sizeof params[0])
        return -1;
    return delta / sizeof params[0];
}
static void release_unlinked(const struct file *);
int debug_pseudo_node_is(const struct file *file);
int bpf_node_is(const struct file *file);
long bpf_unlink_path(const char *path, unsigned flags);
long bpf_unlink_path_ex(const char *path, unsigned flags, unsigned caller_pid, long dirfd);
void bpf_close_fd(int fd, const struct file *file);
long bpf_path(const char *path, long nr, uint64_t *x);
long bpf_fd(const struct file *file, int fd, long nr, uint64_t *x);
int bpf_mount_bpffs(const char *target, const uint64_t *x);
long bpf_mkdir_path(const char *path, unsigned mode);
int bpf_statfs(const char *path);
#include "functionfs.h"
#ifdef FL_CORE_IMAGES
#include "extra-dev.h"
#endif
int pty_node_is(const struct file *file);
void pty_close(int fd, const struct file *file);
long debug_pseudo_path(const char *path, long nr, uint64_t *x);
long debug_pseudo_fd(const struct file *file, int fd, long nr, uint64_t *x);
void debug_pseudo_close(int fd, const struct file *file);
int debug_pseudo_mount(const char *type, const char *target, unsigned long flags, const char *options);
int debug_pseudo_is_mount(const char *path);
unsigned debug_pseudo_statfs_magic(const char *path);
int debug_pseudo_chmod_chown(const char *path, long nr, uint64_t *x);
int debug_pseudo_umount(const char *target, unsigned long flags);
void pstore_console_append(const char *data, size_t len);
long pstore_console_snapshot(char *dst, size_t cap);
long fl_proc_ext_chmod_chown_path(const char *path, long nr, uint64_t *x, int trailing_slash);
long fl_proc_ext_chmod_chown_fd(const char *path, long nr, unsigned first, unsigned second);
long fl_proc_ext_path(const char *path, long nr, uint64_t *x, unsigned access_flags);
#include "inherit-group.inc"
#include "workspace-restart.inc"
#include "project-id.inc"
#include "hmfs-ioctl.inc"
static unsigned description(unsigned fd);
#include "bundle-files.inc"
#ifdef FL_CORE_IMAGES
static int restore_shared_pin(int i);
#endif
uint32_t backing(const struct file *file) {
    struct bundle_view *view = bundle_view(file);
    if (view)
        return view->vmo;
    int index = param_index(file);
#ifdef FL_CORE_IMAGES
    if (index >= 0 && params[index].pin.object)
        return restore_shared_pin(index) ? 0 : params[index].pin.vmo;
#endif
    return index < 0 ? 0 : params[index].vmo;
}
static struct file *mutable_node(const struct file *file) {
    // SQLite can unlink an open temporary database or rename over it.
    // Its descriptor continues to refer to the original VMO.
    int index = param_index(file);
    return index < 0 || !params[index].file.path ? NULL : &params[index].file;
}
// Seed only an empty, volatile PID 1 data tree. The commercial parameter
// service parses the file and decides whether to publish the value.
int seed_graphics_gl(void) {
    static const char path[] = "/data/service/el1/startup/parameters/public_persist_parameters";
    static const char entry[] = "persist.sys.graphic.GpuApitype=0\n";
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (pid != 1 || uid || workspace(path, 0) || lookup(path))
        return -17;
    struct file *f = workspace(path, 1);
    if (!f)
        return -12;
    zx_handle_t vmo = backing(f);
    if (zx_vmo_set_size(vmo, sizeof entry - 1) ||
        zx_vmo_write(vmo, entry, 0, sizeof entry - 1))
        return -5;
    workspace_size(f, sizeof entry - 1);
    f->mode = 0100600;
    static const char msg[] = "FL_GRAPHICS seeded volatile GpuApitype=0\n";
    zx_debug_write(msg, sizeof msg - 1);
    return 0;
}
#include "dma-heaps.h"
static int heap_device(const struct file *f) {
    if (!f || (f->mode >> 12) != 2 || !f->path)
        return 0;
#define MATCH_HEAP(name) if (!strcmp(f->path, name)) return 1;
    FL_DMA_HEAPS(MATCH_HEAP)
#undef MATCH_HEAP
    return 0;
}
struct fl_dma *dma_by_fd(long fd) {
    if (!by_fd(fd) || handles[fd].file != &handles[fd].buffer)
        return NULL;
    return handles[fd].dma_alias ? handles[fd].dma_alias : &handles[fd].dma;
}
static void install_dma(int i, const char *owner) {
    struct fl_dma *d = handles[i].dma_alias ? handles[i].dma_alias : &handles[i].dma;
    handles[i].buffer = (struct file){"anon_inode:dmabuf", NULL, d->size, 0100600};
    handles[i].flags = d->flags & 3;
    handles[i].cloexec = d->flags & 0x80000;
    strcpy(handles[i].buffer_owner, owner);
    fd_set_file(i, &handles[i].buffer);
}
static int heap_alloc(const char *name, unsigned cmd, uintptr_t arg) {
    if (cmd != FL_HEAP_ALLOC)
        return -25;
    struct fl_alloc a;
    if (__arch_copy_from_user(&a, (void *)arg, sizeof a))
        return -14;
    int i = 3;
    int limit = (int)guest_nofile_limit();
    i = fd_find(i, 0);
    if (i >= limit)
        return -24;
    struct fl_dma *d = &handles[i].dma;
    int rc = fl_board_heap_allocate ?
        fl_board_heap_allocate(name, d, (struct dma_buf *)d, &a) :
        fl_dma_create_coherent(d, (struct dma_buf *)d, &a);
    if (rc) {
        char hmsg[200];
        int hw = snprintf(hmsg, sizeof hmsg, "FL_HEAP_ALLOC_FAIL name=%.80s len=%llu fd_flags=%x flags=%llx rc=%d\n",
                          name ? name : "?", (unsigned long long)a.len, a.fd_flags,
                          (unsigned long long)a.heap_flags, rc);
        if (hw > 0)
            zx_debug_write(hmsg, (size_t)hw < sizeof hmsg ? (size_t)hw : sizeof hmsg - 1);
        return rc;
    }
    rc = fl_dma_set_exporter(d, name);
    if (rc) {
        fl_dma_close(d);
        return rc;
    }
    a.fd = i;
    if (__arch_copy_to_user((void *)arg, &a, sizeof a)) {
        fl_dma_close(d);
        return -14;
    }
    install_dma(i, guest_domain());
    return 0;
}
static const struct file ashmem_node = {"/dev/ashmem", NULL, 0, 0020666};
#define DESC_FILE_POS_MAGIC 0x46504f53u
static int create_description_state(unsigned fd);
static unsigned file_status(unsigned fd);

static struct event_state *desc_file_pos_state(unsigned fd) {
    struct event_state *es = handles[description(fd)].event_state;
    if (es && atomic_load_explicit(&es->file_pos_magic, memory_order_acquire) == DESC_FILE_POS_MAGIC)
        return es;
    return NULL;
}

#define FL_DESC_POS_HELPERS_DEFINED 1
static uint64_t desc_pos_load(unsigned fd) {
    struct event_state *es = desc_file_pos_state(fd);
    return es ? atomic_load_explicit(&es->file_pos, memory_order_relaxed) :
                (uint64_t)handles[description(fd)].pos;
}

static void desc_pos_store(unsigned fd, uint64_t value) {
    struct event_state *es = desc_file_pos_state(fd);
    if (es)
        atomic_store_explicit(&es->file_pos, value, memory_order_relaxed);
    else
        handles[description(fd)].pos = (size_t)value;
}

static void file_pos_lock(unsigned fd) {
    struct event_state *es = desc_file_pos_state(fd);
    if (!es)
        return;
    unsigned expected = 0;
    while (!atomic_compare_exchange_weak_explicit(&es->file_pos_guard, &expected, 1,
                                                  memory_order_acquire, memory_order_relaxed))
        expected = 0;
}

static void file_pos_unlock(unsigned fd) {
    struct event_state *es = desc_file_pos_state(fd);
    if (es)
        atomic_store_explicit(&es->file_pos_guard, 0, memory_order_release);
}

static int file_pos_init_shared(unsigned lead) {
    if (!handles[lead].event_state && create_description_state(lead))
        return -ENOMEM;
    struct event_state *es = handles[lead].event_state;
    if (!es)
        return -ENOMEM;
    unsigned expected = 0;
    while (!atomic_compare_exchange_weak_explicit(&es->file_pos_guard, &expected, 1,
                                                  memory_order_acquire, memory_order_relaxed))
        expected = 0;
    if (atomic_load_explicit(&es->file_pos_magic, memory_order_relaxed) != DESC_FILE_POS_MAGIC) {
        atomic_store_explicit(&es->file_pos, handles[lead].pos, memory_order_relaxed);
        atomic_store_explicit(&es->file_pos_magic, DESC_FILE_POS_MAGIC, memory_order_release);
    }
    atomic_store_explicit(&es->file_pos_guard, 0, memory_order_release);
    return 0;
}

// Resolve a workspace inode for a transferred VMO. Consumes vmo on success:
// either an existing inode slot already holds the same VMO object (vmo closed),
// or a new anonymous unlinked slot takes ownership of vmo. On failure leaves
// vmo open for the caller and returns NULL with *error set.
static struct file *binder_file_workspace_inode(zx_handle_t vmo, uint64_t size,
                                                unsigned mode, int *error) {
    zx_info_handle_basic_t info;
    if (!vmo || zx_object_get_info(vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL) ||
        info.type != ZX_OBJ_TYPE_VMO || !info.koid) {
        *error = -EINVAL;
        return NULL;
    }
    for (unsigned j = 0; j < workspace_limit; ++j) {
        if (!params[j].vmo || (params[j].file.mode >> 12) != 8)
            continue;
        zx_info_handle_basic_t other;
        if (zx_object_get_info(params[j].vmo, ZX_INFO_HANDLE_BASIC, &other, sizeof other,
                               NULL, NULL) || other.koid != info.koid)
            continue;
        ws_shared_refresh(&params[j].file);
        zx_handle_close(vmo);
        *error = 0;
        return &params[j].file;
    }
    if (!params && !(params = hub_slot_storage(sizeof *params))) {
        *error = -ENOMEM;
        return NULL;
    }
    while (available_slot < workspace_limit && params[available_slot].file.path)
        ++available_slot;
    unsigned idx = available_slot;
    if (idx >= HUB_DIR_LIMIT) {
        *error = -ENOSPC;
        return NULL;
    }
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    memset(&params[idx], 0, sizeof params[idx]);
    params[idx].vmo = vmo;
    params[idx].file = (struct file){params[idx].path, NULL, size, (mode & 07777u) | 0100000u};
    params[idx].uid = uid;
    params[idx].gid = gid;
    params[idx].private_file = 1;
    params[idx].ws_shared = 1;
    charge_inode(idx);
    if (idx == workspace_limit)
        workspace_sample(++workspace_limit, 0);
    *error = 0;
    return &params[idx].file;
}
// The immutable image is already mapped into both supervisors. Send a row
// number, never guest data, a pathname, or a handle to the backing volume.
// This covers libteec SendSecfile, where the sender closes its duplicate.
// Position is captured at handoff; concurrent cross-process seeks aren't shared.
static int binder_public_rom(const struct file *f) {
    return guest_rom_file(f) && (f->mode & 0004) && !strncmp(f->path, "/system/", 8) &&
           lookup_link(f->path) == f;
}
static int binder_shared_export(int, struct binder_fd_metadata *, zx_handle_t *);
static int binder_shared_import(int, const struct binder_fd_metadata *, const zx_handle_t *);
int binder_export_fd(int fd, struct binder_fd_metadata *meta, zx_handle_t *v) {
    const struct file *f = by_fd(fd);
    if (f && binder_public_rom(f)) {
        unsigned source = description(fd);
        uintptr_t offset = (uintptr_t)f - (uintptr_t)files;
        if (!files || offset % sizeof *f || offset / sizeof *f >= file_count ||
            guest_path_fd(fd) || (handles[source].flags & 3))
            return -EBADF;
        meta->kind = FL_BUFFER_ROM;
        meta->flags = 0;
        meta->rom_index = offset / sizeof *f;
        meta->rom_image = guest_rom_image();
        meta->rom_size = f->size;
        meta->rom_pos = handles[source].pos;
        const char *domain = handles[source].buffer_owner;
        if (!*domain || strlen(domain) >= sizeof meta->owner)
            return -EACCES;
        strcpy(meta->owner, domain);
        return 0;
    }
#ifdef FL_TEE_SIM
    if (by_fd(fd) == &tc_node) {
        static unsigned attempts;
        unsigned sample = ++attempts;
        if (!(sample & (sample - 1))) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            char msg[96];
            snprintf(msg, sizeof msg, "FL_TEE_EXPORT pid=%u rc=-9 samples=%u\n", pid, sample);
            zx_debug_write(msg, strlen(msg));
        }
        return -EBADF;
    }
#endif
    struct ashmem *ash = ashmem_by_fd(fd);
    if (ash) {
        if (guest_path_fd(fd))
            return -EBADF;
        meta->kind = FL_BUFFER_ASHMEM;
        meta->flags = handles[description(fd)].flags & 3;
        strcpy(meta->owner, handles[description(fd)].buffer_owner);
        return ashmem_export(ash, v);
    }
    struct fl_dma *d = dma_by_fd(fd);
    if (!d) {
        int rc = binder_shared_export(fd, meta, v);
        static unsigned errors;
        if (rc && ++errors <= 12) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            char line[192];
            int fsrc = !f ? 0 : backing(f) ? 1 : guest_rom_file(f) ? 2 : 0;
            snprintf(line, sizeof line,
                     "FL_FD_CLASS pid=%u stdio=%d native=%d type=%u pipe=%u pair=%u kind=%u rc=%d flags=%x opath=%d fsrc=%d\n",
                     pid, (unsigned)fd < 3, !!installed_linux_fd(fd), f ? f->mode >> 12 : 0,
                     f ? handles[fd].pipe_end : 0, f ? handles[fd].paired : 0, f ? handles[fd].kind : 0, rc,
                     f ? file_status(fd) : 0, f ? guest_path_fd(fd) : 0, fsrc);
            zx_debug_write(line, strlen(line));
        }
        return rc;
    }
    meta->kind = FL_BUFFER_DMA;
    meta->flags = d->flags & 3;
    strcpy(meta->owner, handles[fd].buffer_owner);
    return fl_dma_export_pair(d, v);
}
int binder_import_fd(const struct binder_fd_metadata *meta, const zx_handle_t *v) {
    if (!memchr(meta->owner, 0, sizeof meta->owner) ||
        !security_fd_use(guest_domain(), meta->owner))
        return -13;
    for (int i = fd_find(3, 0), end = (int)guest_nofile_limit(); i < end; ++i) {
        if (handles[i].file)
            continue;
        if (meta->kind == FL_BUFFER_ROM) {
            if (!files || meta->flags || !meta->rom_image || meta->rom_image != guest_rom_image() ||
                meta->rom_index >= file_count)
                return -EINVAL;
            const struct file *f = &files[meta->rom_index];
            if (f->size != meta->rom_size || !f->path || lookup_link(f->path) != f ||
                !binder_public_rom(f))
                return -EACCES;
            fd_set_file(i, f);
            handles[i].pos = meta->rom_pos;
            handles[i].flags = 0;
            handles[i].cloexec = 1;
            strcpy(handles[i].buffer_owner, meta->owner);
            return i;
        }
        if (meta->kind == FL_BUFFER_ASHMEM) {
            int rc = ashmem_import(&handles[i].ash, v[0], v[1]);
            if (rc)
                return rc;
            fd_set_file(i, &ashmem_node);
            handles[i].flags = meta->flags;
            handles[i].cloexec = 1;
            strcpy(handles[i].buffer_owner, meta->owner);
            return i;
        }
        if (meta->kind != FL_BUFFER_DMA)
            return binder_shared_import(i, meta, v);
        struct fl_dma *d = &handles[i].dma;
        int rc = fl_dma_import_pair(d, (struct dma_buf *)d, v, meta->flags | 0x80000);
        if (rc)
            return rc;
        install_dma(i, meta->owner);
        return i;
    }
    return -24;
}
struct ashmem *ashmem_by_fd(long fd) {
    return by_fd(fd) == &ashmem_node ? &handles[description(fd)].ash : NULL;
}
#include "ranges.h"
static struct lock_list record_locks;
static void forget_interests(int fd);
static void epoll_release(int fd);
static void rights_pending_close(void *pending);
static void notify_close(int fd);
static int proc_mount_node(const struct file *);
static int input_device(const struct file *file) {
#ifdef FL_CORE_IMAGES
    int hdf = extra_input_index(file);
    if (hdf)
        return hdf;
#endif
    if (!file || !file->path || strncmp(file->path, "/dev/input/event", 16))
        return 0;
    char n = file->path[16];
    return n >= '0' && n < '0' + VI_MAX && !file->path[17] ? 1 + n - '0' : 0;
}
static int poll_alias(int);
#ifdef FL_CORE_IMAGES
static void mc_detach(int);
static void wake_event_sleepers(int, int);
unsigned input_available(void) {
    struct vi_reply r;
    int n = hub_input(VI_COUNT, 0, 0, 0, &r, NULL);
    return n > 0 && n <= VI_MAX ? (unsigned)n : 0;
}
#endif
#ifdef FL_TEE_SIM
#include "tee-description.inc"
#endif
#ifdef FL_CORE_IMAGES
// Hub tickets identify open descriptions, not reusable guest FD numbers.
static uint64_t sign_slots[16];
static int reserve_sign_slot(unsigned fd, unsigned mode) {
    for (unsigned i = 0; i < 16; ++i) {
        if (sign_slots[i] == UINT64_MAX)
            continue;
        unsigned bit = __builtin_ctzll(~sign_slots[i]);
        unsigned slot = i * 64 + bit;
        int rc = hub_sign_device(slot, mode);
        if (rc)
            return rc;
        sign_slots[i] |= 1ULL << bit;
        handles[fd].sign_slot = slot + 1;
        return 0;
    }
    return -EMFILE;
}
#endif
#include "bbox.h"
static int bbox_node(const struct file *);
struct fl_poll_source;
struct kmsg_open;
static int kmsg_node(const struct file *);
static void kmsg_close_fd(int);
static int kmsg_poll(int, struct fl_poll_source *);
static long kmsg_call(int, long, uint64_t *);
static struct kmsg_open *kmsg_ensure_open(int);
static void bbox_close(int);
static const struct file inet_socket_node = {"socket:[inet]", NULL, 0, 0140777};
// Zircon channels have no DUPLICATE right. Ask the owning worker for a
// fresh endpoint referring to the same kernel file.
static int inet_clone_channel(zx_handle_t ch, zx_handle_t *out) {
    struct inet_req req = {.magic = INET_MAGIC, .op = INET_OP_CLONE};
    struct inet_rep rep;
    zx_channel_call_args_t a = {.wr_bytes = &req, .wr_num_bytes = sizeof req,
        .rd_bytes = &rep, .rd_num_bytes = sizeof rep, .rd_handles = out, .rd_num_handles = 1};
    uint32_t bytes = 0, n = 0;
    int rc = zx_channel_call(ch, 0, zx_deadline_after(INET_RPC_QUICK_TIMEOUT_NS), &a, &bytes, &n);
    if (!rc && n == 1 && inet_rep_valid(&rep, bytes, 0) && !rep.result)
        return 0;
    if (n) zx_handle_close(*out);
    return ZX_ERR_NO_RESOURCES;
}
static void package_retarget(unsigned, unsigned);
static unsigned char inet_fd_fam[MAXFD];
#include "duplicate.inc"
#include "memfd.inc"
// The first two words are init's auxv copy. Only an inherited sealed cache
// can supply the third word, and it is still an untrusted VMAR request.
int guest_prelink_cache(const uint64_t aux[2], uintptr_t *hint) {
    FOR_OPEN_FD(unsigned, i, 0) {
        struct guest_memfd *m = handles[i].memfd;
        if (!m || handles[i].cloexec || strcmp(m->state->name, "/memfd:relro_cache (deleted)"))
            continue;
        int rc = memfd_lock(m->state);
        if (rc)
            return rc;
        uint64_t header[5];
        size_t length = m->state->size;
        if ((m->state->seals & 0x17) != 0x17)
            rc = -EPERM;
        else if (length < sizeof header || zx_vmo_read(m->data, header, 0, sizeof header) ||
                 memcmp(header, aux, 16) || !header[2] || (header[2] & 4095) ||
                 header[2] > UINTPTR_MAX - FL_PRELINK_SPAN || header[4] != length ||
                 header[3] > (length - sizeof header) / 32)
            rc = -EINVAL;
        else
            *hint = header[2];
        memfd_unlock(m->state);
        return rc;
    }
    return -ENOENT;
}
static void close_file_locks(int, const struct file *);
#ifdef FL_CORE_IMAGES
#include "install-inode.inc"
#include "../keymgr/device.h"
static int cert_copy(void *dest, uintptr_t ptr, size_t n) {
    return __arch_copy_from_user(dest, (const void *)ptr, n) != 0;
}
static __attribute__((noinline)) int cert_ioctl(unsigned fd, unsigned cmd, uintptr_t arg) {
    // Restrict certificate operations to the native key_enable service.
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (!pid || uid || !exe_path || strcmp(exe_path, "/system/bin/key_enable") ||
        strcmp(guest_domain(), "u:r:key_enable:s0"))
        return -EACCES;
    struct fl_cert_meta meta;
    int parse = fl_cert_decode(cmd, arg, cert_copy, &meta);
    if (!parse && !meta.chain) {
        parse = hub_sign_parse(fd, meta.body.der, meta.length);
        static unsigned parses;
        if (parses++ < 8) {
            char report[96];
            snprintf(report, sizeof report, "FL_CERT_PARSE cmd=%x bytes=%u rc=%d\n",
                     cmd, meta.length, parse);
            zx_debug_write(report, strlen(report));
        }
    }
    int matches = 0;
    if (!parse && !meta.chain && !meta.local) {
        const struct file *catalog = lookup("/system/etc/security/trusted_root_ca.json");
        if (catalog)
            matches = fl_cert_match(catalog->data, catalog->size, meta.body.der, meta.length);
    }
    int policy = -1;
    if (!parse && meta.chain)
        policy = security_code_sign_chain(guest_domain(), cmd == FL_CERT_REMOVE);
    // Require both the guest policy decision and native driver authorization.
    int result = parse ? parse : policy == 0 ? -EACCES : -EOPNOTSUPP;
    if (!parse && meta.chain && policy == 1)
        result = hub_sign_chain(fd, cmd == FL_CERT_REMOVE, meta.body.rule.subject,
                                meta.body.rule.issuer, meta.type, meta.depth);
    if (!parse && !meta.chain && meta.local && meta.afu)
        result = hub_sign_local(fd, cmd == FL_CERT_DEACTIVATE, meta.body.der, meta.length);
    if (!parse && !meta.chain && !meta.local && !meta.afu) {
        if (!matches)
            result = -EKEYREJECTED;
        else if (cmd == FL_CERT_ACTIVATE)
            result = hub_sign_activate(fd, meta.body.der, meta.length);
        else if (cmd == FL_CERT_DEACTIVATE)
            result = hub_sign_deactivate(fd, meta.body.der, meta.length);
    }
    if (!parse && !meta.chain) {
        // Keep local outcomes visible after the initial chain policy burst.
        // AFU here is the request bit, not evidence of an authenticated unlock.
        static unsigned toggles[2][2][2];
        unsigned remove = cmd == FL_CERT_DEACTIVATE;
        unsigned n = ++toggles[!!meta.local][remove][!!result];
        if (!(n & (n - 1))) {
            char line[128];
            snprintf(line, sizeof line,
                     "FL_CERT_TOGGLE local=%u requested_afu=%u remove=%u rc=%d sample=%u\n",
                     meta.local, meta.afu, remove, result, n);
            zx_debug_write(line, strlen(line));
        }
    }
    static unsigned samples;
    if (samples++ < 24) {
        char text[172];
        if (!parse) {
            snprintf(text, sizeof text,
                     "FL_CERT_ABI cmd=%x bytes=%u afu=%u local=%u type=%u depth=%u cbg_g2=%d policy=%d\n",
                     cmd, meta.length, meta.afu, meta.local, meta.type, meta.depth,
                     matches, policy);
            zx_debug_write(text, strlen(text));
        }
        snprintf(text, sizeof text, "FL_SIGN_DEVICE ioctl=%x rc=%d\n", cmd, result);
        zx_debug_write(text, strlen(text));
    }
    return result;
}
// /system/etc/ueventd.config assigns the guest software device to watchdog.
static const struct file watchdog_node = {"/dev/watchdog", NULL, 0, 0020660};
static void watchdog_release(unsigned fd);
static const struct file sign_node = {"/dev/code_sign", NULL, 0, 0020600};
static unsigned char policy_value[2];
static const struct file policy_node = {
    "/proc/sys/fs/verity/require_signatures", policy_value, sizeof policy_value, 0100644
};
// Per-open, read-only snapshot. A dup keeps the same file and cursor.
// Reuse a slot only after the last descriptor referencing it has closed.
static int proc_verity_file(const struct file **out) {
    static struct { struct file file; unsigned char bytes[FL_PROC_LINE]; } slots[8];
    if (!exe_path || strcmp(exe_path, "/system/bin/key_enable"))
        return -EACCES;
    for (unsigned i = 0; i < sizeof slots / sizeof slots[0]; ++i) {
        int j = fd_find(0, 1);
        while (j < MAXFD && handles[j].file != &slots[i].file)
            j = fd_find(j + 1, 1);
        if (j < MAXFD)
            continue;
        int n = hub_verity_listing(slots[i].bytes, sizeof slots[i].bytes);
        if (n < 0)
            return n;
        slots[i].file = (struct file){"/proc/keys", slots[i].bytes, (size_t)n, 0100400};
        *out = &slots[i].file;
        return 0;
    }
    return -EMFILE;
}
#endif
#include "storage-view.inc"
static void release_unlinked(const struct file *);
static void signal_fd_close(int);
static void fifo_on_close_pre(int fd);
static void fifo_reap_slots(void);
static void proc_mount_close(const struct file *);
#ifdef FL_CORE_IMAGES
static void sec_vfs_close(const struct file *);
#endif
// The open description retains the Linux socket watch through descriptor
// retirement. Only the final alias disconnects pending poll waiters.
static void *take_linux_file(int fd) {
    int last = poll_alias(fd) < 0;
    void *file = handles[fd].linux_file;
    forget_interests(fd);
    if (last)
        fl_socket_watch_detach(&handles[fd].watch);
    release_description(fd);
    fd_clear(fd);
    return (last || linux_ops.get) ? file : NULL;
}
#ifdef FL_CORE_IMAGES
#include "../display/dpu-resource.inc"
#include "../display/cmdlist.inc"
#endif
static int display_cmdlist_file(const struct file *file) {
#ifdef FL_CORE_IMAGES
    return file == &cmdlist_node;
#else
    (void)file;
    return 0;
#endif
}
static void close_fd(int i) {
    if (handles[i].linux_file) {
        void *owned = take_linux_file(i);
        if (owned)
            linux_ops.put(owned);
        return;
    }
    signal_fd_close(i);
    const struct file *closing = handles[i].file;
    fifo_on_close_pre(i);
    if (bbox_node(closing))
        bbox_close(i);
#ifdef FL_CORE_IMAGES
    if (closing == &dpu_node && poll_alias(i) < 0)
        dpu_release(i);
    if (closing == &cmdlist_node && poll_alias(i) < 0)
        cmdlist_release(i);
    if (closing == &watchdog_node)
        watchdog_release(i);
    if (closing == &sign_node && handles[i].sign_slot && poll_alias(i) < 0) {
        unsigned slot = handles[i].sign_slot - 1;
        if (!hub_sign_device(slot, -1))
            sign_slots[slot / 64] &= ~(1ULL << (slot % 64));
    }
#endif
    notify_close(i);
    close_bundle(handles[i].file, i);
#ifdef FL_CORE_IMAGES
    mc_detach(i);
    if (input_device(closing) && handles[i].event) {
        wake_event_sleepers(i, -1);
        if (poll_alias(i) < 0) {
            struct vi_reply reply;
            hub_input(VI_CLOSE, handles[i].kind, 0, 0, &reply, NULL);
        }
    }
#endif
    forget_interests(i);
    if (handles[i].inet_ch) {
        if (closing == &inet_socket_node && poll_alias(i) < 0) {
            struct inet_req close_req = {.magic = INET_MAGIC, .op = INET_OP_CLOSE};
            zx_channel_write(handles[i].inet_ch, 0, &close_req, sizeof close_req, NULL, 0);
        }
        zx_handle_close(handles[i].inet_ch);
    }
    if (kmsg_node(closing))
        kmsg_close_fd(i);
    release_description(i);
    epoll_release(i);
    struct peer_cmdline *peer_args = handles[i].peer_args;
#ifdef FL_NVE
    if (handles[i].oem_volume)
        zx_handle_close(handles[i].oem_volume);
#endif
    close_file_locks(i, closing);
    if (handles[i].memfd) {
        memfd_put(handles[i].memfd);
        fd_clear(i);
        return;
    }
    if (handles[i].event_vmo) {
        zx_vmar_unmap(zx_vmar_root_self(), (uintptr_t)handles[i].event_state, 4096);
        zx_handle_close(handles[i].event_vmo);
    }
    if (dma_by_fd(i)) {
        fl_dma_close(dma_by_fd(i));
        free(handles[i].dma_alias);
    }
#ifdef FL_TEE_SIM
    if (handles[i].tc)
        tc_release(i);
#endif
    if (handles[i].file == &ashmem_node)
        ashmem_close(&handles[i].ash);
    if (handles[i].event)
        zx_handle_close(handles[i].event);
    if (handles[i].spawn_control)
        zx_handle_close(handles[i].spawn_control);
    if (handles[i].pending)
        zx_handle_close(handles[i].pending);
    if (handles[i].connected)
        zx_handle_close(handles[i].connected);
    if (handles[i].listener)
        zx_handle_close(handles[i].listener);
    if (handles[i].datagram)
        zx_handle_close(handles[i].datagram);
    if (handles[i].port)
        zx_handle_close(handles[i].port);
    rights_pending_close(handles[i].rights_pending);
    if (handles[i].mount_file) {
        mount_file_close(i);
        fd_clear(i);
        return;
    }
    fd_clear(i);
    release_unlinked(closing);
    proc_mount_close(closing);
#ifdef FL_CORE_IMAGES
    sec_vfs_close(closing);
#endif
    debug_pseudo_close(i, closing);
    pty_close(i, closing);
    bpf_close_fd(i, closing);
    if (peer_args && !--peer_args->refs)
        free(peer_args);
    fifo_reap_slots();
}
void binder_revoke_fd(int fd) {
    if ((unsigned)fd < MAXFD && handles[fd].file)
        close_fd(fd);
}
static const struct file epoll_node = {"anon_inode:[eventpoll]", NULL, 0, 0};

const struct file *by_fd(long fd) { return fd >= 0 && fd < MAXFD && handles[fd].file != &linux_slot ? handles[fd].file : NULL; }
static long copyout(long target, const void *src, size_t len) {
    return __arch_copy_to_user((void *)target, src, len) ? -14 : (long)len;
}
#include "fbdev.inc"
int getpath(char *path, uintptr_t ptr) {
    return strncpy_from_user_nofault(path, (const void *)ptr, 512);
}
static int pathname_suffix(char *path, uintptr_t src, int *trailing_slash) {
    int rc = getpath(path, src);
    if (rc)
        return rc;
    size_t n = 0;
    for (const char *p = path; *p; p++) {
        if (*p == '/' && n && path[n - 1] == '/')
            continue;
        path[n++] = *p;
    }
    if (trailing_slash)
        *trailing_slash = n && path[n - 1] == '/';
    if (n > 1 && path[n - 1] == '/')
        n--;
    path[n] = 0;
    return 0;
}
static int pathname(char *path, uintptr_t src) {
    return pathname_suffix(path, src, NULL);
}
static int resolve_at(int dir, char *path);
#include "xattrs.inc"
#include "xattr-list.inc"
// Called under the guest gate after IN_DELETE_SELF or descriptor teardown.
// A mapped VMO survives handle close. Linked entries and shared parameters
// retain their ownership. Unlinked symlinks use the ordinary name index.
static void release_unlinked(const struct file *file) {
    int index = param_index(file);
    if (index >= 0 && params[index].path[0])
        ws_touch(index);
#ifdef FL_CORE_IMAGES
    if (index >= 0 && params[index].path[0] && params[index].pin.vmo)
        park_shared_pin(index);
#endif
    if (index < 0 || !params[index].file.path || params[index].path[0] ||
        params[index].shared || (file->mode >> 12 != 8 && file->mode >> 12 != 4 &&
            file->mode >> 12 != 10 && file->mode >> 12 != 2 && file->mode >> 12 != 6 && file->mode >> 12 != 12))
        return;
    FOR_OPEN_FD(unsigned, i, 0)
        if (handles[i].file == file)
            return;
    for (unsigned i = 0; i < sizeof attrs / sizeof *attrs; ++i)
        if (attrs[i].file == file)
            memset(&attrs[i], 0, sizeof attrs[i]);
#ifdef FL_CORE_IMAGES
    drop_pin(index);
    if (params[index].private_label)
        hub_private_release(params[index].vmo);
#endif
    if ((file->mode >> 12) == 10) {
        --link_count;
    }
    struct workspace_usage *u = &usage[params[index].pool];
    u->pages -= fs_pages(file->size);
    --u->files;
    if (params[index].vmo)
        zx_handle_close(params[index].vmo);
    vfs_acl_forget(file);
    ws_dequeue(index);
    memset(&params[index], 0, sizeof params[index]);
    if ((unsigned)index < available_slot)
        available_slot = index;
    while (workspace_limit && !params[workspace_limit - 1].file.path)
        --workspace_limit;
}
#ifdef FL_NVE
#include "nve-guest.inc"
#endif
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
#ifdef FL_CORE_IMAGES
#include "usb-meta.inc"
#include "input-sysfs.inc"
static int usb_lookup(int id, const struct file **file);
static int usb_meta_change(const struct file *f, int chmod, unsigned a, unsigned b);
#endif
#include "device-attrs.inc"
#include "panel-sysfs.inc"
#include "devfreq-sysfs.inc"
#include "power-sysfs.inc"
#endif
#include "access-dac.inc"
#ifdef FL_CORE_IMAGES
#include "configfs-bundle.inc"
#endif
// A restarted installer may have no local copy of the published parent.
// Check its DAC without creating entries during a read-only lookup.
// Called with the guest gate held (file_dispatch and its event_call helpers).
static int installer_parent_access(const char *path, unsigned want, int flags) {
    char parent[512];
    strcpy(parent, path);
    char *slash = strrchr(parent, '/');
    if (!slash)
        return -ENOENT;
    *slash = 0; // caller verified the public subtree
    const struct file *dir = workspace(parent, 0);
    if (!dir)
        dir = lookup(parent);
    if (dir)
        return dir->mode >> 12 == 4 ? access_node(dir, want, flags) : -ENOTDIR;
    struct hub_dir meta;
    unlock_guest();
    int found = hub_directory_lookup(parent, &meta);
    lock_guest();
    dir = workspace(parent, 0);
    if (!dir)
        dir = lookup(parent);
    if (dir)
        return dir->mode >> 12 == 4 ? access_node(dir, want, flags) : -ENOTDIR;
    if (!found)
        return -ENOENT;
    if (meta.mode >> 12 != 4)
        return -ENOTDIR;
    struct file info = {.path = parent, .mode = meta.mode};
    int rc = access_node(&info, 0, flags);
    return rc ? rc : access_mode_as(&info, want, flags, meta.uid, meta.gid);
}
#ifdef FL_CORE_IMAGES
#include "hguard-watchdog.inc"
#include "hguard.inc"
#include "fom.inc"
#endif
#include "file-locks.inc"
#include "pids.h"
const char *cg_vfs_mount_target(const char *path) {
    struct guest_bind *m = covering_mount(path, 0);
    return m && m->mount_kind == GM_CGROUP ? m->target : NULL;
}
static int cg_visible(const char *path) {
    struct guest_bind *m = covering_mount(path, 0);
    if (m)
        return m->mount_kind == GM_CGROUP && cg_fs_magic(m->target) != 0;
    return cg_path_visible(path);
}
#ifdef FL_CORE_IMAGES
static long sec_ext4_meta(const char *path, long nr, uint64_t *x);
#endif
static long sock_chmod_path(const char *path, unsigned mode_perm);
static long sock_chown_path(const char *path, unsigned uid, unsigned gid);
static long sock_unlink_path(const char *path, int trailing_slash);
static long sock_xattr_path(const char *path, long nr, const char *key, uint64_t *x, int list);
static long sock_xattr_fd(unsigned fd, long nr, const char *key, uint64_t *x, int list);
static long cg_xattr_path(const char *path, long nr, const char *key, uint64_t *x, int list);
static int dev_extra_change(const char *path, unsigned base_mode, unsigned base_uid,
                            unsigned base_gid, int chmod, unsigned first, unsigned second);
static int dev_extra_view(const char *path, unsigned *mode, uint64_t *ids);
static long vx_chmod_chown(const char *path, long nr, uint64_t *x, int trailing_slash);
static long vx_chmod_chown_fd(const struct file *file, long nr, unsigned first, unsigned second);
#include "pty-glue.inc"
#define SB_HAS_FIFO 1
// Set by a successful ArkWeb package open. Only fixed tokens and descriptor
// classes are logged, never message contents or epoll user data.
static _Atomic unsigned web_client_pid;
#define FL_WEB_POLL_TRACE 1
#include "events.inc"
static void ws_forget_name(unsigned i) {
    struct file *file = &params[i].file;
    notify_change(file, I_DELETE_SELF, 0);
    workspace_unindex(file);
    params[i].path[0] = 0;
    release_unlinked(file);
}
#include "sync-fence.inc"
#include "binder-shared-fd.inc"
#ifdef FL_CORE_IMAGES
#include "extra-dev.inc"
#endif
#include "socket-xattr.inc"
#include "oom-file.inc"
#ifdef FL_CORE_IMAGES
#include "proc-table.h"
extern struct task_table *tasks;
#endif
#include "proc-mounts.inc"
#ifdef FL_CORE_IMAGES
#include "rs-marker.inc"
#define FL_RS_MARKER
#endif
#include "debug-pseudo.inc"
#include "bbox.inc"
#include "kmsg.inc"
#include "mount-ns-fd.inc"
#include "guest-root.inc"
#ifdef FL_CORE_IMAGES
#include "volume-ext4.inc"
#endif
#include "vsec-dev.inc"
#include "vdev-extra.inc"
#include "bpf-glue.inc"
#include "fb34-fd-fork.inc"

static int resolve_at(int dir, char *path) {
    if (fs_view->root[0] || ((unsigned)dir < MAXFD && handles[dir].mount_file))
        return rooted_path(dir, path, 0);
    if (*path == '/')
        return resolve_mount(path);
    if (!*path)
        return -2;
    const char *base = fs_view->cwd;
    if (dir != -100) {
        const struct file *f = by_fd(dir);
        if (!f)
            return -9;
        if ((f->mode >> 12) != 4)
            return -20;
        base = f->path;
    }
    size_t n = strlen(base), len = strlen(path) + 1;
    if (!n)
        return -2; // detached directory
    int slash = base[n - 1] != '/';
    if (n + slash + len > 512)
        return -36;
    memmove(path + n + slash, path, len);
    memcpy(path, base, n);
    if (slash)
        path[n] = '/';
    return resolve_mount(path);
}
const struct file *guest_exec_at(int dirfd, const char *name, int follow, char out[512]) {
    char path[512];
    if (!name || !name[0] || strlen(name) >= sizeof path)
        return NULL;
    strcpy(path, name);
    int rc;
    if (fs_view->root[0] || ((unsigned)dirfd < MAXFD && handles[dirfd].mount_file))
        rc = rooted_path(dirfd, path, follow);
    else
        rc = resolve_at(dirfd, path);
    if (rc)
        return NULL;
    const struct file *f = follow ? lookup(path) : lookup_link(path);
    if (!f || strlen(f->path) >= 512)
        return NULL;
    strcpy(out, path);
    return f;
}
// The VMO workspace is private to this process. Account allocated names,
// including unlinked entries still holding a VMO, against the same pool.
static struct guest_statfs workspace_info(const struct file *file) {
    int i = param_index(file);
    unsigned pool = i < 0 ? 0 : params[i].pool;
    uint64_t total = 0;
    unsigned count = 0;
    for (unsigned k = 0; k < 3; ++k) {
        total += usage[k].pages;
        count += usage[k].files;
    }
    struct guest_statfs info = fs_info(0x01021994, zx_system_get_physmem()/8192,
                                       total, HUB_DIR_LIMIT, count, 0);
    if (file && file->path) {
        info.flags |= storage_flags(file->path);
        if (storage_tree(file->path))
            info.fsid[0] = guest_log_volume(file->path) ? 0x464c4c47 : 0x464c5753;
    }
    if (pool) {
        uint64_t cap = zx_system_get_physmem() / 8192;
        uint64_t free = usage[pool].pages < cap ? cap - usage[pool].pages : 0;
        info.blocks = cap;
        if (info.bavail > free)
            info.bfree = info.bavail = free;
        info.fsid[0] = pool;
        info.flags |= 2 | 8; // ST_NOSUID | ST_NOEXEC
    }
    return info;
}
#ifdef FL_TEST_INODE_LIMIT
// Independent full recount for the guest test only. Production writes and
// statfs never traverse the inode table for this accounting.
int workspace_verify_usage(void) {
    struct workspace_usage scan[3] = {0};
    for (unsigned i = 0; i < workspace_limit; ++i) {
        if (!params[i].file.path)
            continue;
        unsigned pool = params[i].pool;
        if (pool > 2 || (*params[i].path && shm_pool(params[i].path) != pool))
            return -1;
        scan[pool].pages += fs_pages(params[i].file.size);
        ++scan[pool].files;
    }
    for (unsigned i = 0; i < 3; ++i)
        if (scan[i].pages != usage[i].pages || scan[i].files != usage[i].files)
            return -1;
    return 0;
}
#endif
static int allow_resize(const struct file *f, size_t size) {
    if (fs_pages(size) <= fs_pages(f->size))
        return 1;
    struct guest_statfs info = workspace_info(f);
    return fs_can_grow(&info, f->size, size);
}
#include "fs28-shm.inc"
// The PAL reports an all-or-nothing copy. Stop at the guest page boundary
// so a fault on the next page does not discard an accessible prefix.
static size_t guest_io_chunk(uintptr_t addr, size_t remaining) {
    size_t page = 4096 - (addr & 4095);
    return remaining < page ? remaining : page;
}
static int in_mount(const char *path, const char *mount) {
    size_t n = strlen(mount);
    return !strncmp(path, mount, n) && (!path[n] || path[n] == '/');
}
static int socket_statfs(uint64_t out) {
    // Pathname sockets live in tmpfs-backed devtmpfs. restorecon stats this
    // filesystem before relabeling the socket node.
    struct guest_statfs info = fs_info(0x01021994, zx_system_get_physmem() / 8192, 0, HUB_DIR_LIMIT, 0, 0);
    return copyout(out, &info, sizeof info) < 0 ? -14 : 0;
}
static int filesystem_info(const struct file *file, const char *path, uint64_t out) {
    struct guest_statfs info;
#ifdef FL_CORE_IMAGES
    long sec_fs = sec_ext4_statfs(path, out);
    if (sec_fs != -38)
        return (int)sec_fs;
#endif
    long ffs_fs = fl_ffs_statfs(path, out);
    if (ffs_fs != -38)
        return ffs_fs;
    long devpts_fs = pty_statfs_path(path, out);
    if (devpts_fs != -38)
        return devpts_fs;
    unsigned dp_magic = debug_pseudo_statfs_magic(path);
    if (dp_magic) {
        info = fs_info(dp_magic, 1024, 0, 1024, 0, 0);
        return copyout(out, &info, sizeof info) < 0 ? -14 : 0;
    }
    if (cg_visible(path)) {
        const char *cmt = cg_vfs_mount_target(path);
        struct cg_req req = {.action = CG_LOOKUP, .mount_target = cmt};
        int error = guest_cgroup(path, &req);
        if (error)
            return error;
        unsigned cmagic = cg_fs_magic(cmt ? cmt : path);
        info = fs_info(cmagic ? cmagic : 0x27e0eb, 0, 0, 0, 0, 0);
    } else if (proc_mount_statfs(path))
        info = fs_info(0x9fa0, 0, 0, 0, 0, 0);
    else if (bpf_statfs(path))
        info = fs_info(0xcafe4a11, 0, 0, 0, 0, 0);
    else if (in_mount(path, "/sys") && !in_mount(path, "/sys/fs/selinux") &&
             covering_mount("/sys", 0))
        info = fs_info(0x62656572, 0, 0, 0, 0, 0);
    else if (in_mount(path, "/config") && covering_mount("/config", 0)) {
#ifdef FL_CORE_IMAGES
        if (!file && bundle_config_scope(path))
            return -ENOENT;
#endif
        info = fs_info(0x62656570, 0, 0, 0, 0, 0);
        info.flags |= storage_flags(path);
    } else if (security_path(path))
        info = fs_info(0xf97cff8c, 0, 0, 0, 0, 0);
    else if (devtmpfs_view_contains(path)) {
        info = workspace_info(file);
        info.flags |= 2; // devtmpfs mounts MS_NOSUID by default
    } else if (!file)
        return -2;
    else if (backing(file) || storage_tree(path) || in_mount(path, "/tmp"))
        info = workspace_info(file);
    else {
        // The immutable index exposes one logical tree, independent of
        // whether its source partitions used EROFS or ext4.
        static const struct file *cached;
        static uint64_t blocks;
        if (cached != files) {
            blocks = 0;
            for (size_t i = 0; i < file_count; i++)
                blocks += fs_pages(files[i].size);
            cached = files;
        }
        info = fs_info(0x7275, blocks, blocks, file_count, file_count, 1);
    }
    return copyout(out, &info, sizeof info) < 0 ? -14 : 0;
}
#include "rename.inc"
#include "workspace-hardlink.inc"
#include "transfer-file.inc"
#ifdef FL_CORE_IMAGES
#include "usb-guest.inc"
#endif
// Metadata-only fallback for a restarted installer. Ordinary open (including
// nonexclusive creation) never obtains a handle from this protocol.
// Called only from the !file branch of file_dispatch with the guest gate held.
static long installer_metadata(const char *path, long nr, const uint64_t *x,
                               int access_flags, int trailing_slash) {
    char name[512];
    strcpy(name, path);
    uint64_t size;
    unsigned mode;
    unlock_guest();
    int rc = hub_installer_file(name, 0, &size, &mode);
    lock_guest();
    if (rc)
        return rc == -ENODEV ? -ENOENT : rc;
    if (workspace(name, 0))
        return -ENOENT; // A concurrent local import won; the caller re-resolves it.
    if (mode >> 12 != 8 || !(mode & 4) || size > INT64_MAX)
        return -EIO;
    rc = installer_parent_access(name, 1, nr == FL_faccessat ? access_flags & ~0x1000 : 0x200);
    if (rc)
        // A lost parent after a positive lookup must not permit O_EXCL
        // to create a second local file over the registered name.
        return rc == -ENOENT ? -ESTALE : rc;
    if (nr == FL_openat)
        return -EEXIST;
    if (trailing_slash)
        return -ENOTDIR;
    if (nr == FL_readlinkat)
        return -EINVAL;
    if (nr == FL_faccessat) {
        struct file info = {.path = name, .size = size, .mode = mode};
        // Match the public bundle owner reported to foundation.
        rc = access_mode_as(&info, x[2], access_flags, 3060, 0);
        return rc ? rc : (x[2] & 2) ? -EROFS : 0;
    }
    uint64_t st[16] = {1, installer_name_ino(name), mode | (1UL << 32), 3060,
                       0, 0, size, 4096, (size + 511) / 512};
    return copyout(x[2], st, sizeof st) < 0 ? -EFAULT : 0;
}
#include "el5.inc"
#include "fscrypt-abi.inc"
#include "openat2.inc"
#include "root-dir-access.inc"
#include "utimens.inc"
#include "file-range.inc"
#include "fs28-fifo.inc"
#ifdef FL_TEE_SIM
#include "fbex.inc"
#ifdef FL_CRYPT_BOUND
#include "fbex-device.h"
#endif
#endif
#include "encaps.inc"
#include "bootfs-io.inc"
#include "pk32-bio.inc"
#include "pk32-ifioctl.inc"
#include "player-zip.inc"
#define FL_PLAYER_ZIP_TRACE
#include "package-io.inc"
#undef FL_PLAYER_ZIP_TRACE
#include "yundun-lib.inc"
#include "fs28-haplib.inc"
#include "f31-devnode.inc"
#include "stream-position.h"
static long file_dispatch(long nr, uint64_t *x, char path[512]) {
    if (nr == FL_memfd_create)
        return memfd_new(x[0], x[1]);
    if (nr == FL_utimensat) {
#ifdef FL_CORE_IMAGES
        long sec_ut = sec_ext4_utimes_try((int)x[0], x[1], x[2], (unsigned)x[3]);
        if (sec_ut != -38)
            return sec_ut;
#endif
        return workspace_utimens((int)x[0], x[1], x[2], (unsigned)x[3], path);
    }
#ifdef FL_TEE_SIM
    if (nr == FL_keyctl || nr == FL_add_key || nr == FL_request_key)
        return fbex_keys(nr, x);
#endif
    long fd = x[0];
    if ((unsigned long)fd < 3 && (nr == FL_readv || nr == FL_dup || nr == FL_dup3 || nr == FL_fcntl ||
                                  nr == FL_close || nr == FL_fstat))
        materialize_stdio(fd);
    const struct file *file = by_fd(fd);
#ifdef FL_NVE
    if (guest_oem_node(file)) {
        switch (nr) {
        case FL_read: case FL_write: case FL_pread64: case FL_pwrite64:
        case FL_lseek: case FL_fsync: case FL_fdatasync: case FL_ioctl:
            return oem_io(fd, nr, x);
        case FL_ftruncate: case FL_fallocate:
            return -EINVAL;
        }
    }
#endif
    // Linux fs/ioctl.c handles these generic descriptor commands before
    // dispatching to a driver. O_PATH descriptors were filtered above.
    int native = (unsigned long)fd < MAXFD && installed_linux_fd(fd);
    if (nr == FL_ioctl && (file || native)) {
        switch ((unsigned)x[1]) {
        case 0x5450: case 0x5451: // FIONCLEX, FIOCLEX
            handles[fd].cloexec = (unsigned)x[1] == 0x5451;
            return 0;
        case 0x5421: { // FIONBIO aliases F_SETFL on the open description
            int enabled;
            if (__arch_copy_from_user(&enabled, (void *)x[2], sizeof enabled))
                return -EFAULT;
            return change_fd_flags(fd, 0x800, enabled ? 0x800 : 0);
        }
        }
    }
    if (native) {
        switch (nr) {
        case FL_fcntl:
            if (x[1] <= 4 || x[1] == 1030)
                break;
            // File locks and driver-specific commands require the native backend.
            __attribute__((fallthrough));
        case FL_flock:
        case FL_read: case FL_write: case FL_pread64: case FL_pwrite64:
        case FL_readv: case FL_writev: case FL_preadv: case FL_pwritev:
        case FL_preadv2: case FL_pwritev2: case FL_ftruncate: case FL_fallocate:
        case FL_getdents64: case FL_fadvise64: case FL_sync_file_range:
        case FL_fchmod: case FL_fchown: case FL_fsetxattr: case FL_fgetxattr:
        case FL_flistxattr: case FL_fremovexattr:
        case FL_lseek: case FL_ioctl: case FL_fstat: case FL_fsync: case FL_fdatasync: {
            // Native struct file owns its own f_pos. Do not mirror the
            // offset in an alias or pass an unpinned pointer across unlock.
            if (!linux_ops.io)
                return -EOPNOTSUPP;
            void *ref = handles[fd].linux_file;
            linux_ops.get(ref);
            unlock_guest();
            long result = linux_ops.io(ref, nr, x);
            linux_ops.put(ref);
            lock_guest();
            return result;
        }
        }
    }
    if (file && (file == &socket_node || file == &inet_socket_node ||
                 (file->mode >> 12) == 1 || pty_node_is(file))) {
        int v2 = nr == FL_preadv2 || nr == FL_pwritev2;
        int pos = v2 || nr == FL_pread64 || nr == FL_pwrite64 || nr == FL_preadv || nr == FL_pwritev;
        long op = stream_position_op(nr, pos ? x[3] : 0, v2 ? (unsigned)x[5] : 0);
        if (op < 0) return op;
        nr = op;
    }
    if (nr == FL_pwrite64 && (int64_t)x[3] < 0)
        return -EINVAL;
    if (file && handles[fd].memfd) {
        long result = memfd_call(fd, nr, x);
        if (result != -ENOSYS)
            return result;
    }
    if (bbox_node(file)) {
        switch (nr) {
        case FL_ioctl:
            if ((unsigned)x[1] == 0xab09u)
                return vfs_bbox_stack_ioctl(x[2]);
            return bbox_ctl(fd, (unsigned)x[1], x[2]);
        case FL_read: return bbox_read(fd, x[1], x[2]);
        case FL_writev: return bbox_writev(fd, x[1], x[2]);
        case FL_write: return -EINVAL;
        case FL_pread64: case FL_pwrite64: case FL_lseek: return -ESPIPE;
        }
    }
    if (kmsg_node(file)) {
        long krc = kmsg_call((int)fd, nr, x);
        if (krc != -ENOSYS)
            return krc;
    }
    if (file && handles[fd].mount_file && mount_file_bad_op(nr, x))
        return -9;
    {
        long frc = fifo_fd_dispatch(nr, (unsigned)fd, file, x);
        if (frc != -ENOSYS)
            return frc;
    }
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
    // The virtual machine exposes its actual online set. chmod cannot
    // create a hotplug operation on a backend without CPU hotplug support.
#ifdef FL_CORE_IMAGES
    if (file && file->path && file->mode >> 12 == 8 &&
        !strncmp(file->path, VI_SYS "/input", sizeof(VI_SYS "/input")-1) &&
        (nr == FL_read || nr == FL_write || nr == FL_pread64 || nr == FL_pwrite64))
        return vi_sys_read(file, fd, nr, x);
#endif
    int cpu_sys = file && file->mode >> 12 == 8 && boot_device_index(file) >= FL_BOOT_DEVICE_MAX;
    if (cpu_sys && (nr == FL_write || nr == FL_pwrite64))
        return -EOPNOTSUPP;
    if (!cpu_sys && file && file->mode >> 12 == 8 && device_attr(file) && strcmp(file->path, FL_BBOX_SYS) &&
        (nr == FL_read || nr == FL_write || nr == FL_pread64 || nr == FL_pwrite64))
        return devfreq_attr_path(file->path) ? devfreq_attr_io(file, fd, nr, x) :
               power_attr_path(file->path) ? power_attr_io(file, fd, nr, x)
                                           : panel_attr_io(file, fd, nr, x);
#endif
#ifdef FL_CORE_IMAGES
    if (extra_dev_is(file)) {
        long rv = extra_dev_io(file, fd, nr, x);
        if (rv != -ENOSYS)
            return rv;
    }
    if (file == &qos_node) {
        if (nr == FL_ioctl)
            return guest_qos_ioctl((unsigned)x[1], x[2]);
        if (nr == FL_read || nr == FL_write || nr == FL_readv || nr == FL_writev)
            return -EINVAL;
        if (nr == FL_pread64 || nr == FL_pwrite64 || nr == FL_lseek)
            return -ESPIPE;
    }
    if (file == &dpu_node) {
        switch (nr) {
        case FL_ioctl: return dpu_ioctl(fd, (unsigned)x[1], x[2]);
        case FL_read: case FL_write: case FL_readv: case FL_writev: return -EINVAL;
        case FL_pread64: case FL_pwrite64: case FL_lseek: return -ESPIPE;
        }
    }
    if (file == &cmdlist_node) {
        switch (nr) {
        case FL_ioctl: return cmdlist_ioctl(fd, (unsigned)x[1], x[2]);
        case FL_read: case FL_write: case FL_readv: case FL_writev: return -EINVAL;
        case FL_pread64: case FL_pwrite64: case FL_lseek: return -ESPIPE;
        }
    }
    if (file == &watchdog_node && (nr == FL_ioctl || nr == FL_read || nr == FL_write ||
                                   nr == FL_pread64 || nr == FL_pwrite64 || nr == FL_lseek))
        return watchdog_io(fd, nr, x);
    if (file && hguard_index(file) && (nr == FL_read || nr == FL_write ||
                                       nr == FL_pread64 || nr == FL_pwrite64))
        return hguard_io(file, nr, fd, x);
    if (file && fom_index(file) && (nr == FL_ioctl || nr == FL_read || nr == FL_write ||
                                    nr == FL_pread64 || nr == FL_pwrite64))
        return fom_io(fom_index(file), fd, nr, x);
#endif
    if (file == &encaps_node) {
        if (nr == FL_ioctl)
            return encaps_ioctl(x[1], x[2]);
        if (nr == FL_write || nr == FL_read || nr == FL_readv || nr == FL_writev)
            return -EINVAL;
        if (nr == FL_pwrite64 || nr == FL_pread64)
            return -ESPIPE;
    }
#ifdef FL_TEE_SIM
    if (file == &fbex_node) {
        if (nr == FL_ioctl)
            return fbex_ioctl(x[1], x[2]);
        if (nr == FL_write || nr == FL_read || nr == FL_readv || nr == FL_writev)
            return -EINVAL;
        if (nr == FL_pwrite64 || nr == FL_pread64)
            return -ESPIPE;
    }
#endif
#ifdef FL_CORE_IMAGES
    long ffs_ret = fl_ffs_fd(file, fd, nr, x);
    if (ffs_ret != -38)
        return ffs_ret;
    int usb_id = usb_file_id(file);
    if (usb_id >= 0 && (nr == FL_write || nr == FL_read || nr == FL_getdents64 ||
                        nr == FL_pwrite64 || nr == FL_pread64))
        return usb_io(fd, usb_id, nr, x);
#endif
    if ((nr == FL_write || nr == FL_writev) && (fd == 1 || fd == 2) &&
        !file && redirected[fd])
        return -9;
    if (nr == FL_write && (fd == 1 || fd == 2) && !file) {
        char buf[512];
        size_t n = x[2] < sizeof buf ? x[2] : sizeof buf;
        if (!n)
            return 0;
        if (__arch_copy_from_user(buf, (void *)x[1], n))
            return -14;
        pstore_console_append(buf, n);
        return fl_console_write(fd, buf, n);
    }
    // Redirected stdio is an ordinary descriptor, including socket or
    // pipe endpoints. Only unbound stdout/stderr use the debug console.
    if ((nr == FL_writev || nr == FL_readv) && !file &&
        !(nr == FL_writev && (fd == 1 || fd == 2) && !redirected[fd]))
        return -9;
    long pm = proc_mount_fd(file, nr, x);
    if (pm != -38)
        return pm;
#ifdef FL_CORE_IMAGES
    long sec_fd = sec_vfs_fd(file, nr, x);
    if (sec_fd != -38)
        return sec_fd;
#endif
    long vsec_fd = vsec_fd_io(file, nr, x);
    if (vsec_fd != -38)
        return vsec_fd;
    long vx_fd = vx_fd_io(file, nr, x);
    if (vx_fd != -38)
        return vx_fd;
    if (debug_pseudo_node_is(file)) {
        long dpr = debug_pseudo_fd(file, (int)fd, nr, x);
        if (dpr != -38)
            return dpr;
    }
    long pt_fd = pty_fd(file, (int)fd, nr, x);
    if (pt_fd != -38)
        return pt_fd;
    long bfm = bpf_fd(file, (int)fd, nr, x);
    if (bfm != -38)
        return bfm;
    if (file == &oom_node) {
        if ((nr == FL_fstat || nr == FL_read || nr == FL_write || nr == FL_pread64 ||
             nr == FL_pwrite64) &&
            handles[fd].oom_generation != fl_session_generation(handles[fd].oom_pid))
            return -3;
        if (nr == FL_fstat)
            return oom_path_call(handles[fd].oom_pid, nr, x);
        if (nr == FL_read || nr == FL_write || nr == FL_pread64 || nr == FL_pwrite64)
            return oom_io(fd, nr, x);
    }
    if ((nr == FL_fchownat || nr == FL_fchmodat2) &&
        (x[nr == FL_fchownat ? 4 : 3] & 0x1000UL)) {
        char ep[512];
        unsigned fflags = (unsigned)x[nr == FL_fchownat ? 4 : 3];
        if (getpath(ep, x[1]))
            return -14;
        if (fflags & ~0x1100UL)
            return -22;
        if (!ep[0]) {
            uint64_t ax[6] = {x[0], nr == FL_fchownat ? x[2] : x[1],
                              nr == FL_fchownat ? x[3] : 0, 0, 0, 0};
            long arc = event_call(nr == FL_fchownat ? FL_fchown : FL_fchmod, ax, path);
            if (arc != -38)
                return arc;
        }
    }
    char spec_meta_key[512] = {0};
    int have_spec_meta_key = 0;
    if (nr == FL_unlinkat || nr == FL_fchmodat || nr == FL_fchmodat2 || nr == FL_fchownat) {
        char wkey[512];
        unsigned fflags = nr == FL_fchownat ? (unsigned)x[4] : nr == FL_fchmodat2 ? (unsigned)x[3] : 0;
        if (!pathname_suffix(wkey, x[1], 0) && !resolve_at((int)x[0], wkey)) {
            if (nr == FL_unlinkat || !(fflags & 0x100u)) {
                if (!expand_links(wkey, nr == FL_unlinkat ? 0 : !(fflags & 0x100u))) {
                    strcpy(spec_meta_key, wkey);
                    have_spec_meta_key = 1;
                    (void)specnode_import(spec_meta_key);
                }
            }
            if (wkey[0] == '/' && storage_tree(wkey) && !workspace(wkey, 0) && !lookup(wkey)) {
                int rc;
                (void)import_wsfile_dispatch(wkey, &rc, 0);
                if (rc)
                    return rc;
            }
        }
    }
    long event = event_call(nr, x, path);
    if (event != -38) {
        if (!event && have_spec_meta_key)
            specnode_meta_post(nr, x, spec_meta_key);
        return event;
    }
    int positioned = nr == FL_preadv || nr == FL_pwritev;
    int reading = nr == FL_readv || nr == FL_preadv;
    if (positioned) {
        if ((int64_t)x[3] < 0)
            return -22;
        if (!file)
            return -9;
        if ((file->mode >> 12) != 8)
            return -29;
    }
    if (positioned || nr == FL_readv || nr == FL_writev) {
        // fs/read_write.c do_loop_readv_writev for scalar backends.
        // Stream, pipe, datagram and eventfd read_iter were handled above.
        if (file == &epoll_node)
            return -22;
        if (!reading && (file == &timer_node || file == &signal_node || file == &notify_node))
            return -9;
        if (file && (file->mode >> 12) == 4)
            return reading ? -21 : -9;
        if (file && (file->mode >> 12) == 8) {
            unsigned access = file_status(fd) & 3;
            if (access == 3 || (reading ? access == 1 : access == 0))
                return -9;
        }
        long op = positioned ? (reading ? FL_pread64 : FL_pwrite64) : (reading ? FL_read : FL_write);
        uint64_t start = positioned && !reading && (file_status(fd) & 0x400) ? file->size : x[3];
        struct io_vectors list __attribute__((cleanup(drop_io_vectors))) = {0};
        int err = import_io_vectors(&list, x[1], x[2]);
        if (err)
            return err;
        long done = 0;
        for (size_t i = 0; i < x[2]; ++i) {
            struct vector vec = list.v[i];
            if (!vec.len)
                continue;
            if (by_fd(fd) != file)
                return done ? done : -9;
            if (positioned && start > INT64_MAX - (uint64_t)done)
                return done ? done : -75;
            uint64_t args[6] = {fd, vec.ptr, vec.len, positioned ? start + done : 0};
            long rc = file_call(op, args);
            if (rc < 0)
                return done ? done : rc;
            done += rc;
            if ((size_t)rc < vec.len)
                break;
        }
        return done;
    }
    if (file == &fb_node && (nr == FL_write || nr == FL_pwrite64 || nr == FL_read || nr == FL_pread64))
        return fb_io(nr, fd, x);
    if (file == &current_context && nr == FL_write)
        return (handles[description(fd)].flags & 3) ? set_initial_context(x[1], x[2]) : -9;
    if (file && nr == FL_write && file == &security[fd].node)
        return security_write(&security[fd], x[1], x[2]);
    if (file && nr == FL_write && (file->mode >> 12) == 2) {
        if (!strcmp(file->path, "/dev/null") || !strcmp(file->path, "/dev/zero"))
            return (handles[description(fd)].flags & 3) ? (long)x[2] : -9;
        if (!strcmp(file->path, "/dev/urandom") || !strcmp(file->path, "/dev/random")) {
            // Linux random.c write_pool_user: consume user bytes into the pool,
            // returning bytes consumed or -EFAULT if the first chunk faults.
            if (!(file_status(fd) & 3))
                return -EBADF;
            size_t count = x[2] > 0x7ffff000ULL ? 0x7ffff000ULL : (size_t)x[2];
            size_t done = 0;
            unsigned char seed[64];
            while (done < count) {
                size_t k = guest_io_chunk((uintptr_t)(x[1] + done), count - done);
                if (k > sizeof seed)
                    k = sizeof seed;
                if (x[1] + done < x[1] || __arch_copy_from_user(seed, (void *)(x[1] + done), k)) {
                    memset(seed, 0, sizeof seed);
                    return done ? (long)done : -EFAULT;
                }
                done += k;
            }
            memset(seed, 0, sizeof seed);
            return (long)done;
        }
        if (strcmp(file->path, "/dev/kmsg") && strcmp(file->path, "/dev/console"))
            return -9;
        char buf[2048];
        size_t n = x[2] < sizeof(buf) - 1 ? x[2] : sizeof(buf) - 1;
        if (__arch_copy_from_user(buf, (void *)x[1], n))
            return -14;
        buf[n] = 0;
        console_write(buf, n);
        pstore_console_append(buf, n);
        zx_debug_write("FL_KMSG ", 8);
        zx_debug_write(buf, n);
        zx_debug_write("\n", 1);
        return n;
    }
    switch (nr) {
    case FL_ioctl:
        if (file && ((unsigned)x[1] == FL_HMFS_GET_FLAGS || (unsigned)x[1] == FL_HMFS_SET_FLAGS ||
                     (unsigned)x[1] == FL_F2FS_GET_FEATURES)) {
            long rc = hmfs_ioctl(file, (unsigned)x[1], x[2]);
            static unsigned rejected;
            if (rc == -ENOTTY && rejected < 4) {
                ++rejected;
                unsigned p, uid, gid;
                guest_ids(&p, &uid, &gid);
                char msg[160];
                int len = snprintf(msg, sizeof msg,
                    "FL_HMFS_MISS pid=%u fd=%u cmd=%x tree=%d managed=%d kind=%u rc=-25\n",
                    p, (unsigned)fd, (unsigned)x[1], file->path ? (int)storage_tree(file->path) : -1,
                    param_index(file) >= 0, (unsigned)file->mode >> 12);
                if (len > 0 && (size_t)len < sizeof msg)
                    zx_debug_write(msg, (size_t)len);
            }
            return rc;
        }
        if (file && (unsigned)x[1] == FL_EL5_SET_POLICY)
            return el5_set_policy(file, fd, x[2]);
        if (file == &event_node) {
            long erc = fl_event_sync_ioctl(fd, (unsigned)x[1], x[2]);
            if (erc != -ENOTTY)
                return erc;
        }
        if (file && fscrypt_key_command((unsigned)x[1]))
            return fscrypt_key_ioctl(file, fd, (unsigned)x[1], x[2]);
#ifdef FL_NVE
        if (nve_node(file))
            return nve_ioctl(fd, x[1], x[2]);
#endif
#ifdef FL_CORE_IMAGES
        if (file == &sign_node) {
            return handles[fd].sign_slot ? cert_ioctl(handles[fd].sign_slot - 1, x[1], x[2]) : -EBADF;
        }
        if (file && installer_file(file) && (x[1] == FL_ENABLE_VERITY ||
            x[1] == FL_MEASURE_VERITY || ((x[1] >> 8) & 255) == 'f')) {
            // install_ioctl can drop the guest gate. Bind post-call pin data
            // to the pre-call slot, VMO generation, size and pathname.
            int provider = strstr(file->path, "animatronix") || strstr(file->path, "Animatronix");
            int pre_index = param_index(file);
            zx_koid_t pre_koid = (pre_index >= 0 && params[pre_index].vmo) ?
                                 install_vmo_koid(params[pre_index].vmo) : 0;
            uint64_t pre_size = file->size;
            char pre_path[512];
            snprintf(pre_path, sizeof pre_path, "%s", file->path);
            long result = install_ioctl(file, fd, x[1], x[2]);
            // Keep all failures and the provider's correlated sign attempts.
            static unsigned success[256];
            unsigned seen = result ? 0 : ++success[x[1] & 255];
            if (!provider && seen > 8 && (seen & (seen - 1)))
                return result;
            uint64_t object = (!result && pre_index >= 0 && pre_koid &&
                               install_source_valid(file, pre_index, pre_koid, pre_size, pre_path)) ?
                              params[pre_index].pin.object : 0;
            char msg[128];
            snprintf(msg, sizeof msg, "FL_INSTALL_IOCTL cmd=%x rc=%ld object=%llu provider=%d success=%u\n",
                     (unsigned)x[1], result, (unsigned long long)object, provider, seen);
            zx_debug_write(msg, strlen(msg));
            return result;
        }
#endif
        if (file && (x[1] == FL_FSGETXATTR || x[1] == FL_FSSETXATTR))
            return project_ioctl(file, x[1], x[2]);
#ifdef FL_TEE_SIM
        if (file == &tc_node || file == &tc_private) {
            long result = tc_ioctl(fd, x[1], x[2]);
            // One busy ioctl must not hide subsequent session or agent errors.
            static unsigned traced[256][4];
            int clear = (uint32_t)x[1] == FL_TC_LOGIN && !x[2];
            unsigned sample = ++traced[x[1] & 255][2 * clear + (result != 0)];
            if (sample <= 4 || !(sample & (sample - 1))) {
                char msg[112];
                unsigned pid, uid, gid;
                guest_ids(&pid, &uid, &gid);
                snprintf(msg, sizeof msg, "FL_TEE pid=%u cmd=%x rc=%ld samples=%u clear=%d\n",
                         pid, (unsigned)x[1], result, sample, clear);
                zx_debug_write(msg, strlen(msg));
            }
            return result;
        }
#endif
        if (heap_device(file))
            return heap_alloc(file->path, x[1], x[2]);
        if (dma_by_fd(fd)) {
            unsigned pid, uid = ~0u, gid;
#if FL_HOST_DISPLAY
            if (x[1] == 0x40046279u) {
                struct fl_dma *d = dma_by_fd(fd);
                struct fl_host_frame entry = {.koid=d->koid};
                if (!guest_fb || d->size != FB_BYTES || FB_WIDTH != 1920 || FB_HEIGHT != 1080 ||
                    strcmp(guest_domain(),"u:r:render_service:s0") || !(d->flags & 3))
                    return -13;
                if (__arch_copy_from_user(&entry.token,(void *)x[2],4)) return -14;
                return zx_vmo_write(guest_fb,&entry,fl_host_offset(d->koid),sizeof entry) ? -5 : 0;
            }
#endif
            if ((unsigned)x[1] == FL_DMA_SET_INFO)
                guest_ids(&pid, &uid, &gid);
            return fl_dma_ioctl_uid(dma_by_fd(fd), x[1], x[2], uid);
        }
        if (file == &fb_node)
            return fb_ioctl(x[1], x[2]);
        if (file == &ashmem_node) {
            int rc = ashmem_ioctl(ashmem_by_fd(fd), x[1], x[2]);
            static unsigned observed;
            if (!rc && x[1] == 0x40087703 && x[2] && !observed &&
                !strcmp(guest_domain(), "u:r:render_service:s0")) {
                static const char msg[] = "FL_ASHMEM renderer set nonzero size\n";
                zx_debug_write(msg, sizeof msg - 1);
                observed = 1;
            }
            return rc;
        }
        if (file && !strcmp(file->path, "/dev/access_token_id")) {
            long result = native_ioctl(x[1], x[2]);
            if ((uint32_t)x[1] == 0x40084102u && !strcmp(guest_domain(), "u:r:appspawn:s0")) {
                char line[64];
                snprintf(line, sizeof line, "FL_APPSPAWN_SET_SELF rc=%ld\n", result);
                zx_debug_write(line, strlen(line));
            }
            return result;
        }
        if (file && !strcmp(file->path, "/dev/binder"))
            return binder_ioctl((unsigned)x[1], x[2]);
        if (file) {
            long ifrc = pk32_if_ioctl(file, (unsigned)x[1], x[2], handles[description(x[0])].unix_netns);
            if (ifrc != -38)
                return ifrc;
        }
        if (file && (unsigned)x[1] != 0x5413 && (unsigned)x[1] != FL_HMFS_GET_FLAGS &&
            (unsigned)x[1] != FL_HMFS_SET_FLAGS && (unsigned)x[1] != FL_F2FS_GET_FEATURES &&
            (unsigned)x[1] != 0xc04462a1u) {
            static unsigned miss_samples;
            unsigned mpid = 0, muid = 0, mgid = 0;
            guest_ids(&mpid, &muid, &mgid);
            unsigned n = ++miss_samples;
            if (n <= 32 || !(n & (n - 1))) {
                char msg[192];
                int len = snprintf(msg, sizeof msg,
                                   "FL_IOCTL_MISS pid=%d fd=%u cmd=0x%lx path=%.80s samples=%u\n",
                                   (int)mpid, (unsigned)x[0], (unsigned long)(unsigned)x[1],
                                   file->path ? file->path : "?", n);
                if (len > 0)
                    zx_debug_write(msg, (size_t)len < sizeof msg ? (size_t)len : sizeof msg - 1);
            }
        }
        return file ? -25 : -9;
    case FL_listxattr:
    case FL_llistxattr:
    case FL_flistxattr:
    case FL_removexattr:
    case FL_lremovexattr:
    case FL_fremovexattr:
    case FL_fsetxattr:
    case FL_fgetxattr:
    case FL_getxattr:
    case FL_lgetxattr:
    case FL_setxattr:
    case FL_lsetxattr: {
        char key[512];
        int list = nr == FL_listxattr || nr == FL_llistxattr || nr == FL_flistxattr;
        int fd_op = nr == FL_fsetxattr || nr == FL_fgetxattr || nr == FL_fremovexattr || nr == FL_flistxattr;
        int follow = nr != FL_llistxattr && nr != FL_lgetxattr && nr != FL_lsetxattr && nr != FL_lremovexattr;
        if (!list && getpath(key, x[1]))
            return -14;
        if (fd_op) {
            if (!file)
                return -9;
            strcpy(path, file->path);
            if (file == &socket_node)
                return sock_xattr_fd(fd, nr, list ? NULL : key, x, list);
            if (file->path[0] == '/' && cg_visible(file->path)) {
                long cr = cg_xattr_path(file->path, nr, list ? NULL : key, x, list);
                if (cr != -38)
                    return cr;
            }
        } else {
            int rc = pathname(path, x[0]);
            if (!rc)
                rc = fs_view->root[0] ? rooted_path(-100, path, follow) : resolve_at(-100, path);
            if (!rc && !*fs_view->root)
                rc = expand_links(path, follow);
            if (rc)
                return rc;
            if (path[0] == '/') {
                long sr = sock_xattr_path(path, nr, list ? NULL : key, x, list);
                if (sr != -38)
                    return sr;
                if (cg_visible(path)) {
                    long cr = cg_xattr_path(path, nr, list ? NULL : key, x, list);
                    if (cr != -38)
                        return cr;
                }
            }
        }
        long vsec_xr = vsec_xattr(path, list ? NULL : key, nr, x, list);
        if (vsec_xr != -38)
            return vsec_xr;
        long vx_xr = vx_xattr(path, list ? NULL : key, nr, x, list);
        if (vx_xr != -38)
            return vx_xr;
#ifdef FL_CORE_IMAGES
        long sec_xr = sec_ext4_xattr(path, list ? NULL : key, nr, x, list, follow);
        if (sec_xr != -38)
            return sec_xr;
#endif
        int lookup_error = 0;
        const struct file *f = fd_op ? file : workspace_lookup(path, &lookup_error);
        if (lookup_error)
            return lookup_error;
        return vfs_xattr_tail(f, path, list ? NULL : key, nr, x, list, fd_op, follow);
    }
    case FL_linkat:
        return ws_linkat(path, x);
    case FL_symlinkat: {
        char target[512];
        int rc = getpath(target, x[0]);
        if (!rc)
            rc = pathname(path, x[2]);
        if (!rc)
            rc = resolve_at((int)x[1], path);
        if (!rc)
            rc = expand_links(path, 0);
        if (rc)
            return rc;
        if (!*target)
            return -2;
#ifdef FL_CORE_IMAGES
        long sec_sy = sec_ext4_symlink(target, path);
        if (sec_sy != -38)
            return sec_sy;
#endif
#ifdef FL_CORE_IMAGES
        long ffs_link = fl_ffs_link(path, target);
        if (ffs_link != -38)
            return ffs_link;
        if (!strcmp(path, "/config/usb_gadget/g1/os_desc/b.1") &&
            !strcmp(target, "/config/usb_gadget/g1/configs/b.1")) {
            struct fl_usb_op q = {.node = fl_usb_index("/config/usb_gadget/g1/os_desc"),
                                  .action = USB_OS_LINK};
            return usb_call(&q);
        }
#endif
        if (lookup_link(path) || lookup(path) || workspace(path, 0))
            return -17;
        if (!strncmp(path, "/dev/__parameters__/", 20) ||
            (strncmp(path, "/dev/", 5) && !storage_child(path) && strncmp(path, "/tmp/", 5)))
            return -30;
        char parent[512];
        strcpy(parent, path);
        *strrchr(parent, '/') = 0;
        if (strcmp(parent, "/dev") && strcmp(parent, "/tmp") && (!storage_tree(parent) || storage_child(parent))) {
            const struct file *dir = lookup(parent);
            if (!dir)
                dir = workspace(parent, 0);
            if (!dir) {
                dir = import_dir_result(parent, &rc);
                if (rc)
                    return rc;
            }
            if (!dir)
                return -2;
            if ((dir->mode >> 12) != 4)
                return -20;
        }
        struct file *link = workspace(path, WS_METADATA);
        if (link)
            inherit_parent_group(link);
        rc = link ? install_link(link, target) : -28;
        if (!rc)
            notify_change(link, I_CREATE, 0);
        return rc;
    }
    case FL_mknodat: {
        int rc = pathname(path, x[1]);
        if (!rc)
            rc = resolve_at(fd, path);
        if (!rc)
            rc = expand_links(path, 0);
        if (rc)
            return rc;
        // Only the board backend can register devices.
        const struct file *existing = lookup_link(path);
        if (existing && (existing->mode >> 12) == 2 && !strncmp(path, "/dev/", 5)) {
            static unsigned samples;
            if (samples++ < 4) {
                char msg[128];
                snprintf(msg, sizeof msg, "FL_MKNOD registered=%.64s dev=%x rc=-17\n",
                         path, (unsigned)x[3]);
                zx_debug_write(msg, strlen(msg));
            }
        }
        if (existing || !strcmp(path, ashmem_node.path))
            return -17;
        long fmk = fifo_mknod(path, (unsigned)x[2]);
        if (fmk != -ENOSYS)
            return fmk;
        return spec_mknodat_node(path, (unsigned)x[2], x[3]);
    }
    case FL_mkdirat: {
        int rc = pathname(path, x[1]);
        if (!rc)
            rc = resolve_at(fd, path);
        if (!rc)
            rc = expand_links(path, 0);
        if (rc)
            return rc;
        long dp_mk = debug_pseudo_path(path, nr, x);
        if (dp_mk != -38)
            return dp_mk;
        size_t len = strlen(path);
        while (len > 1 && path[len - 1] == '/')
            path[--len] = 0;
        rc = cg_prepare_memcg(path);
        if (rc)
            return rc;
#ifdef FL_CORE_IMAGES
        if (sec_mount_entry(path))
            return sec_ext4_mkdir(path, guest_creation_mode(x[2]));
#endif
        if (cg_visible(path)) {
            struct cg_req req = {.action = CG_MKDIR, .mode = guest_creation_mode(x[2]),
                                 .mount_target = cg_vfs_mount_target(path)};
            return guest_cgroup(path, &req);
        }
        long bmkdir = bpf_mkdir_path(path, guest_creation_mode(x[2]));
        if (bmkdir != -38)
            return bmkdir;
        if (!strncmp(path, "/data/", 6) && storage_tree(path)) {
            // Repeated mkdir on an existing ordinary directory cannot
            // provision unrelated parents. Special providers still own
            // their paths, including bundle configuration and USB.
            struct file *existing_dir = workspace(path, 0);
            if (existing_dir && existing_dir->mode >> 12 == 4
#ifdef FL_CORE_IMAGES
                && !bundle_group(path) && fl_usb_index(path) < 0
#endif
            )
                return -EEXIST;
            // Idempotent base skeleton seed. PID 37 sub-init or storage services
            // can run mkdirat before PID 1, so never gate on seed_pid == 1.
            // Existing directories (or ROM entries) are skipped untouched; only
            // missing parents are created, so generic mkdirat below still keeps
            // Linux non-recursive semantics for caller-supplied paths.
            static const char *const seed_roots[] = {
                "/data/storage",
                "/data/storage/el1", "/data/storage/el2", "/data/storage/el3",
                "/data/storage/el4", "/data/storage/el5",
                "/data/storage/el1/bundle", "/data/storage/el1/database",
                "/data/storage/el2/base", "/data/storage/el2/database",
                "/data/service", "/data/service/el1", "/data/service/el1/public",
                "/data/service/el1/public/storage_daemon",
                "/data/virt_service", "/data/virt_service/rgm_hmos",
                "/data/virt_service/rgm_hmos/cross", "/data/virt_service/rgm_hmos/cross/uds",
            };
            // The installer never needs storage/service/virt_service roots
            // to create children of an existing /data/app hierarchy.
            size_t roots = sizeof seed_roots / sizeof seed_roots[0];
#ifdef FL_CORE_IMAGES
            if (!strncmp(path, "/data/app/", 10) && installer_label_subject())
                roots = 0;
#endif
            for (unsigned r = 0; r < roots; ++r) {
                const char *root = seed_roots[r];
                struct file *rd = workspace(root, 0);
                if (!rd)
                    rd = (struct file *)lookup(root);
                if (!rd) {
                    rd = import_dir_result(root, &rc);
                    if (rc)
                        continue;
                }
                if (rd)
                    continue; // Existing node (dir or type conflict) is never rewritten.
                int src = 0;
                char plabel[256] = {0};
                if (prepare_dir_parents(root, plabel))
                    continue;
                rd = workspace_result(root, WS_METADATA, &src);
                if (!rd)
                    break;
                rd->mode = 0040755;
                int rpi = param_index(rd);
                if (rpi >= 0) {
                    params[rpi].uid = 0;
                    params[rpi].gid = 0;
                    if (*plabel)
                        strcpy(params[rpi].label, plabel);
                }
                if (!workspace_created(rd)) {
                    publish_dir(rd);
                    notify_change(rd, I_CREATE, 0);
                }
            }
        }
#ifdef FL_CORE_IMAGES
        if (bundle_group(path)) {
            rc = bundle_config_mkdir(path, x[2]);
            if (!rc)
                notify_change(workspace(path, 0), I_CREATE, 0);
            return rc;
        }
        int usb_dir = fl_usb_index(path);
        if (usb_dir >= 0) {
            struct fl_usb_op q = {.node = usb_dir, .action = USB_MKDIR};
            return usb_call(&q);
        }
#endif
        if (workspace(path, 0) || lookup_link(path) || import_dir_result(path, &rc))
            return -17;
        if (rc)
            return rc;
        if ((rc = storage_parent(path)))
            return rc;
        if (!strncmp(path, "/dev/", 5)) {
            char part[512];
            strcpy(part, path);
            for (char *s = part + 5; (s = strchr(s, '/')) != NULL; ++s) {
                *s = 0;
                if (!lookup_link(part) && !workspace(part, 0) && !import_dir(part)) {
                    int wrc = 0;
                    struct file *pd = workspace_result(part, WS_METADATA, &wrc);
                    if (pd) {
                        pd->mode = 0040755;
                        (void)workspace_created(pd);
                        publish_dir(pd);
                    }
                }
                *s = '/';
            }
        }
        char parent_label[256] = {0};
        if ((rc = prepare_dir_parents(path, parent_label)))
            return rc;
        struct file *dir = workspace_result(path, WS_METADATA, &rc);
        if (!dir)
            return rc;
        dir->mode = 0040000 | vfs_acl_create_mode(path, x[2] & 07777, 0777 & ~guest_creation_mode(0777));
        int installer = installer_label_subject();
        // Creation uses the caller's actual domain and the parent's SID.
        // No caller can choose this label or acquire relabel privileges.
        if (*parent_label && *guest_domain()) {
            unsigned i = ((uintptr_t)dir - (uintptr_t)&params[0].file) / sizeof params[0];
            int transition;
#ifdef FL_CORE_IMAGES
            if (installer && hub_install_directory(path))
                transition = security_dir_label_named(guest_domain(), parent_label,
                    strrchr(path, '/') + 1, SECURITY_LABEL_EXT4, params[i].label, sizeof params[i].label);
            else
#endif
            transition = security_inode_create_label(guest_domain(), parent_label, path,
                strrchr(path, '/') + 1, dir->mode, vfs_selinux_fs_name(path), params[i].label, sizeof params[i].label);
            if (installer)
                installer_label_sample(0, 4, transition);
        } else if (installer && storage_child(path)) {
            installer_label_sample(0, 4, -ENODATA);
        }
        if ((rc = workspace_created(dir)))
            return rc;
        publish_dir(dir);
        notify_change(dir, I_CREATE, 0);
        return 0;
    }
    case FL_close_range:
        return guest_close_range(x[0], x[1], x[2]);
    case FL_dup:
        return duplicate_file(fd, 0, 0, 0);
    case FL_dup3:
        if (x[2] & ~0x80000UL)
            return -22;
        return duplicate_file(fd, x[1], 1, !!x[2]);
    case FL_flock:
        return guest_flock(fd, file, x[1]);
    case FL_sendfile:
    case FL_copy_file_range:
        return transfer_file(nr, x);
    case FL_sync_file_range:
        if ((x[3] & ~7UL) || x[1] > INT64_MAX || x[2] > INT64_MAX - x[1])
            return -22;
        if (!file)
            return -9;
        if (file->mode >> 12 != 8)
            return -29;
        // fall through
    case FL_syncfs:
        if (!file)
            return -9;
        // fall through
    case FL_sync:
        // All media are read-only. Writes to the volatile overlay already
        // complete in zx_vmo_write under the guest gate. Order shared
        // mapped stores too. A writable disk backend needs its own flush.
        atomic_thread_fence(memory_order_seq_cst);
        return 0;
    case FL_fsync:
    case FL_fdatasync:
        if (!file)
            return -EBADF;
        // Linux fs/sync.c vfs_fsync: no f_op->fsync is -EINVAL, not -EBADF.
        return mutable_node(file) || backing(file) ? 0 : -EINVAL;
    case FL_pwrite64:
    case FL_write: {
#ifdef FL_CORE_IMAGES
        if (file == &policy_node) {
            if (!(handles[description(fd)].flags & 3))
                return -EBADF;
            if (!x[2])
                return 0;
            if (x[2] > 2 || (nr == FL_write ? handles[description(fd)].pos : x[3]))
                return -EINVAL;
            char data[2];
            if (__arch_copy_from_user(data, (void *)x[1], x[2]))
                return -EFAULT;
            if (data[0] != '1' || (x[2] == 2 && data[1] != '\n'))
                return -EPERM;
            int rc = hub_init_verity(1, policy_value);
            if (rc)
                return rc;
            if (nr == FL_write)
                handles[description(fd)].pos += x[2];
            return x[2];
        }
#endif
        if (!backing(file))
            return -38;
        struct file *p = mutable_node(file);
        if (!p || !(file_status(fd) & 3) || (file_status(fd) & 3) == 3)
            return -9;
        file_pos_lock(fd);
        ws_shared_refresh(p);
        unsigned char buf[4096];
        size_t n = x[2] < 0x7ffff000ULL ? x[2] : 0x7ffff000ULL;
        size_t pos = nr == FL_pwrite64 ? (size_t)x[3] : (size_t)desc_pos_load(fd);
        if (file_status(fd) & 0x400)
            pos = p->size;
        if (pos > INT64_MAX || n > INT64_MAX - pos) {
            file_pos_unlock(fd);
            return -27;
        }
        zx_handle_t v = backing(file);
        if (!n) {
            file_pos_unlock(fd);
            return 0;
        }
        if (!allow_resize(p, pos + n)) {
            file_pos_unlock(fd);
            return -28;
        }
        uint64_t old_vsz = 0;
        if (zx_object_get_property(v, ZX_PROP_VMO_CONTENT_SIZE, &old_vsz, sizeof old_vsz))
            old_vsz = p->size;
        uint64_t want_vsz = pos + n > old_vsz ? pos + n : old_vsz;
        int pi_w = param_index(p);
        // Sequential operations keep both guards, so the handle remains
        // live. Batch medium extraction buffers without a duplicate or
        // per-page bounce. Only long private pwrite needs a pinned handle.
        int release_gate = n >= PK32_BIO_CHUNK && nr == FL_pwrite64 &&
                           pi_w >= 0 && !desc_file_pos_state(fd);
        zx_handle_t vh = v;
        // Keep the preflight user copy for small extending writes.
        size_t direct_min = want_vsz == old_vsz ? PK32_BIO_MIN : PK32_BIO_GROW_MIN;
        if (n >= direct_min && (!release_gate ||
            !zx_handle_duplicate(v, ZX_RIGHT_SAME_RIGHTS, &vh))) {
            if (want_vsz != old_vsz && zx_vmo_set_size(v, (uint64_t)want_vsz)) {
                if (release_gate)
                    zx_handle_close(vh);
                file_pos_unlock(fd);
                return -12;
            }
            zx_info_handle_basic_t vb = {0};
            if (release_gate)
                zx_object_get_info(vh, ZX_INFO_HANDLE_BASIC, &vb, sizeof vb, NULL, NULL);
            size_t done = 0;
            // Sequential writes serialize offset selection through commit.
            if (release_gate)
                unlock_guest();
            long rc = pk32_vmo_write_batch(vh, x[1], pos, n, buf, &done);
            if (release_gate)
                lock_guest();
            zx_info_handle_basic_t after = {0};
            int same_inode = !release_gate || (vb.koid && param_index(p) == pi_w &&
                             !zx_object_get_info(params[pi_w].vmo, ZX_INFO_HANDLE_BASIC,
                                                 &after, sizeof after, NULL, NULL) &&
                             after.koid == vb.koid);
            if (same_inode) {
                if (done && pos + done > p->size)
                    workspace_size(p, pos + done);
                if (rc != (long)n) {
                    uint64_t keep = old_vsz > p->size ? old_vsz : p->size;
                    if (rc == -EFAULT && !done)
                        keep = old_vsz;
                    uint64_t live;
                    if (want_vsz != old_vsz &&
                        !zx_object_get_property(vh, ZX_PROP_VMO_CONTENT_SIZE, &live, sizeof live) &&
                        live == want_vsz)
                        zx_vmo_set_size(vh, keep);
                }
            }
            if (release_gate)
                zx_handle_close(vh);
            if (nr == FL_write && handles[fd].file == file)
                desc_pos_store(fd, pos + done);
            if (!release_gate)
                file_pos_unlock(fd);
            return rc;
        }
        for (size_t at = 0; at < n;) {
            size_t k = guest_io_chunk(x[1] + at, n - at);
            int fault = x[1] + at < x[1] || __arch_copy_from_user(buf, (void *)(x[1] + at), k);
            if (!at && fault) {
                file_pos_unlock(fd);
                return -EFAULT;
            }
            // Grow once per request, including writes into the last page's padding.
            if (!at && want_vsz != old_vsz && zx_vmo_set_size(v, want_vsz)) {
                file_pos_unlock(fd);
                return -12;
            }
            if (fault || zx_vmo_write(v, buf, pos + at, k)) {
                uint64_t keep = old_vsz > p->size ? old_vsz : p->size;
                if (keep != want_vsz)
                    zx_vmo_set_size(v, keep);
                file_pos_unlock(fd);
                return at ? (long)at : -EIO;
            }
            at += k;
            if (nr == FL_write)
                desc_pos_store(fd, pos + at);
            if (pos + at > p->size)
                workspace_size(p, pos + at);
        }
        file_pos_unlock(fd);
        return n;
    }
    case FL_renameat:
    case FL_renameat2: {
        char dest[512];
        if (pathname(path, x[1]) || pathname(dest, x[3]))
            return -14;
        int rc = resolve_at(fd, path);
        if (!rc)
            rc = resolve_at(x[2], dest);
        if (rc)
            return rc;
        if ((rc = expand_links(path, 0)) || (rc = expand_links(dest, 0)))
            return rc;
        if (hm_no_delete(path) || hm_no_delete(dest))
            return -EPERM;
        if (mount_busy(path) || mount_busy(dest))
            return -16;
#ifdef FL_CORE_IMAGES
        long sec_rn = sec_ext4_rename(path, dest, nr == FL_renameat2 ? (unsigned)x[4] : 0);
        if (sec_rn != -38)
            return sec_rn;
#endif
        if (!storage_child(path))
            return -30;
        if (nr == FL_renameat2 && (unsigned)x[4] > 2)
            return -22;
        struct file *p = workspace(path, 0);
        if (!p)
            return -2;
        if (!storage_child(dest))
            return -30;
        if (storage_child(path) != storage_child(dest) || shm_pool(path) != shm_pool(dest))
            return -18;
        if (lookup_link(dest))
            return -30;
        if ((rc = storage_parent(dest)))
            return rc;
        struct file *old = workspace(dest, 0);
        if (nr == FL_renameat2 && (unsigned)x[4] == 2)
            return exchange_workspace(p, old, path, dest);
        if (old && nr == FL_renameat2 && (unsigned)x[4])
            return -17;
        if (old && ws_same_file(old, p))
            return 0;
        rc = move_workspace(p, old, path, dest, nr == FL_renameat2 && x[4]);
        if (!rc && (wsfile_shareable(path) || wsfile_shareable(dest))) {
            (void)hub_wsfile_move(path, dest);
            share_wsfile(workspace(dest, 0));
        }
        return rc;
    }
    case FL_epoll_create1:
        if ((unsigned)x[0] & ~0x80000U)
            return -22;
        for (int i = fd_find(3, 0), end = (int)guest_nofile_limit(); i < end; i++)
            if (!handles[i].file) {
                if (zx_port_create(0, &handles[i].port) || epoll_create_state(i)) {
                    if (handles[i].port)
                        zx_handle_close(handles[i].port);
                    handles[i].port = 0;
                    return -12;
                }
                fd_set_file(i, &epoll_node);
                handles[i].cloexec = x[0] & 0x80000;
                handles[i].flags = 2;
                return i;
            }
        return -24;
    case FL_epoll_pwait:
    case FL_epoll_pwait2: {
        if (file != &epoll_node)
            return file ? -22 : -9;
        if ((int)x[2] < 1)
            return -22;
        static int observed;
        if (!observed && !strcmp(exe_path, "/system/bin/appspawn")) {
            FOR_OPEN_FD(int, j, 3)
                if (handles[j].listening && *interest_slot(fd, j) &&
                    handles[j].length == strlen("/dev/unix/socket/AppSpawn") &&
                    !memcmp(handles[j].address, "/dev/unix/socket/AppSpawn", handles[j].length)) {
                    unsigned p, u, g;
                    guest_ids(&p, &u, &g);
                    char msg[96];
                    snprintf(msg, sizeof msg, "FL_LISTEN pid=%u AppSpawn epoll fd=%d\n", p, j);
                    zx_debug_write(msg, strlen(msg));
                    // At the first real AppSpawn wait, record presence of
                    // fixed public VM images only. These mappings do not
                    // prove a successful return from ANI_CreateVM.
                    unsigned ark = 0, ets = 0, boot = 0, js = 0;
                    for (uintptr_t addr = 0;;) {
                        struct guest_vma_info info = {0};
                        if (guest_vma_lookup(addr, &info) && info.file && info.name) {
                            ark |= !strcmp(info.name, "/system/lib64/libarkruntime.so");
                            js |= !strcmp(info.name, "/system/lib64/platformsdk/libark_jsruntime.so");
                            ets |= !strcmp(info.name, "/system/etc/etsstdlib.abc");
                            boot |= !strcmp(info.name, "/system/framework/etsstdlib_bootabc.abc") ||
                                    !strcmp(info.name, "/system/framework/etsstdlib_bootabc.an");
                        }
                        if (info.end <= addr)
                            break;
                        addr = info.end;
                    }
                    snprintf(msg, sizeof msg, "FL_APPSPAWN_MAPS pid=%u ark=%u js=%u ets=%u boot=%u\n",
                             p, ark, js, ets, boot);
                    zx_debug_write(msg, strlen(msg));
                    observed = 1;
                    break;
                }
        }
        return guest_epoll_wait(nr, fd, x);
    }
    case FL_getdents64: {
        if (!file)
            return -9;
        if ((file->mode >> 12) != 4)
            return -20;
        int cpu_dir = 0;
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
        cpu_dir = !strcmp(file->path, "/sys/devices/system/cpu") ||
                  boot_device_index(file) >= FL_BOOT_DEVICE_MAX;
#endif
        if (!cpu_dir && vx_dir_index(file->path) >= 0)
            return vx_getdents(file, fd, x);
        if (!*file->path)
            return -2;
        int dir_index = param_index(file);
        if (dir_index >= 0)
            params[dir_index].dir_reads++;
        if ((file->mode >> 12) == 4)
            specnode_import_children(file->path);
        size_t used = 0, plen = strlen(file->path);
        int policy_dir = file == &security[fd].node;
        struct hub_children page;
        unsigned next = 0;
        page.count = 0;
        // Reserve the first two cookies for dot entries. Offset the image,
        // workspace and registry ranges together so seekdir resumes exactly.
        size_t ndev = 0;
        const struct file *devs = !policy_dir &&
            (!strcmp(file->path, "/sys") || !strncmp(file->path, "/sys/class", 10) ||
             !strncmp(file->path, "/sys/devices", 12) || below(file->path, "/sys/dev") ||
             !strcmp(file->path, "/dev") || !strcmp(file->path, "/dev/unix") || !strcmp(file->path, "/dev/input") ||
             !strcmp(file->path, "/dev/dma_heap") || !strncmp(file->path, "/dev/", 5)) ?
                (file->path[1] == 's' ? boot_sys_devices(&ndev) : boot_devices(&ndev)) : NULL;
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
#ifdef FL_CORE_IMAGES
        if (devs && (below(file->path, VI_CLASS) || below(file->path, VI_BUS) ||
                     below(file->path, "/sys/dev")))
            devs = boot_devices(&ndev);
#endif
        if (cpu_dir) {
            extern const struct file *boot_cpu_devices(size_t *);
            devs = boot_cpu_devices(&ndev);
        }
#endif
        // Reuse the stable per-node cookies and duplicate suppression for
        // module resources, including directories created by installd.
        if (!devs && !policy_dir && !installer_label_subject())
            devs = hap_resource_children(file->path, &ndev);
        // Give each registered device a stable cookie, including ashmem
        // whose open/close operations are handled outside bootfs.
        size_t base = policy_dir ? 0 : devs ? 3 + ndev : 2;
        const struct file *board = policy_dir ? NULL : guest_board_child(file->path);
        if (board)
            ++base;
#ifdef FL_CORE_IMAGES
        unsigned fom_base = file == &fom_nodes[FOM_DIRECTORY] ? FOM_MODE :
                            !strcmp(file->path, "/proc/sys/fs") ? FOM_DIRECTORY : 0;
        if (fom_base)
            base += fom_base == FOM_MODE ? 2 : 1;
#endif
        // Leave one stable cookie per descriptor. Scan the open bitmap,
        // not the full descriptor table. Abstract names are never dentries.
        int socket_dir = !policy_dir && !strcmp(file->path, "/dev/unix/socket");
        if (socket_dir)
            base += MAXFD;
        const size_t remote = base + file_count + HUB_DIR_LIMIT;
        if (plen == 1 && file->path[0] == '/')
            plen = 0;
        int sought = policy_dir || !plen;
        unsigned workspace_cursor = 0;
        for (;;) {
            // The boot index is sorted by path. Seek to dir + '/' without
            // renumbering cookies. Volatile entries follow in creation order.
            if (!sought && handles[description(fd)].pos >= base &&
                handles[description(fd)].pos - base < file_count) {
                sought = 1;
                size_t lo = handles[description(fd)].pos - base, hi = file_count;
                while (lo < hi) {
                    size_t mid = lo + (hi - lo) / 2;
                    const char *path = files[mid].path;
                    int cmp = strncmp(path, file->path, plen);
                    if (cmp < 0 || (!cmp && (unsigned char)path[plen] < '/'))
                        lo = mid + 1;
                    else
                        hi = mid;
                }
                handles[description(fd)].pos = lo + base;
            }
            size_t pos = handles[description(fd)].pos;
            unsigned type = 4;
            const char *s;
            uint64_t ino = pos + 1;
            char socket_name[sizeof handles[0].address + 1];
            if (socket_dir && pos >= 2 && pos < 2 + MAXFD) {
                unsigned i = fd_find(pos - 2, 1);
                handles[description(fd)].pos = pos = 2 + i;
                if (i == MAXFD)
                    continue;
                const struct guest_handle *h = &handles[i];
                if (h->file != &socket_node || description(i) != i || h->length <= plen + 1 ||
                    h->length > sizeof h->address || memcmp(h->address, file->path, plen) ||
                    h->address[plen] != '/' || memchr(h->address + plen + 1, '/', h->length - plen - 1)) {
                    ++handles[description(fd)].pos;
                    continue;
                }
                size_t n = h->length - plen - 1;
                memcpy(socket_name, h->address + plen + 1, n);
                socket_name[n] = 0;
                s = socket_name;
                ino = i + 1;
                type = 12;
            } else if (board && pos == 2) {
                s = board->path + plen + 1;
                ino = (uintptr_t)board;
                type = board->mode >> 12;
            } else
#ifdef FL_CORE_IMAGES
            if (fom_base && pos >= 2 && pos < base) {
                const struct file *child = &fom_nodes[fom_base + pos - 2];
                s = strrchr(child->path, '/') + 1;
                ino = (uintptr_t)child;
                type = child->mode >> 12;
            } else
#endif
            if (devs && pos >= 2 && pos < base) {
                const struct file *dev = pos - 2 < ndev ? devs + pos - 2 : &ashmem_node;
                if (strncmp(dev->path, file->path, plen) || dev->path[plen] != '/' ||
                    strchr(dev->path + plen + 1, '/')) {
                    ++handles[description(fd)].pos;
                    continue;
                }
                s = dev->path + plen + 1;
                ino = (uintptr_t)dev;
                type = dev->mode >> 12;
            } else if (pos < base) {
                s = pos ? ".." : ".";
                ino = (uintptr_t)file;
                if (pos && plen && plen < 512) {
                    memcpy(path, file->path, plen + 1);
                    char *slash = strrchr(path, '/');
                    if (slash) {
                        slash[slash == path] = 0;
                        const struct file *parent = (guest_log_volume(path) || !strcmp(path, "/data"))
                            ? workspace(path, 0) : NULL;
                        if (!parent)
                            parent = lookup(path);
                        if (!parent)
                            parent = workspace(path, 0);
                        if (parent)
                            ino = (uintptr_t)parent;
                    }
                }
            } else if (policy_dir) {
                if (pos > UINT32_MAX)
                    break;
                s = security_entry(file->path, pos, &type);
                if (!s)
                    break;
            } else {
                size_t index = pos - base;
                struct file registered;
                const struct file *p;
                if (index < file_count)
                    p = &files[index];
                else {
                    index -= file_count;
                    if (index < workspace_limit) {
                        unsigned child = child_next(file->path, plen, (unsigned)index, &workspace_cursor);
                        if (!child) {
                            handles[description(fd)].pos = base + file_count + workspace_limit;
                            continue;
                        }
                        index = child - 1;
                        handles[description(fd)].pos = pos = base + file_count + index;
                        if (!params[index].file.path) {
                            handles[description(fd)].pos++;
                            continue;
                        }
                        p = &params[index].file;
                    } else {
                        // Stream registry-only children after local entries. Do not
                        // allocate a workspace VMO just to list a directory.
                        if (!storage_tree(file->path) || pos >= remote + HUB_CHILD_LIMIT)
                            break;
                        if (next == page.count) {
                            unsigned start = pos > remote ? pos - remote : 0;
                            int rc = hub_directory_children(file->path, start, &page);
                            if (rc)
                                return used ? (long)used : rc;
                            if (!page.count) {
                                handles[description(fd)].pos = remote + HUB_CHILD_LIMIT;
                                break;
                            }
                            next = 0;
                        }
                        pos = handles[description(fd)].pos = remote + page.entries[next].slot;
                        const char *child = page.entries[next++].path;
                        if (workspace(child, 0) || lookup_link(child)) {
                            handles[description(fd)].pos++;
                            continue;
                        }
                        registered = (struct file){.path = child,
                            .mode = pos - remote < HUB_DIR_LIMIT ? 0040000 : 0100000};
                        p = &registered;
                    }
                }
                s = p->path;
                if (strncmp(s, file->path, plen) || s[plen] != '/') {
                    handles[description(fd)].pos = pos < file_count + base ? file_count + base : pos + 1;
                    continue;
                }
                // Only the mounted root, not the covered ROM directory, is visible.
                if (!plen && pos < base + file_count && !strcmp(s, "/log") &&
                    guest_log_volume(s) && workspace(s, 0)) {
                    handles[description(fd)].pos++;
                    continue;
                }
                if (!s[plen + 1] || strchr(s + plen + 1, '/')) {
                    handles[description(fd)].pos++;
                    continue;
                }
                if (devs) {
                    size_t i = 0;
                    while (i < ndev && strcmp(devs[i].path, s))
                        i++;
                    if (i < ndev || !strcmp(s, ashmem_node.path)) {
                        handles[description(fd)].pos++;
                        continue;
                    }
                }
                s += plen + 1;
                type = p->mode >> 12;
                ino = p == &registered ? pos + 1 : (uintptr_t)p;
                if (p == &registered && type == 8 && installer_public_name(p->path))
                    ino = installer_name_ino(p->path);
            }
            {
                struct {
                    uint64_t ino, off;
                    uint16_t len;
                    uint8_t type;
                    char name[256];
                } rec = {0};
                if (strlen(s) >= 256)
                    return -36;
                rec.ino = ino;
                rec.off = pos + 1;
                rec.type = type;
                rec.len = (19 + strlen(s) + 8) & ~7;
                if (rec.len > x[2] - used)
                    return used ? (long)used : -22;
                strcpy(rec.name, s);
                if (copyout(x[1] + used, &rec, rec.len) < 0)
                    return -14;
                if (!policy_dir && pos >= remote + HUB_DIR_LIMIT)
                    bundle_sample(3, 0);
                if (dir_index >= 0 && pos >= base)
                    params[dir_index].dir_entries++;
                used += rec.len;
            }
            handles[description(fd)].pos++;
        }
        return used;
    }
    case FL_truncate: {
        if (x[1] > INT64_MAX)
            return -22;
        int rc = pathname(path, x[0]);
        if (!rc)
            rc = *fs_view->root ? rooted_path(-100, path, 1) : resolve_at(-100, path);
        if (!rc && !*fs_view->root)
            rc = expand_links(path, 1);
        if (rc)
            return rc;
        file = workspace_lookup(path, &rc);
        if (rc)
            return rc;
        if (!file)
            file = lookup(path);
        if (!file)
            return -2;
        rc = access_node(file, 2, 0x200);
        if (!rc)
            rc = change_size(file, x[1]);
        if (!rc)
            publish_bundle(file, 0);
        return rc;
    }
    case FL_ftruncate:
        if (!file)
            return -9;
        if (!(handles[description(fd)].flags & 3))
            return -22;
        return change_size(file, x[1]);
    case FL_fallocate:
        return file_allocate(file, x);
    case FL_preadv2:
    case FL_pwritev2:
        return guest_vector2(nr, x, file);
    case FL_setns:
        return guest_setns(fd, x[1]);
    case FL_unshare:
        return unshare_mount_ns(x[0]);
    case FL_open_tree:
        return guest_open_tree(x);
    case FL_move_mount:
    case FL_mount_setattr:
        return mount_change_at(nr, x);
    case FL_chroot:
    case FL_pivot_root:
        return change_guest_root(nr, x);
    case FL_mount:
    case FL_umount2: {
        int rc = pathname(path, nr == FL_mount ? x[1] : x[0]);
        if (!rc)
            rc = walk_root(-100, path, nr == FL_mount || !(x[1] & 8), 0);
        if (!rc && nr == FL_umount2 && fs_view->put_old[0] && !strcmp(path, fs_view->put_old))
            return detach_old_root(x[1]);
        if (!rc && nr == FL_umount2 && !strcmp(path, guest_fs_root()))
            return -16;
        if (rc)
            return rc;
        if (nr == FL_umount2) {
            int hm_rc = hm_umount(path, (unsigned long)x[1]);
            if (hm_rc != -ENOSYS)
                return hm_rc;
            long ffs_um = fl_ffs_mount(path, nr, NULL, x);
            if (ffs_um != -38)
                return ffs_um;
            int durc = debug_pseudo_umount(path, (unsigned long)x[1]);
            if (durc != -38)
                return durc;
            if (pty_is_devpts_mount(path)) {
                if (!guest_mount_capable())
                    return -EPERM;
                long drc = detach_mount(covering_mount(path, 0), x[1]);
                if (drc)
                    return drc;
                return pty_umount_devpts(path);
            }
        }
        if (nr == FL_mount && !strcmp(path, "/") && x[3] == (16384UL | (1UL << 19)))
            return slave_root();
        char mount_type[512] = {0};
        int type_rc = nr == FL_mount ? getpath(mount_type, x[2]) : -1;
        if (nr == FL_mount && !(x[3] & (4096 | 8192 | 0x1e0000))) {
#ifndef FL_BOARD_HMDFS
            if (!type_rc && !strcmp(mount_type, "sharefs")) {
                int home_rc = home_mount(path, x);
                if (home_rc != -ENOSYS) return home_rc;
            }
#endif
            if (!type_rc && (!strcmp(mount_type, "hmdfs") || !strcmp(mount_type, "sharefs")))
                return hm_mount(mount_type, path, x);
            long ffs_m = fl_ffs_mount(path, nr, type_rc ? NULL : mount_type, x);
            if (ffs_m != -38)
                return ffs_m;
            if (!type_rc && !strcmp(mount_type, "devpts")) {
                if (!guest_mount_capable() || *fs_view->root)
                    return -EPERM;
                char pty_opts[512];
                const char *popts = NULL;
                if (x[4]) {
                    if (getpath(pty_opts, x[4]))
                        return -14;
                    popts = pty_opts;
                }
                rc = pty_mount_devpts(path, (unsigned long)x[3], popts);
                if (!rc && !(x[3] & 32UL) && fs_view->mount_count < sizeof fs_view->mounts / sizeof *fs_view->mounts) {
                    struct guest_bind *gm = &fs_view->mounts[fs_view->mount_count++];
                    *gm = (struct guest_bind){0};
                    strcpy(gm->source, path);
                    strcpy(gm->target, path);
                }
                return rc;
            }
            if (!type_rc && (!strcmp(mount_type, "tracefs") || !strcmp(mount_type, "debugfs") ||
                             !strcmp(mount_type, "pstore"))) {
                char dp_opts[512] = "";
                if (x[4] && getpath(dp_opts, x[4]))
                    return -14;
                rc = debug_pseudo_mount(mount_type, path, (unsigned long)x[3], x[4] ? dp_opts : NULL);
                if (!rc) {
                    int have = 0;
                    for (unsigned mi = 0; mi < fs_view->mount_count; ++mi)
                        if (fs_view->mounts[mi].parent == 0 &&
                            !strcmp(fs_view->mounts[mi].target, path) &&
                            !strcmp(fs_view->mounts[mi].source, path))
                            have = 1;
                    if (!have && fs_view->mount_count < sizeof fs_view->mounts / sizeof *fs_view->mounts) {
                        struct guest_bind *gm = &fs_view->mounts[fs_view->mount_count++];
                        *gm = (struct guest_bind){0};
                        strcpy(gm->source, path);
                        strcpy(gm->target, path);
                    }
                }
                return rc;
            }
            if (!type_rc && !strcmp(mount_type, "bpf"))
                return bpf_mount_bpffs(path, x);
            if (!type_rc && (!strcmp(mount_type, "cgroup") || !strcmp(mount_type, "cgroup2"))) {
                rc = cg_mount(path, x);
                if (!rc && !(x[3] & 32UL))
                    attach_typed_mount(path, path, GM_CGROUP, (unsigned)x[3]);
                if (!rc && !strcmp(path, "/dev/cpuctl")) {
                    int cpu_rc = cg_mount("/dev/cpu", x);
                    if (!cpu_rc && !(x[3] & 32UL))
                        attach_typed_mount("/dev/cpu", "/dev/cpu", GM_CGROUP, (unsigned)x[3]);
                }
                return rc;
            }
#ifdef FL_CORE_IMAGES
            if (!type_rc && !strcmp(mount_type, "ext4"))
                return sec_ext4_mount(path, x);
#endif
            if (!type_rc && !strcmp(mount_type, "devtmpfs")) {
                char dopts[512];
                if (x[4] && getpath(dopts, x[4]))
                    return -14;
                return mount_devtmpfs_view(path, (unsigned long)x[3]);
            }
            if (!type_rc && !strcmp(mount_type, "tmpfs")) {
                if (shm_root(path)) {
                    rc = mount_guest_shm(path, x);
                    char msg[96];
                    snprintf(msg, sizeof msg, "FL_TMPFS pool=%u flags=%lx rc=%d\n",
                             shm_pool(path), x[3], rc);
                    zx_debug_write(msg, strlen(msg));
                    return rc;
                }
                if (boot_tmpfs_root(path)) {
                    rc = mount_boot_tmpfs(path, x);
                    if (rc != -EOPNOTSUPP)
                        return rc;
                }
                return mount_tmpfs_general(path, x);
            }
        }
        if (nr == FL_mount && pseudo_type(path) && !(x[3] & (4096 | 8192 | 0x1e0000)))
            return mount_pseudo(path, x);
        if (storage_child(path) || boot_tmpfs_root(path) || pseudo_type(path) ||
            (nr == FL_umount2 && covering_mount(path, 0)) ||
            (nr == FL_mount && (x[3] & (4096 | 0x1e0000))))
            return change_mount(nr, x, path);
        if (nr != FL_mount || strcmp(path, "/sys/fs/selinux") || getpath(path, x[2]) ||
            strcmp(path, "selinuxfs"))
            return -38;
        return security_open(&security[0], "/sys/fs/selinux");
    }
    case FL_fstatfs:
        if (!file)
            return -9;
        if (file == &socket_node)
            return socket_statfs(x[1]);
        return filesystem_info(file, file->path, x[1]);
    case FL_swapon:
    case FL_swapoff: {
        int enable = nr == FL_swapon;
        unsigned flags = enable ? (unsigned)x[1] : 0;
        int rc = guest_swap_check(enable, flags, guest_mount_capable());
        if (!rc)
            rc = pathname(path, x[0]);
        if (!rc)
            rc = fs_view->root[0] ? rooted_path(-100, path, 1) : resolve_at(-100, path);
        if (rc)
            return rc;
        file = lookup(path);
        if (!file && storage_tree(path))
            file = workspace(path, 0);
        if (!file)
            return -ENOENT;
        if (file->mode >> 12 != 8 && file->mode >> 12 != 6)
            return -EINVAL;
        // Zircon eviction alone does not activate a Linux swap device.
        if (!linux_ops.swap)
            return enable ? -EOPNOTSUPP : -EINVAL;
        return linux_ops.swap(file, enable, flags);
    }
    case FL_statfs: {
        int rc = pathname(path, x[0]);
        if (!rc)
            rc = resolve_at(-100, path);
        if (rc)
            return rc;
        file = lookup(path);
        if (!file && !security_path(path)) {
            file = workspace_lookup(path, &rc);
            if (rc)
                return rc;
        }
        if (!file) {
            struct hub_sock_info si;
            if (hub_sock_stat(path, &si) == 0)
                return socket_statfs(x[1]);
        }
        return filesystem_info(file, path, x[1]);
    }
    case FL_getcwd:
        if (x[1] <= strlen(fs_view->cwd))
            return -34;
        return copyout(x[0], fs_view->cwd, strlen(fs_view->cwd) + 1);
    case FL_chdir: {
        // Keep the path reached by the caller. Reversing the lower inode
        // loses the selected alias and does not work through stacked mounts.
        int rc = pathname(path, x[0]);
        if (rc)
            return rc;
        int home = !strcmp(path, "/storage/Users/currentUser") &&
                   !strcmp(guest_domain(), "u:r:hishell_hap:s0");
        char key[512];
        rc = guest_mount_path(-100, path);
        if (!rc) {
            strcpy(key, path);
            rc = resolve_mount(key);
        }
        if (rc)
            return rc;
        file = workspace_lookup(key, &rc);
        if (!file && !rc)
            file = lookup(key);
        // Storage daemon and sibling applications may publish directories
        // after AppSpawn forked. The local workspace is not authoritative.
        int cold = !file && !rc && storage_tree(key);
        if (cold)
            file = import_dir_result(key, &rc);
        if (cold && !file && !rc)
            file = import_wsfile_result(key, &rc);
        if (!rc)
            rc = !file ? -ENOENT : (file->mode >> 12) != 4 ? -ENOTDIR :
                 access_mode(file, 1, 0x200);
        if (home) {
            const char *view = below(key, "/mnt/user") ? "user" :
                               below(key, "/data/service") ? "service" :
                               below(key, "/mnt/sandbox") ? "sandbox" : "other";
            char msg[144];
            snprintf(msg, sizeof msg, "FL_SHELL_HOME tid=%u view=%s cold=%d rc=%d\n",
                     fl_signal_reader(), view, cold, rc);
            zx_debug_write(msg, strlen(msg));
        }
        if (rc)
            return rc;
        const char *logical = path + strlen(fs_view->root);
        strcpy(fs_view->cwd, *logical ? logical : "/");
        return 0;
    }
    case FL_fchdir: {
        if (!file)
            return -EBADF;
        if ((file->mode >> 12) != 4)
            return -ENOTDIR;
        if (!*file->path)
            return -ENOENT;
        int rc = access_mode(file, 1, 0x200);
        if (rc)
            return rc;
        if (handles[fd].mount_file) {
            if (mount_file_detached(fd))
                return -EOPNOTSUPP;
            return mount_file_base(handles[fd].mount_file, fs_view->cwd);
        }
        return guest_logical_path(file->path, fs_view->cwd);
    }
    case FL_openat2:
    case FL_openat:
    case FL_newfstatat:
    case FL_faccessat:
    case FL_faccessat2:
    case FL_readlinkat: {
        int access_flags = 0;
        if (nr == FL_faccessat || nr == FL_faccessat2) {
            access_flags = nr == FL_faccessat2 ? (int)x[3] : 0;
            if (((unsigned)x[2] & ~7u) || (access_flags & ~0x1300))
                return -22;
            nr = FL_faccessat;
        }
        int resolved = nr == FL_openat2;
        if (resolved)
            nr = FL_openat;
        int created_here = 0;
        int trailing_slash = 0;
        int rc = resolved ? 0 : pathname_suffix(path, x[1], &trailing_slash);
        if (!rc && !*path && nr == FL_readlinkat)
            return -ENOENT;
        if (!rc && nr == FL_faccessat && !*path)
            return access_empty(fd, x[2], access_flags);
        if (!rc && !*path && nr == FL_newfstatat && (x[3] & 0x1000)) {
            if (fd != -100) {
                if (!file)
                    return -9;
                break;
            }
            strcpy(path, fs_view->cwd);
        }
        int follow = nr != FL_readlinkat && !(nr == FL_faccessat && (access_flags & 0x100)) &&
                      !(nr == FL_newfstatat && (x[3] & 0x100)) &&
                     !(nr == FL_openat && ((x[2] & 0x20000) || (x[2] & 192) == 192));
        if (!rc && !resolved)
            rc = fs_view->root[0] ? rooted_path(fd, path, follow) : resolve_at(fd, path);
        if (!rc && !resolved && !fs_view->root[0])
            rc = expand_links(path, follow);
        if (!rc && !follow && nr == FL_openat && !(x[2] & OA_PATH) && workspace_link(path))
            return (x[2] & 192) == 192 ? -17 : -40;
        if (!rc && follow && !strncmp(path, "/proc/self/fd/", 14) &&
            path[14] >= '0' && path[14] <= '2' && !path[15] && !redirected[path[14] - '0'])
            strcpy(path, path[14] == '0' ? "/dev/null" : "/dev/console");
#ifdef FL_CORE_IMAGES
        if (!rc && (!strncmp(path,"/dev/input",10) || !strncmp(path,"/sys/dev/char/",14) ||
                    !strncmp(path,VI_CLASS,sizeof VI_CLASS-1) || !strncmp(path,VI_BUS,sizeof VI_BUS-1))) {
            static unsigned samples;
            if (samples++ < 120) {
                unsigned proc,uid,gid;
                guest_ids(&proc,&uid,&gid);
                char msg[172];
                int n=snprintf(msg,sizeof msg,"FL_INPUT_PATH pid=%u nr=%ld path=%.110s\n",proc,nr,path);
                if (n>0 && (size_t)n<sizeof msg) zx_debug_write(msg,n);
            }
        }
#endif
        if (!rc && strstr(path, "/attr/")) {
            char text[128];
            snprintf(text, sizeof text, "FL_ATTR %.100s\n", path);
            zx_debug_write(text, strlen(text));
        }
        if (rc)
            return rc;
        int target = oom_target(path);
        if (target)
            return oom_path_call(target, nr, x);
#ifdef FL_CORE_IMAGES
        long sxp = sec_ext4_path(path, nr, x, follow, trailing_slash, access_flags);
        if (sxp != -38)
            return sxp;
#endif
        if (security_path(path)) {
            int index = 0;
            if (nr == FL_openat) {
                int limit = (int)guest_nofile_limit();
                index = fd_find(3, 0);
                if (index >= limit)
                    return -24;
            }
            int status = security_open(&security[index], path);
            if (status)
                return status;
            file = &security[index].node;
            if (!strcmp(path, "/sys/fs/selinux/status") &&
                ((nr == FL_openat && (x[2] & (3 | 512))) || (nr == FL_faccessat && (x[2] & 3))))
                return -EACCES;
            if (nr == FL_openat) {
                fd_set_file(index, file);
                handles[index].cloexec = x[2] & 0x80000;
                return index;
            }
            if (nr == FL_faccessat)
                return 0;
            if (nr == FL_readlinkat)
                return -22;
            break;
        }
        if (!strncmp(path, "/proc/self/fd/", 14) && path[14]) {
            unsigned ref = 0;
            for (const char *p = path + 14; *p; p++) {
                if (*p < '0' || *p > '9')
                    return -2;
                ref = ref * 10 + *p - '0';
                if (ref >= MAXFD)
                    return -2;
            }
            const struct file *node = by_fd(ref);
            if (!node)
                return -2;
#ifdef FL_CORE_IMAGES
            if (sec_vfs_node(node)) {
                if (nr == FL_readlinkat) {
                    size_t n = strlen(node->path), k = n < x[3] ? n : (size_t)x[3];
                    if (!x[3])
                        return -EINVAL;
                    return copyout(x[2], node->path, k) < 0 ? -EFAULT : (long)k;
                }
                if (nr == FL_openat || nr == FL_newfstatat || nr == FL_faccessat)
                    return sec_ext4_path(node->path, nr, x, 1, 0, access_flags);
            }
#endif
            if (nr == FL_newfstatat && !follow) {
                uint64_t st[16] = {1, ref, 0120500 | (1UL << 32), 0, 0, 0, 64};
                return copyout(x[2], st, sizeof st) < 0 ? -14 : 0;
            }
            if (handles[ref].memfd && nr == FL_newfstatat)
                fd = ref;
            if (node == &socket_node && nr == FL_newfstatat) {
                ref = description(ref);
                if (handles[ref].ref)
                    ref = handles[ref].ref;
                uint64_t st[16] = {1, ref + 1u, 0140000 | handles[ref].mode | (1UL << 32),
                                   handles[ref].uid | ((uint64_t)handles[ref].gid << 32)};
                return copyout(x[2], st, sizeof st) < 0 ? -14 : 0;
            }
            if ((node->mode >> 12) != 8 && (node->mode >> 12) != 4 && !stream_device(node))
                return -2;
            if (nr == FL_newfstatat) {
                file = node;
                break;
            }
            if (!node->path || node->path[0] != '/')
                return -2;
            if (nr == FL_readlinkat) {
                size_t n = strlen(node->path);
                return !x[3] ? -22 : copyout(x[2], node->path, n < x[3] ? n : x[3]);
            }
            if (nr == FL_openat && !follow)
                return (x[2] & 192) == 192 ? -17 : -40;
            // Reopen a live named guest file only. Keep parameter VMOs and
            // special devices outside this path, even if they have backing.
            if (proc_mount_node(node) || debug_pseudo_node_is(node) || pty_node_is(node) ||
                fl_ffs_node(node) || lookup(node->path) == node) {
                if (!stream_device(node) && nr == FL_openat && (x[2] & (3 | 512)))
                    return -30;
            } else {
                if (!storage_child(node->path) || !mutable_node(node) ||
                    lookup_link(node->path) || workspace(node->path, 0) != node)
                    return -2;
                if (nr == FL_openat && guest_path_fd(ref)) {
                    unsigned mode = (unsigned)x[2] & 3;
                    if (mode == 3)
                        return -22;
                    unsigned want = mode == 2 ? 6 : mode ? 2 : 4;
                    int drc = access_node(node, want, 0x200);
                    if (drc)
                        return drc;
                } else if (nr == FL_openat) {
                    unsigned mode = handles[ref].flags & 3;
                    if ((mode != 2 && mode != (x[2] & 3)) || (!mode && (x[2] & 512)))
                        return -13;
                }
            }
            strcpy(path, node->path);
        }
        if (cg_visible(path)) {
            long cgr = cg_path(path, nr, x);
            if (cgr != -38)
                return cgr;
        }
        long pm_path = proc_mount_path(path, nr, x);
        if (pm_path != -38)
            return pm_path;
        long dp_path = debug_pseudo_path(path, nr, x);
        if (dp_path != -38)
            return dp_path;
        long ffs_path = fl_ffs_path(path, nr, x);
        if (ffs_path != -38)
            return ffs_path;
        long pt_path = pty_path(path, nr, x);
        if (pt_path != -38)
            return pt_path;
        long bp_path = bpf_path(path, nr, x);
        if (bp_path != -38)
            return bp_path;
        // The writable mount's root shadows the immutable mount point.
        file = ((guest_log_volume(path) && !strcmp(path, "/log")) || !strcmp(path, "/data"))
            ? workspace(path, 0) : NULL;
        if (!file)
            file = !follow ? lookup_link(path) : lookup(path);
        if (!file && (below(path, "/sys/kernel/debug") || !strcmp(path, "/sys/kernel")))
            file = mount_source(path, 0);
#ifdef FL_CORE_IMAGES
        if (input_device(file)) {
            if (trailing_slash)
                return -ENOTDIR;
            if (nr == FL_faccessat)
                return access_mode(file, x[2], access_flags);
            if (nr == FL_openat && !(x[2] & OA_PATH)) {
                unsigned proc, uid, gid;
                guest_ids(&proc, &uid, &gid);
                unsigned want = device_open_want(x[2]);
                int permission;
                struct file view;
                uint64_t owner;
                if (extra_input_index(file) == VI_KEVENT + 1 && device_view(file, &view, &owner)) {
                    // Report the same inode snapshot used for the decision.
                    // Service names and UIDs alone do not identify DAC rights.
                    unsigned group = owner >> 32;
                    permission = access_mode_as(&view, want, 0x200, (unsigned)owner, group);
                    uint64_t caps = guest_access_ids(0x200, &uid, &gid);
                    char line[256];
                    int n = snprintf(line, sizeof line,
                        "FL_HDF_DAC pid=%u uid=%u gid=%u mode=%o owner=%u group=%u want=%u"
                        " supplementary=%d override=%d read_search=%d rc=%d domain=%.64s\n",
                        proc, uid, gid, view.mode & 07777, (unsigned)owner, group, want,
                        guest_supplementary_group(group), !!(caps & 2), !!(caps & 4), permission, guest_domain());
                    if (n > 0 && (size_t)n < sizeof line)
                        zx_debug_write(line, n);
                } else {
                    permission = access_mode(file, want, 0x200);
                }
                if (permission)
                    return permission;
                if ((x[2] & 3) == 3)
                    return -EINVAL;
                if (x[2] & 0x10000)
                    return -ENOTDIR;
                if ((x[2] & 192) == 192)
                    return -EEXIST;
                int i = fd_find(3, 0);
                if ((unsigned)i >= guest_nofile_limit())
                    return -EMFILE;
                struct vi_reply rep;
                zx_handle_t signal;
                int id = hub_input(VI_OPEN, 0, (input_device(file)-1) | (extra_input_index(file) ? VI_HDF_FLAG : 0), !permission, &rep, &signal);
                if (id < 0)
                    return id;
                if (extra_input_index(file) != VI_KEVENT+1) {
                    char msg[144];
                    int len = snprintf(msg, sizeof msg, "FL_INPUT_OPEN pid=%u path=%s fd=%d id=%d\n", proc, file->path, i, id);
                    if (len > 0 && (size_t)len < sizeof msg) zx_debug_write(msg, len);
                }
                fd_set_file(i, file);
                handles[i].kind = id;
                handles[i].event = signal;
                handles[i].cloexec = x[2] & 0x80000;
                handles[i].flags = x[2] & 0x803;
                return i;
            }
        }
        if (!file && !strcmp(path, qos_node.path)) {
            if (trailing_slash)
                return -ENOTDIR;
            if (nr == FL_openat && (x[2] & 192) == 192)
                return -EEXIST;
            if (nr == FL_openat && (x[2] & 3) == 3)
                return -EINVAL;
            file = &qos_node;
        }
        if (!file && !strcmp(path, watchdog_node.path)) {
            if (trailing_slash)
                return -ENOTDIR;
            file = &watchdog_node;
            if (nr == FL_faccessat)
                return x[2] && (!watchdog_client() || (x[2] & 1)) ? -EACCES : 0;
            if (nr == FL_openat && (x[2] & 192) == 192)
                return -EEXIST;
            if (nr == FL_openat && (x[2] & 3) == 3)
                return -EINVAL;
        }
        if (!file)
            file = hguard_lookup(path);
        if (file && hguard_index(file)) {
            if (trailing_slash)
                return -ENOTDIR;
            if (nr == FL_faccessat)
                return hguard_access(file, x[2], access_flags);
            if (nr == FL_openat && !(x[2] & OA_PATH)) {
                if ((x[2] & 192) == 192)
                    return -EEXIST;
                if ((x[2] & 3) == 3)
                    return -EINVAL;
                unsigned want = device_open_want(x[2]);
                rc = hguard_access(file, want, 0x200);
                if (rc)
                    return rc;
            }
        }
        if (!file)
            file = fom_lookup(path);
        if (file && fom_index(file)) {
            if (trailing_slash && file != &fom_nodes[FOM_DIRECTORY])
                return -ENOTDIR;
            if (nr == FL_faccessat)
                return fom_access(file, x[2], access_flags);
            if (nr == FL_openat && !(x[2] & OA_PATH)) {
                if ((x[2] & 192) == 192)
                    return -EEXIST;
                if ((x[2] & 3) == 3)
                    return -EINVAL;
                unsigned want = device_open_want(x[2]);
                rc = fom_access(file, want, 0x200);
                if (rc)
                    return rc;
            }
        }
#endif
#ifdef FL_CORE_IMAGES
        if (bundle_config_scope(path) && !workspace(path, 0))
            return -ENOENT;
        int usb = fl_usb_index(path);
        if (usb >= 0) {
            rc = usb_lookup(usb, &file);
            if (rc)
                return rc;
            if (nr == FL_openat && (x[2] & 3) && strcmp(exe_path, "/system/bin/init"))
                return -EACCES;
            if (nr == FL_openat && !(x[2] & OA_PATH)) {
                unsigned want = device_open_want(x[2]);
                rc = access_mode(file, want, 0x200);
                if (rc)
                    return rc;
            }
        }
        if (!strcmp(path, sign_node.path)) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            if (!pid || uid || !exe_path || strcmp(exe_path, "/system/bin/key_enable") ||
                strcmp(guest_domain(), "u:r:key_enable:s0"))
                return -EACCES;
            file = &sign_node;
        }
        if (!strcmp(path, policy_node.path)) {
            if (!exe_path || strcmp(exe_path, "/system/bin/init"))
                return -EACCES;
            rc = hub_init_verity(0, policy_value);
            if (rc)
                return rc;
            file = &policy_node;
        }
        if (!strcmp(path, "/proc/keys")) {
            if (nr == FL_openat && (x[2] & (3 | 64 | 512)))
                return -EROFS;
            rc = proc_verity_file(&file);
            if (rc)
                return rc;
        }
#endif
#ifdef FL_CORE_IMAGES
        if (guest_fb && !strcmp(path,dpu_node.path) && nr == FL_openat) {
            if (strcmp(guest_domain(),"u:r:composer_host:s0") &&
                strcmp(guest_domain(),"u:r:allocator_host:s0"))
                return -EACCES;
            file=&dpu_node;
        }
        if (guest_fb && !strcmp(path,cmdlist_node.path) && nr == FL_openat) {
            if (strcmp(guest_domain(),"u:r:composer_host:s0") &&
                strcmp(guest_domain(),"u:r:allocator_host:s0"))
                return -EACCES;
            file=&cmdlist_node;
        }
#endif
        if (guest_fb && !strcmp(path, fb_node.path)) {
            if (strcmp(guest_domain(), "u:r:composer_host:s0"))
                return -13;
            file = &fb_node;
        }
        if (!strcmp(path, encaps_node.path)) {
            file = &encaps_node;
            if (nr == FL_openat || nr == FL_faccessat) {
                if (nr == FL_openat && (x[2] & 3) == 3)
                    return -EINVAL;
                if (nr == FL_faccessat && (x[2] & 1))
                    return -EACCES;
                rc = encaps_access();
                if (rc || nr == FL_faccessat)
                    return rc;
            }
        }
#ifdef FL_TEE_SIM
#ifdef FL_CRYPT_BOUND
        if (!file)
            file = fbex_device_file(path);
#endif
        if (!strcmp(path, fbex_node.path))
            file = &fbex_node;
        if (!strcmp(path, tc_node.path))
            file = &tc_node;
        if (!strcmp(path, tc_private.path)) {
            if (nr == FL_openat && strcmp(guest_domain(), "u:r:teecd:s0") &&
                !(guest_real_uid() == 6668 && !strcmp(guest_domain(), "u:r:cadaemon:s0")))
                return -13;
            file = &tc_private;
        }
#endif
        if (!strcmp(path, "/dev/ashmem"))
            file = &ashmem_node;
        if (!file || !strcmp(path, "/proc")) {
            long proc_ext_rc = fl_proc_ext_path(path, nr, x, access_flags);
            if (proc_ext_rc != -38)
                return proc_ext_rc;
            long proc_rc = proc_extra_path(path, nr, x);
            if (proc_rc != -38)
                return proc_rc;
        }
        if (!file) {
            long vx_path_rc = vx_path_io(path, nr, x, access_flags, trailing_slash);
            if (vx_path_rc != -38)
                return vx_path_rc;
        }
        if (!file)
            file = self_proc(path);
        struct peer_cmdline *peer_args = file ? NULL : peer_proc_cmdline(path);
        if (peer_args)
            file = &peer_args->node;
        if (nr == FL_readlinkat && file && (file->mode >> 12) == 10) {
            if (!x[3])
                return -EINVAL;
            return copyout(x[2], file->data, x[3] < file->size ? x[3] : file->size);
        }
        // Hub socket inodes are authoritative across processes so a remote
        // chmod/chown is immediately visible to every pathname lstat/access.
        // realpath probes each directory with readlinkat. Both the local
        // regular inode and a shadowing socket return EINVAL. Avoid the
        // socket metadata RPC and descriptor scan only in this case.
        if (!file && nr == FL_readlinkat && storage_tree(path)) {
            int i = workspace_find(path, strlen(path));
            if (i >= 0 && (params[i].file.mode >> 12 == 4 || params[i].file.mode >> 12 == 8))
                return -EINVAL;
        }
        struct hub_dir bundle_dir;
        int bundle_checked = 0, bundle_dir_rc = -ENOENT;
        if (!file && path[0] == '/') {
            struct hub_sock_info si;
            int sock_rc;
            // libinstalls probes every extracted pathname. No guest pointer,
            // live fd or mutable workspace address crosses either read-only
            // RPC. Keep openat2 and rooted lookups on their original path.
            int installer = !resolved && !fs_view->root[0] && installer_public_name(path);
            int reader = !resolved && !fs_view->root[0] && !installer &&
                         hub_bundle_path(path) && !strcmp(guest_domain(), "u:r:foundation:s0");
            if (installer || reader) {
                unsigned pid0, uid0, gid0, pid1, uid1, gid1;
                guest_ids(&pid0, &uid0, &gid0);
                int present = workspace_find(path, strlen(path));
                unlock_guest();
                sock_rc = hub_sock_stat(path, &si);
                if (sock_rc == -ENOENT && present < 0) {
                    bundle_dir_rc = hub_directory_read(path, &bundle_dir);
                    bundle_checked = 1;
                }
                lock_guest();
                guest_ids(&pid1, &uid1, &gid1);
                if (pid1 != pid0 || uid1 != uid0 || gid1 != gid0 || fs_view->root[0] ||
                    (installer ? !installer_public_name(path) :
                                 strcmp(guest_domain(), "u:r:foundation:s0")))
                    return -EAGAIN;
                if (sock_rc && sock_rc != -ENOENT && sock_rc != -ENODEV)
                    return sock_rc;
                if (workspace_link(path) && follow)
                    return -EAGAIN;
            } else if (!fs_view->root[0]) {
                // node_rpc shares the registry channel with slow bundle and
                // directory RPCs. Never hold the guest gate across the socket
                // lookup RPC for other domains either.
                unsigned pid0, uid0, gid0, pid1, uid1, gid1;
                guest_ids(&pid0, &uid0, &gid0);
                unlock_guest();
                sock_rc = hub_sock_stat(path, &si);
                lock_guest();
                guest_ids(&pid1, &uid1, &gid1);
                if (pid1 != pid0 || uid1 != uid0 || gid1 != gid0 || fs_view->root[0])
                    return -EAGAIN;
                if (!sock_rc && (workspace(path, 0) || lookup(path)))
                    sock_rc = -ENOENT;
                if (sock_rc && sock_rc != -ENOENT && sock_rc != -ENODEV)
                    return sock_rc;
                if (workspace_link(path) && follow)
                    return -EAGAIN;
            } else {
                sock_rc = hub_sock_stat(path, &si);
            }
            if (!sock_rc) {
                if (trailing_slash && nr != FL_readlinkat)
                    return -ENOTDIR;
                if (nr == FL_readlinkat)
                    return -EINVAL;
                if (nr == FL_newfstatat) {
                    uint64_t st[16] = {1, si.ino, si.mode | (1UL << 32),
                                       si.uid | ((uint64_t)si.gid << 32)};
                    return copyout(x[2], st, sizeof st) < 0 ? -14 : 0;
                }
                if (nr == FL_faccessat)
                    return access_mode_as(&(struct file){.mode = si.mode & 07777},
                                          x[2], access_flags, si.uid, si.gid);
                if (nr == FL_openat) {
                    if (trailing_slash || (x[2] & 0x10000))
                        return -ENOTDIR;
                    if ((x[2] & 192) == 192)
                        return -EEXIST;
                    if (x[2] & OA_PATH) {
                        size_t n = strlen(path);
                        if (n >= sizeof handles[0].address)
                            return -ENAMETOOLONG;
                        int j = fd_find(3, 0), end = (int)guest_nofile_limit();
                        for (; j < end && handles[j].file; ++j)
                            ;
                        if (j >= end)
                            return -EMFILE;
                        fd_set_file(j, &socket_node);
                        handles[j].mode = si.mode & 07777;
                        handles[j].uid = si.uid;
                        handles[j].gid = si.gid;
                        handles[j].ref = 0;
                        handles[j].length = (unsigned)n;
                        memcpy(handles[j].address, path, n + 1);
                        handles[j].cloexec = !!(x[2] & 0x80000);
                        handles[j].flags = OA_PATH;
                        return j;
                    }
                    return -ENXIO;
                }
            }
        }
        if (!file && (nr == FL_openat || nr == FL_newfstatat || nr == FL_faccessat ||
                      nr == FL_readlinkat)) {
            size_t sock_plen = strlen(path);
            FOR_OPEN_FD(int, i, 0)
                if (handles[i].file == &socket_node && handles[i].length &&
                    handles[i].length == sock_plen &&
                    !memcmp(handles[i].address, path, sock_plen)) {
                    if (trailing_slash || (nr == FL_openat && (x[2] & 0x10000)))
                        return -ENOTDIR;
                    // musl realpath walks every component with readlinkat.
                    // The bound socket exists but is not a symlink.
                    if (nr == FL_readlinkat)
                        return -EINVAL;
                    if (nr == FL_openat && (x[2] & OA_PATH)) {
                        for (int j = fd_find(3, 0), end = (int)guest_nofile_limit(); j < end; j++)
                            if (!handles[j].file) {
                                fd_set_file(j, &socket_node);
                                handles[j].ref = i;
                                handles[j].cloexec = !!(x[2] & 0x80000);
                                handles[j].flags = OA_PATH;
                                return j;
                            }
                        return -24;
                    }
                    if (nr == FL_newfstatat) {
                        uint64_t st[16] = {1, i + 1u, 0140000 | handles[i].mode | (1UL << 32),
                                           handles[i].uid | ((uint64_t)handles[i].gid << 32)};
                        return copyout(x[2], st, sizeof st) < 0 ? -14 : 0;
                    }
                    if (nr == FL_faccessat)
                        return access_mode_as(&(struct file){.mode = 0140000 | handles[i].mode},
                                              x[2], access_flags, handles[i].uid, handles[i].gid);
                    if (nr == FL_openat)
                        return (x[2] & 192) == 192 ? -EEXIST : -ENXIO;
                }
        }
        if (!file) {
            file = workspace_lookup(path, &rc);
            if (rc)
                return rc;
            if (!file && bundle_checked) {
                // Re-resolve after both RPCs. Never overwrite a concurrent
                // local creator or turn a failed directory lookup into O_CREAT.
                file = lookup(path);
                if (!file && !bundle_dir_rc) {
                    file = install_imported_dir(path, &bundle_dir, &rc);
                    if (rc)
                        return rc;
                }
                if (!file && bundle_dir_rc != -ENOENT && bundle_dir_rc != -ENODEV)
                    return bundle_dir_rc;
            } else if (!file && storage_tree(path)) {
                file = import_dir_result(path, &rc);
                if (rc)
                    return rc;
            }
            if (!file && storage_tree(path)) {
                file = import_wsfile_dispatch(path, &rc, !(nr == FL_openat && (x[2] & 64)));
                if (rc)
                    return rc;
            }
            if (!file && (nr != FL_openat || (x[2] & 192) == 192) &&
                installer_public_name(path)) {
                long remote = installer_metadata(path, nr, x, access_flags, trailing_slash);
                if (remote != -ENOENT)
                    return remote;
                file = workspace(path, 0);
            }
            if (!file && (!strcmp(path, HUB_NATIVE_FILE) ||
                          (hub_bundle_path(path) && !strcmp(guest_domain(), "u:r:foundation:s0")))) {
                long remote = open_bundle(path, nr, x);
                if (remote != -2)
                    return remote;
            }
            // musl realpath probes every component with readlinkat. Use the
            // same installed view as stat/open so regular archive members
            // report EINVAL and genuinely missing components report ENOENT.
            if (!file && (nr == FL_openat || nr == FL_newfstatat || nr == FL_faccessat ||
                          nr == FL_readlinkat) && !(nr == FL_openat && (x[2] & 64))) {
                file = yundun_lib_fallback(path);
                // Installd probes the output name before extraction. A ROM
                // member is not an installed inode and must not satisfy this probe.
                if (!file && !installer_label_subject())
                    file = hap_lib_fallback(path);
            }
            if (!file && path[0] == '/')
                file = specnode_import(path);
            if (nr == FL_openat && (x[2] & 64)) {
                if (file && (x[2] & 128))
                    return -17;
                if (!file) {
                    if ((rc = storage_parent(path)))
                        return rc;
                    if (x[2] & 0x10000)
                        return -22;
                    struct file *created = workspace_result(path, 1, &rc);
                    if (!created && rc != -30)
                        return rc;
                    if (created) {
                        created->mode = 0100000 | vfs_acl_create_mode(path, x[3] & 0777, 0777 & ~guest_creation_mode(0777));
                        if (storage_child(path) == 1 && installer_label_subject()) {
                            // storage_parent already resolved the immediate parent.
                            char parent[512];
                            strcpy(parent, path);
                            char *name = strrchr(parent, '/');
                            *name++ = 0;
                            int p = param_index(workspace(parent, 0));
                            int i = param_index(created);
                            int status = -ENODATA;
                            if (p >= 0 && i >= 0 && params[p].label[0])
                                status = security_file_label_named(guest_domain(), params[p].label, name,
#ifdef FL_CORE_IMAGES
                                    SECURITY_LABEL_EXT4,
#else
                                    SECURITY_LABEL_TMPFS,
#endif
                                    params[i].label, sizeof params[i].label);
                            if (i >= 0) {
                                params[i].installer_inode = !status;
                                params[i].private_file = !hub_bundle_path(path);
                            }
                            installer_label_sample(0, 8, status);
                        }
                        if ((rc = workspace_created(created)))
                            return rc;
                        rc = publish_wsfile(created, 1);
                        if (rc) {
                            workspace_unindex(created);
                            ((char *)created->path)[0] = 0;
                            release_unlinked(created);
                            if (rc != -EEXIST || (x[2] & 128))
                                return rc;
                            created = import_wsfile_result(path, &rc);
                            if (!created)
                                return rc ? rc : -ENOENT;
                        } else {
                            created_here = 1;
                            notify_change(created, I_CREATE, 0);
                        }
                    }
                    file = created;
                }
            }
        }
        if (nr == FL_readlinkat) {
            if (file && (file->mode >> 12) == 10)
                return !x[3] ? -22 : copyout(x[2], file->data, x[3] < file->size ? x[3] : file->size);
            if (strcmp(path, "/proc/self/exe"))
                return file ? -22 : -2;
            size_t len = strlen(exe_path);
            return copyout(x[2], exe_path, x[3] < len ? x[3] : len);
        }
        if (!file)
            return -2;
        if (!created_here && nr == FL_openat && !(x[2] & (OA_PATH | 0x400000u)) && (x[2] & 64) && (x[2] & 128))
            return -EEXIST;
        if ((file->mode >> 12) == 1) {
            int fpi = param_index(file);
            if (fpi >= 0 && params[fpi].fifo) {
                if (nr == FL_openat)
                    return fifo_open_file(file, (unsigned)x[2], trailing_slash);
            } else if (nr == FL_openat && !(x[2] & OA_PATH)) {
                return -ENXIO;
            }
        }
#ifdef FL_TEE_SIM
        if (file == &fbex_node && (nr == FL_openat || (nr == FL_faccessat && x[2]))) {
            int rc = fbex_access();
            if (rc)
                return rc;
            if (nr == FL_openat && (x[2] & 3) == 3)
                return -EINVAL;
        }
        if (nr == FL_faccessat && (file == &tc_node || file == &tc_private))
            return file == &tc_private && strcmp(guest_domain(), "u:r:teecd:s0") ? -13 : 0;
#endif
#ifdef FL_CORE_IMAGES
        if (nr == FL_faccessat && (file == &policy_node || file == &sign_node))
            return x[2] & 1 ? -EACCES : 0;
#endif
#ifdef FL_NVE
        if (guest_oem_node(file)) {
            if (nr == FL_faccessat)
                return (x[2] & 1) || (x[2] && !oem_authorized()) ? -EACCES : 0;
            if (nr == FL_openat)
                return oem_open(file, x[2]);
        }
        if (nve_node(file)) {
            if (nr == FL_faccessat)
                return (x[2] & 1) ? -13 : x[2] ? hub_nve(NVE_OPEN, NULL) : 0;
            if (nr == FL_openat) {
                if ((x[2] & 3) == 3)
                    return -22;
                int permission = hub_nve(NVE_OPEN, NULL);
                if (permission)
                    return permission;
            }
        }
#endif
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
        if (nr == FL_openat && !(x[2] & OA_PATH) && device_attr(file)) {
            unsigned want = device_open_want(x[2]);
            rc = access_mode(file, want, 0x200);
            if (rc)
                return rc;
        }
#endif
        if (nr == FL_faccessat)
            return access_node(file, x[2], access_flags & ~0x1000);
        if (nr == FL_openat) {
            if (!follow && (file->mode >> 12) == 10 && !(x[2] & OA_PATH))
                return (x[2] & 192) == 192 ? -17 : -40;
            if ((x[2] & 0x10000) && (file->mode >> 12) != 4)
                return -20;
            if ((x[2] & (3 | 512)) && (file->mode >> 12) == 4)
                return -21;
            // Search-only directories allow resolving children and O_PATH,
            // but opendir and a normal read-only open require MAY_READ.
            if ((file->mode >> 12) == 4 && !(x[2] & OA_PATH)) {
                rc = access_mode(file, 4, 0x200);
                if (!rc)
                    rc = rooted_directory_read(file);
                if (!strcmp(guest_domain(), "u:r:hwstartupguide_hap:s0")) {
                    char prefix[2];
                    if (!__arch_copy_from_user(prefix, (void *)x[1], 2) && prefix[0] == '/' && !prefix[1]) {
                        unsigned pid, uid, gid;
                        guest_ids(&pid, &uid, &gid);
                        unsigned fsuid, fsgid;
                        uint64_t caps = guest_access_ids(1, &fsuid, &fsgid);
                        int index = param_index(file);
                        char line[192];
                        int len = snprintf(line, sizeof line,
                            "FL_PLAYER_ROOT pid=%u ms=%ld mode=%o read=%d ws=%d own=%d root=%d uidmatch=%d override=%d search=%d\n",
                            pid, (long)(zx_clock_get_monotonic() / 1000000), file->mode & 07777u, rc,
                            index >= 0, index >= 0 ? (int)(params[index].uid == fsuid) : -1, !fsuid,
                            uid == fsuid, !!(caps & 2), !!(caps & 4));
                        if (len > 0 && (size_t)len < sizeof line)
                            zx_debug_write(line, (size_t)len);
                    }
                }
                if (rc)
                    return rc;
            }
            int fpi_open = param_index(file);
            if (fpi_open >= 0 && params[fpi_open].specnode && !(x[2] & OA_PATH)) {
                if ((file->mode & 0170000u) == 0140000u)
                    return -ENXIO;
                return spec_special_open(file, x);
            }
#ifdef FL_CORE_IMAGES
            if ((x[2] & (3 | 512)) && install_write_open(file))
                return -EPERM;
            if (fpi_open >= 0 && (rc = restore_shared_pin(fpi_open)))
                return rc;
#endif
            if (!(x[2] & OA_PATH) && (fl_fanotify_mask() & HF_OPEN_PERM)) {
                int permission = fan_mediate(file, HF_OPEN_PERM, -1);
                if (permission)
                    return permission;
            }
            if ((x[2] & 512) && backing(file)) {
                int resized = change_size(file, 0);
                if (resized)
                    return resized;
            }
            if (file == &current_context && (x[2] & 3) && !init_context_writer() && !native_hap_transition())
                return -13;
            if ((x[2] & 3) && (file->mode >> 12) != 2 && !backing(file) && file != &current_context
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
                && !device_attr(file)
#endif
#ifdef FL_CORE_IMAGES
                && file != &qos_node && file != &policy_node && !hguard_index(file) && !fom_index(file) && usb_file_id(file) < 0
#endif
            )
                return -30;
            if (nr == FL_openat && !(x[2] & OA_PATH) &&
#ifdef FL_CORE_IMAGES
                file != &dpu_node && file != &cmdlist_node &&
#endif
                vx_char_open_blocked(file))
                return -ENXIO;
            for (int i = fd_find(3, 0), end = (int)guest_nofile_limit(); i < end; i++)
                if (!handles[i].file) {
#ifdef FL_TEE_SIM
                    if ((file == &tc_node || file == &tc_private) && !(x[2] & OA_PATH)) {
                        int rc = tc_install(i, file == &tc_private, NULL);
                        if (rc)
                            return rc;
                    }
#endif
#ifdef FL_CORE_IMAGES
                    if (file == &watchdog_node && !(x[2] & OA_PATH)) {
                        int rc = watchdog_open();
                        if (rc)
                            return rc;
                    }
                    if (file == &sign_node && !(x[2] & OA_PATH)) {
                        int rc = reserve_sign_slot(i, x[2] & 3);
                        if (rc)
                            return rc;
                    }
#endif
                    handles[i].cloexec = x[2] & 0x80000;
                    if (file == &ashmem_node) {
                        ashmem_open(&handles[i].ash);
                        strcpy(handles[i].buffer_owner, guest_domain());
                    } else if (guest_rom_file(file) && !(x[2] & (3 | OA_PATH))) {
                        // SELinux fd:use is relative to the original opener.
                        strcpy(handles[i].buffer_owner, guest_domain());
                    }
                    int index = param_index(file);
                    if (index >= 0 && params[index].ws_shared)
                        ws_shared_refresh((struct file *)file);
                    if (index >= 0 && file->mode >> 12 == 4)
                        params[index].dir_opens++;
                    handles[i].flags = x[2] & 0x37fc03u; // exclude create, excl, noctty, trunc and cloexec
                    if (peer_args) {
                        ++peer_args->refs;
                        handles[i].peer_args = peer_args;
                    }
                    if (kmsg_node(file) && !(x[2] & OA_PATH) && !kmsg_ensure_open(i))
                        return -ENOMEM;
                    fd_set_file(i, file);
                    handles[i].pos = 0;
                    return i;
                }
            return -24;
        }
        break;
    }
    case FL_fstat:
        if (!file)
            return -9;
        break;
    case FL_close:
        if ((unsigned long)fd < MAXFD && handles[fd].linux_file) {
            void *owned = take_linux_file(fd);
            if (owned) {
                unlock_guest();
                linux_ops.put(owned);
                lock_guest();
            }
            return 0;
        }
        if (!file)
            return -9;
        close_fd(fd);
        return 0;
    case FL_pread64:
    case FL_read: {
        if (!file)
            return -9;
        if (backing(file) && (handles[description(fd)].flags & 3) == 1)
            return -9;
        if (x[2] && (fl_fanotify_mask() & HF_ACCESS_PERM)) {
            int permission = fan_mediate(file, HF_ACCESS_PERM, fd);
            if (permission)
                return permission;
        }
        if (!strcmp(file->path, "/dev/zero")) {
            static const unsigned char zeros[4096];
            if ((handles[description(fd)].flags & 3) == 1)
                return -9;
            size_t done = 0;
            while (done < x[2]) {
                size_t count = guest_io_chunk(x[1] + done, x[2] - done);
                if (x[1] + done < x[1] || copyout(x[1] + done, zeros, count) < 0)
                    return done ? (long)done : -14;
                done += count;
            }
            return done;
        }
        if (!strcmp(file->path, "/dev/random") || !strcmp(file->path, "/dev/urandom")) {
            // Both devices draw from the same initialized Zircon CPRNG.
            if ((handles[description(fd)].flags & 3) == 1)
                return -9;
            if (!x[2])
                return 0;
            char buf[256];
            size_t n = x[2] < sizeof buf ? x[2] : sizeof buf;
            if (liblinux_pal_get_random_bytes(buf, n))
                return -5;
            return copyout(x[1], buf, n);
        }
        if (nr == FL_pread64 && (int64_t)x[3] < 0)
            return -EINVAL;
        if (nr == FL_read)
            file_pos_lock(fd);
        size_t pos = nr == FL_read ? (size_t)desc_pos_load(fd) : (size_t)x[3];
        if (handles[fd].peer_args && file == &handles[fd].peer_args->node) {
            const struct peer_cmdline *args = handles[fd].peer_args;
            if (!tee_listener_access() || !peer_cmdline_live(args)) {
                if (nr == FL_read)
                    file_pos_unlock(fd);
                return -3;
            }
            if ((long)pos < 0) {
                if (nr == FL_read)
                    file_pos_unlock(fd);
                return -22;
            }
            if (pos >= args->length || !x[2]) {
                if (nr == FL_read)
                    file_pos_unlock(fd);
                return 0;
            }
            size_t size = args->length - pos;
            long n = copyout(x[1], args->bytes + pos, x[2] < size ? x[2] : size);
            if (n > 0 && nr == FL_read)
                desc_pos_store(fd, pos + n);
            if (nr == FL_read)
                file_pos_unlock(fd);
            return n;
        }
        if (file == &cmdline_node || file == &status_node || file == &thread_status_node ||
            file == &limits_node) {
            char block[4096];
            if ((long)pos < 0) {
                if (nr == FL_read)
                    file_pos_unlock(fd);
                return -22;
            }
            size_t len = x[2] < sizeof block ? x[2] : sizeof block;
            long n = file == &cmdline_node ? guest_cmdline(block, len, pos) :
                     file == &limits_node ? guest_task_limits(block, len, pos) :
                     guest_task_status(file == &thread_status_node, block, len, pos);
            if (n <= 0) {
                if (nr == FL_read)
                    file_pos_unlock(fd);
                return n;
            }
            if (copyout(x[1], block, n) < 0) {
                if (nr == FL_read)
                    file_pos_unlock(fd);
                return -14;
            }
            if (nr == FL_read)
                desc_pos_store(fd, pos + n);
            static int observed;
            if (file == &cmdline_node && !observed && !strcmp(guest_domain(), "u:r:render_service:s0")) {
                static const char msg[] = "FL_PROC renderer read own cmdline\n";
                zx_debug_write(msg, sizeof msg - 1);
                observed = 1;
            }
            if (nr == FL_read)
                file_pos_unlock(fd);
            return n;
        }
        ws_shared_refresh((struct file *)file);
        if (pos >= file->size) {
            if (nr == FL_read)
                file_pos_unlock(fd);
            return 0;
        }
        if (backing(file)) {
            char data[4096];
            size_t count = file->size - pos;
            if (count > x[2])
                count = x[2];
            zx_handle_t v = backing(file);
            zx_handle_t vh = v;
            int release_gate = count >= PK32_BIO_CHUNK && nr == FL_pread64;
            if (count >= PK32_BIO_MIN && (!release_gate ||
                !zx_handle_duplicate(v, ZX_RIGHT_SAME_RIGHTS, &vh))) {
                // Never drop the gate with the shared offset guard held.
                if (release_gate)
                    unlock_guest();
                long rc = pk32_vmo_read_batch(vh, x[1], pos, count, data);
                if (release_gate) {
                    lock_guest();
                    zx_handle_close(vh);
                }
                if (nr == FL_read && rc > 0 && handles[fd].file == file)
                    desc_pos_store(fd, pos + (size_t)rc);
                if (nr == FL_read)
                    file_pos_unlock(fd);
                return rc;
            }
            for (size_t at = 0; at < count;) {
                size_t k = guest_io_chunk(x[1] + at, count - at);
                if (zx_vmo_read(v, data, pos + at, k)) {
                    if (nr == FL_read)
                        file_pos_unlock(fd);
                    return at ? (long)at : -5;
                }
                if (x[1] + at < x[1] || copyout(x[1] + at, data, k) < 0) {
                    if (nr == FL_read)
                        file_pos_unlock(fd);
                    return at ? (long)at : -14;
                }
                at += k;
                if (nr == FL_read)
                    desc_pos_store(fd, pos + at);
            }
            if (nr == FL_read)
                file_pos_unlock(fd);
            return count;
        }
        {
            long n = file_data_read(file, fd, nr, x, pos);
            if (nr == FL_read)
                file_pos_unlock(fd);
            return n;
        }
    }
    case FL_lseek: {
        if (dma_by_fd(fd) && (x[1] || (x[2] != 0 && x[2] != 2)))
            return -22;
        if (!file)
            return -9;
        // Linux random_fops uses noop_llseek. CPRNG reads never advance f_pos.
        if (!strcmp(file->path, "/dev/random") || !strcmp(file->path, "/dev/urandom"))
            return x[2] <= 4 ? 0 : -EINVAL;
        return file_data_seek(file, fd, x);
    }
    default:
        return -38;
    }
#ifdef FL_CORE_IMAGES
    struct hub_pin stat_only = {0};
    if (fl_install_statx && (nr == FL_newfstatat || nr == FL_fstat)) {
        // Classify the actual resolved node. Never emit guest strings.
        const char *name = file->path;
        const char *source = param_index(file) < 0 ? "other" :
            !name || !*name ? "detached" :
            hub_bundle_path(name) ? "public" : "workspace";
        const char *band = !file->size ? "empty" : file->size <= 262144 ? "small" :
            file->size <= 1048576 ? "medium" : file->size <= 8388608 ? "large" : "huge";
        unsigned provider = name && (strstr(name, "animatronix") || strstr(name, "Animatronix"));
        int eligible = name && hub_bundle_path(name) && param_index(file) >= 0 &&
                       file->mode >> 12 == 8 && (file->mode & 4);
        int stage = eligible ? install_stat_snapshot(file, &stat_only) : -ENOENT;
        static atomic_uint observations, stage_failures;
        unsigned n = atomic_fetch_add(&observations, 1) + 1;
        unsigned failure = eligible && stage < 0 ? atomic_fetch_add(&stage_failures, 1) + 1 : 0;
        if (n <= 24 || (provider && n <= 512) || (failure && !(failure & (failure - 1)))) {
            char msg[140];
            snprintf(msg, sizeof msg, "FL_INSTALL_NODE source=%s band=%s type=%u provider=%u n=%u stage=%d\n",
                     source, band, (unsigned)file->mode >> 12, provider, n, stage);
            zx_debug_write(msg, strlen(msg));
        }
    }
#endif
    if (file == &socket_node) {
        unsigned lead = description(fd);
        struct hub_sock_info si;
        char spath[512] = {0};
        size_t n = handles[lead].length < sizeof spath - 1 ? handles[lead].length : sizeof spath - 1;
        if (n)
            memcpy(spath, handles[lead].address, n);
        unsigned perm = handles[lead].mode, suid = handles[lead].uid, sgid = handles[lead].gid;
        unsigned ino = lead + 1;
        if (spath[0] && hub_sock_stat(spath, &si) == 0) {
            perm = si.mode & 07777u;
            suid = si.uid;
            sgid = si.gid;
            ino = si.ino;
        }
        uint64_t st[16] = {1, ino, (0140000u | perm) | (1UL << 32), suid | ((uint64_t)sgid << 32)};
        return copyout(nr == FL_fstat ? x[1] : x[2], st, sizeof st) < 0 ? -14 : 0;
    }
    // AArch64 Linux struct stat (128 bytes).
    ws_shared_refresh((struct file *)file);
    uint64_t st[16] = {1,    (uintptr_t)file,         file->mode | (1UL << 32), 0, 0, 0, file->size,
                       4096, (file->size + 511) / 512};
    if (file->path && guest_log_volume(file->path))
        st[0] = PM_LOG;
#ifdef FL_CORE_IMAGES
    if (input_device(file)) {
        st[3] = (uint64_t)VI_INPUT_GID << 32;
        st[4] = (13u << 8) | (63 + input_device(file));
    }
    if (file == &watchdog_node) {
        st[3] = HG_WD_UID | ((uint64_t)HG_WD_UID << 32);
        st[4] = (10u << 8) | 130u; // WATCHDOG_MINOR
    }
    if (hguard_index(file)) {
        struct hg_item item = {.node = hguard_index(file), .action = HG_META};
        int status = hub_hguard(&item);
        if (status)
            return status;
        st[2] = 0100000 | item.value | (1UL << 32);
        st[3] = (uint64_t)item.gid << 32;
    }
    if (fom_index(file)) {
        struct fom_op op = {.action = FOM_STAT, .node = fom_index(file)};
        int status = hub_fom(&op);
        if (status)
            return status;
        st[3] = op.uid | ((uint64_t)op.gid << 32);
    }
#endif
#ifdef FL_NVE
    if (guest_oem_node(file)) {
        st[3] = FL_OEMINFO_UID | ((uint64_t)FL_OEMINFO_UID << 32);
        st[4] = (240UL << 8) | 8; // virtual block major/minor, identical for both paths
        st[6] = st[8] = 0;
        st[7] = 4096;
    }
    if (nve_node(file)) {
        int assigned = hub_nve(NVE_OWNER, NULL);
        if (assigned < 0)
            return assigned;
        if (assigned)
            st[3] = 5004 | (1000UL << 32);
        st[4] = 240UL << 8;
    }
#endif
    if (file->mode >> 12 == 2 && file->path) {
        if (!strcmp(file->path, "/dev/null"))
            st[4] = 0x103;
        else if (!strcmp(file->path, "/dev/zero"))
            st[4] = 0x105;
        else if (bbox_node(file))
            st[4] = FL_BBOX_MAJOR << 8;
        else if (!strcmp(file->path, "/dev/kmsg"))
            st[4] = 0x10b;
        else if (!strcmp(file->path, "/dev/console"))
            st[4] = 0x501;
        else if (!strcmp(file->path, "/dev/random"))
            st[4] = 0x108;
        else if (!strcmp(file->path, "/dev/urandom"))
            st[4] = 0x109;
        else if (file == &ashmem_node)
            st[4] = (10u << 8) | 240u; // guest-assigned misc device number
    }
    struct bundle_view *view = bundle_view(file);
    if (view) {
        st[1] = view->inode;
        st[3] = view->ownership;
    }
    if (guest_memfd(fd) && file == by_fd(fd)) {
        struct memfd_state *s = handles[fd].memfd->state;
        st[1] = s->ino;
        st[2] = s->mode; // anonymous regular file, nlink == 0
        st[3] = s->uid | ((uint64_t)s->gid << 32);
        st[6] = s->size;
        st[8] = (st[6] + 511) / 512;
    }
    if (nr == FL_fstat && dma_by_fd(fd))
        st[1] = dma_by_fd(fd)->koid;
    int index = param_index(file);
    if (index >= 0) {
        // A shared regular file can occupy different workspace slots in each process.
        if (params[index].ws_shared && (file->mode >> 12) == 8 && !view) {
            zx_info_handle_basic_t identity;
            if (zx_object_get_info(params[index].vmo, ZX_INFO_HANDLE_BASIC, &identity,
                                   sizeof identity, NULL, NULL))
                return -5;
            st[1] = identity.koid;
        }
#ifdef FL_CORE_IMAGES
        if (stat_only.object || params[index].pin.object) {
            const struct hub_pin *pin = stat_only.object ? &stat_only : &params[index].pin;
            st[1] = pin->ino;
            st[8] = pin->blocks;
            fl_install_attrs[0] = pin->attributes & FL_VERITY_BIT;
            fl_install_attrs[1] = pin->mask & FL_VERITY_BIT;
        }
#endif
        st[3] = params[index].uid | ((uint64_t)params[index].gid << 32);
        const struct workspace_times *times = &params[index].times;
        fl_stat_time_mask = times->mask;
        for (unsigned i = 0; i < 3; ++i) {
            st[9 + 2 * i] = times->sec[i];
            st[10 + 2 * i] = times->nsec[i];
        }
        // Unlink and rename-over detach the name but keep the open VMO alive.
        if (!params[index].path[0])
            st[2] = file->mode; // st_nlink occupies the upper 32 bits
        if (params[index].ws_shared && (file->mode >> 12) == 8 && !view && params[index].vmo) {
            zx_info_handle_count_t refs;
            // A single named inode has one hub handle plus this workspace
            // handle. Additional names always have their own hub handles.
            if (!params[index].path[0] ||
                zx_object_get_info(params[index].vmo, ZX_INFO_HANDLE_COUNT, &refs, sizeof refs, NULL, NULL) ||
                refs.handle_count > 2) {
                struct hub_wsfile meta;
                int links = hub_wsfile_inode(params[index].path, params[index].vmo, NULL, &meta);
                if (links >= 0) {
                    st[2] = meta.mode | ((uint64_t)links << 32);
                    st[3] = meta.uid | ((uint64_t)meta.gid << 32);
                }
            }
        }
    }
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
    struct file dev;
    uint64_t ids;
    if (device_view(file, &dev, &ids) || boot_static_view(file, &dev, &ids)) {
        st[2] = (st[2] & ~0xffffffffUL) | dev.mode;
        st[3] = ids;
    } else
#endif
    if (file->mode >> 12 == 2) {
        unsigned emode;
        uint64_t eids;
        if (dev_extra_view(file->path, &emode, &eids)) {
            st[2] = (st[2] & ~07777UL) | (emode & 07777u);
            st[3] = eids;
        }
    }
#if defined(FL_CORE_IMAGES) || defined(FL_BOARD_DEVICES)
    if (boot_device_index(file) < FL_BOOT_DEVICE_MAX)
#endif
        vx_file_stat(file, st);
    if (file && file->path) {
        int si = param_index(file);
        if (si >= 0 && params[si].specnode) {
            struct fl_spec_dev_rec sr;
            if (spec_find_rec(file->path, &sr)) {
                st[1] = sr.ino;
                st[2] = (file->mode & 01777777u) | (1UL << 32);
                st[3] = (uint64_t)params[si].uid | ((uint64_t)params[si].gid << 32);
                st[4] = sr.rdev;
                st[6] = 0;
                st[7] = 4096;
                st[8] = 0;
            }
        }
    }
    return copyout(nr == FL_fstat ? x[1] : x[2], st, sizeof st) < 0 ? -14 : 0;
}
void close_on_exec(void) {
    native_finish_transition();
    FOR_OPEN_FD(unsigned, i, 0) {
        // An in-flight get_unused_fd_flags owns a reservation, not a file.
        if (handles[i].file == &linux_slot && !handles[i].linux_file)
            continue;
        // MONITORFD conditions and registrations belong to the old FFRT
        // process, including aliases whose FD_CLOEXEC was cleared by dup.
        if (handles[i].cloexec || handles[i].file == &block_node)
            close_fd(i);
#ifdef FL_CORE_IMAGES
        else if (handles[i].file == &socket_node && handles[description(i)].netlink) {
            // Verify the surviving description under the new SELinux domain.
            // A read authorization probe must not consume data or SO_ERROR.
            struct guest_handle *h = &handles[description(i)];
            struct ue_state s = {0};
            int rc = hub_uevent((struct ue_command){UE_RECV, 1, 0}, &h->datagram, &s);
            unsigned p, uid, gid;
            guest_ids(&p, &uid, &gid);
            char line[132];
            snprintf(line, sizeof line, "%s inherited fd=%u type=%u port=%u groups=%x read=%d pid=%u\n",
                     ue_log_tag(), i, h->kind, s.port, s.groups, rc, p);
            zx_debug_write(line, strlen(line));
        }
#endif
    }
}
void inherit_console(void) {
    if (handles[3].file)
        return;
    fd_set_file(3, lookup("/dev/kmsg"));
    handles[3].flags = 2;
    handles[3].cloexec = 1;
}

void snapshot_fs_context(char label[128], char dir[512]) {
    strcpy(label, domain);
    strcpy(dir, fs_view->cwd);
}
int restore_fs_context(const char label[128], const char dir[512]) {
    if (!memchr(label, 0, 128) || !memchr(dir, 0, 512) || dir[0] != '/')
        return -22;
    strcpy(domain, label);
    strcpy(fs_view->cwd, dir);
    return 0;
}
int guest_exec_domain_pending(void) {
    struct file *f = workspace("/proc/thread-self/attr/exec", 0);
    return f && f->size;
}
void commit_domain(void) {
    struct file *f = workspace("/proc/thread-self/attr/exec", 0);
    if (!f || !f->size || f->size >= sizeof domain)
        return;
    char value[128] = {0};
    if (!zx_vmo_read(backing(f), value, 0, f->size) && !strncmp(value, "u:r:", 4)) {
        memcpy(domain, value, sizeof domain);
        workspace_size(f, 0);
        zx_vmo_set_size(backing(f), 0);
        char text[168];
        snprintf(text, sizeof text, "FL_DOMAIN %.120s\n", domain);
        zx_debug_write(text, strlen(text));
    }
}
const char *guest_domain(void) { return domain; }

#include "bms-io.inc"
// Keep repeated probes of one device from hiding subsequent display opens.
// Observe the launcher's rawfile path without printing supplied paths,
// descriptor numbers, file contents or private URIs. Count failures apart
// from successful package accesses so failed opens cannot exhaust their budget.
static void player_file_sample(long nr, const uint64_t *x, const char *path, long rc) {
    int naming = nr == FL_openat || nr == FL_openat2 || nr == FL_readlinkat ||
                 nr == FL_newfstatat || nr == FL_faccessat;
    int duplicate = nr == FL_dup || nr == FL_dup3 ||
                    (nr == FL_fcntl && (!x[1] || x[1] == 1030));
    if (!naming && !duplicate && nr != FL_fstat && nr != FL_lseek && nr != FL_pread64)
        return;
    if (naming && (!strcmp(guest_domain(), "u:r:av_codec_service:s0") ||
                   !strcmp(guest_domain(), "u:r:codec_host:s0"))) {
        static const char *const devices[] = {
            "/dev/vcodec_vdec", "/dev/vcodec_venc", "/dev/dma_reclaim",
            "/vendor/lib64/passthrough/indirect/libomx_audio_codec.z.so",
            "/chip_prod/etc/hdfconfig/hdf_default.hcb", "/vendor/etc/hdfconfig/hdf_default.hcb",
            "/system/lib64/libhevc_decoder.z.so", "/system/lib64/libhevcdec_ohos.z.so",
            "/system/lib64/libfcodec.z.so", "/system/lib64/libhcodec.z.so"
        };
        static unsigned samples[sizeof devices / sizeof *devices];
        for (unsigned i = 0; i < sizeof devices / sizeof *devices; ++i) {
            if (strncmp(path, devices[i], 512) || samples[i] >= 12)
                continue;
            ++samples[i];
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            char line[192];
            int len_out = snprintf(line, sizeof line,
                "FL_CODEC_DEVICE pid=%u ms=%ld nr=%ld path=%s rc=%ld\n",
                pid, (long)(zx_clock_get_monotonic() / 1000000), nr, devices[i], rc < 0 ? rc : 0);
            if (len_out > 0 && (size_t)len_out < sizeof line)
                zx_debug_write(line, (size_t)len_out);
            break;
        }
        return;
    }
    if (strcmp(guest_domain(), "u:r:hwstartupguide_hap:s0"))
        return;
    const struct file *node = naming ? NULL : by_fd(x[0]);
    if ((nr == FL_openat || nr == FL_openat2) && rc >= 0)
        node = by_fd(rc);
    const char *name = node && node->path ? node->path : path;
    size_t len = strnlen(name, 512);
    if (len == 512)
        return;
    int hap = len > 4 && !strcmp(name + len - 4, ".hap");
    int video = len > 4 && !strcmp(name + len - 4, ".mp4");
    unsigned kind = hap ? 1 : video ? 2 : strstr(name, "/rawfile") ? 3 :
                    !strncmp(name, "/proc/self/fd/", 14) ? 4 :
                    (len >= 10 && !strcmp(name + len - 10, "/resources")) ? 6 :
                    strstr(name, "/pc_hwstartupguide") ? 7 :
                    strstr(name, "/HwStartupGuide") ? 8 :
                    (strstr(name, "/com.huawei.hmos.hwstartupguide") &&
                     strstr(name, "/bundle/")) ? 9 :
                    !strncmp(name, "/data/storage/el1/bundle", sizeof "/data/storage/el1/bundle" - 1) ? 5 : 0;
    if (!kind && naming && (nr == FL_openat || nr == FL_readlinkat)) {
        char prefix[2];
        if (!__arch_copy_from_user(prefix, (void *)x[1], sizeof prefix) &&
            prefix[0] == '/' && !prefix[1])
            kind = 10;
    }
    if (!kind && !(duplicate && rc < 0))
        return;
    static unsigned seen[11][4][2];
    unsigned op = duplicate ? 0 : nr == FL_openat || nr == FL_openat2 ? 1 :
                  nr == FL_readlinkat ? 2 : 3;
    unsigned n = ++seen[kind][op][rc < 0];
    if (n > 24 && (n & (n - 1)))
        return;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    char text[168];
    int len_out = snprintf(text, sizeof text,
        "FL_PLAYER_FILE pid=%u tid=%u ms=%ld nr=%ld kind=%u rom=%u rc=%ld n=%u\n",
        pid, fl_signal_reader(), (long)(zx_clock_get_monotonic() / 1000000), nr, kind,
        node && guest_rom_file(node), rc < 0 ? rc : 0, n);
    if (len_out > 0 && (size_t)len_out < sizeof text)
        zx_debug_write(text, len_out);
}

long file_call(long nr, uint64_t *x) {
    char path[512];
    path[0] = 0;
    unsigned spawn_side = 0, pipe_pid = 0;
    unsigned long long pipe_id = 0;
    // PreforkChildLoop waits on a 16-byte AppSpawnPipeMsg. Keep these
    // transfers separate from the four-byte NotifyResToParent receipt.
    int prefork = (nr == FL_read || nr == FL_write) && x[2] == 16;
    if ((nr == FL_read || nr == FL_write) && (prefork || x[2] == 4) && x[0] < MAXFD &&
        handles[x[0]].pipe_end && !strcmp(exe_path, "/system/bin/appspawn")) {
        static unsigned transfers[2][2];
        unsigned n = __atomic_add_fetch(&transfers[prefork][nr == FL_write], 1, __ATOMIC_RELAXED);
        if (n <= (prefork ? 256u : 32u) || !(n & (n - 1))) {
            unsigned uid, gid;
            guest_ids(&pipe_pid, &uid, &gid);
            zx_info_handle_basic_t info;
            if (!zx_object_get_info(handles[x[0]].connected, ZX_INFO_HANDLE_BASIC, &info,
                                    sizeof info, NULL, NULL))
                pipe_id = nr == FL_write ? info.related_koid : info.koid;
            char msg[144];
            snprintf(msg, sizeof msg, "FL_SPAWN_%s_BEGIN pid=%u nr=%ld fd=%u ms=%ld pipe=%llu\n",
                     prefork ? "PREFORK" : "PIPE",
                     pipe_pid, nr, (unsigned)x[0], (long)(zx_clock_get_monotonic() / 1000000), pipe_id);
            zx_debug_write(msg, strlen(msg));
        }
    }
    if ((nr == FL_sendmsg || nr == FL_recvmsg || nr == FL_sendto || nr == FL_recvfrom ||
         nr == FL_read || nr == FL_write || nr == FL_getsockopt) && x[0] < MAXFD)
        spawn_side = handles[x[0]].spawn_side;
    uint64_t args[6];
    if (nr == FL_openat2) {
        int error = guest_openat2(x, path, args);
        if (error)
            return error;
        x = args;
    } else if (nr == FL_openat && (x[2] & OA_PATH)) {
        memcpy(args, x, sizeof args);
        args[2] &= OA_PATH | OA_NOFOLLOW | OA_DIR | 0x80000;
        x = args;
    }
    int restricted = path_fd_restricted(nr, x);
    // A sibling may close and reuse the descriptor during ROM prefetch.
    // Attribute access to the immutable node selected at syscall entry.
    const struct file *origin = nr == FL_pread64 ? by_fd(x[0]) : NULL;
    if (origin && !guest_rom_file(origin))
        origin = NULL;
    // HAP readers issue thousands of lseek/read pairs for one ZIP.
    // Bypass the large device dispatch only after the normal O_PATH check.
    long rc;
    const struct file *package = nr == FL_read || nr == FL_lseek ? by_fd(x[0]) : origin;
    if (restricted)
        rc = -9;
    else if (boot_package_fd(package, x[0])) {
        unsigned fd = x[0];
        if (nr == FL_lseek)
            rc = file_data_seek(package, fd, x);
        else
            rc = pk32_rom_package_read(package, fd, nr, x);
    } else
        rc = file_dispatch(nr, x, path);
    long pipe_io_ms = pipe_pid ? zx_clock_get_monotonic() / 1000000 : 0;
    if ((nr == FL_linkat || nr == FL_openat || nr == FL_openat2) &&
        !strcmp(guest_domain(), "u:r:hishell_hap:s0")) {
        // ARM64 linkat. Only emit a category, never the source or destination.
        const char *kind = nr == FL_linkat ? "linkat" :
            rc == -EFAULT || rc == -ENAMETOOLONG ? NULL :
            !strcmp(path, "/dev/ptmx") ? "ptmx" :
            !strncmp(path, "/dev/pts/", 9) ? "pts" :
            !strcmp(path, "/usr/bin/zsh") ? "zsh" : NULL;
        static unsigned seen;
        if (kind && ++seen <= 32) {
            char msg[120];
            snprintf(msg, sizeof msg, "FL_SHELL_FILE tid=%u ms=%ld kind=%s rc=%ld\n",
                     fl_signal_reader(), (long)(zx_clock_get_monotonic()/1000000), kind, rc);
            zx_debug_write(msg, strlen(msg));
        }
    }
    if (rc != -EFAULT && rc != -ENAMETOOLONG)
        player_file_sample(nr, x, path, rc);
    if ((nr == FL_openat || nr == FL_openat2) && path[0] &&
        !strcmp(guest_domain(), "u:r:render_service:s0")) {
        const char *base = strrchr(path, '/');
        base = base ? base + 1 : path;
        if (!strcmp(base, "graphic_config.xml")) {
            const char *where = strstr(path, "/variant/") ? "variant" :
                                strstr(path, "/sys_prod/") ? "sys-prod" :
                                strstr(path, "/system/etc/") ? "system-etc" : "other";
            static unsigned xml_samples;
            if (++xml_samples <= 32) {
                char msg[96];
                int n = snprintf(msg, sizeof msg, "FL_GFX_CFG kind=%s rc=%ld\n", where, rc);
                if (n > 0 && (size_t)n < sizeof msg)
                    zx_debug_write(msg, (size_t)n);
            }
        }
    }
    if (rc == -EOPNOTSUPP && (nr == FL_recvfrom || nr == FL_sendto ||
                             nr == FL_recvmsg || nr == FL_sendmsg) && x[0] < MAXFD) {
        static unsigned failures;
        unsigned n = ++failures;
        if (n <= 16 || !(n & (n - 1))) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            int fd = (int)x[0];
            const struct file *node = by_fd(fd);
            char line[160];
            snprintf(line, sizeof line,
                     "FL_SOCKET_UNSUPPORTED pid=%u fd=%d nr=%ld kind=%u inet=%u nl=%u paired=%u flags=%x n=%u\n",
                     pid, fd, nr, (unsigned)handles[fd].kind, node == &inet_socket_node,
                     !!handles[fd].netlink, !!handles[fd].paired,
                     (unsigned)x[nr == FL_recvfrom || nr == FL_sendto ? 3 : 2], n);
            zx_debug_write(line, strlen(line));
        }
    }
    // Only identify fixed kernel interfaces. Do not log supplied bytes,
    // dynamic group names, or untrusted strings from guest paths.
    if ((nr == FL_write || nr == FL_pwrite64) && rc < 0 &&
        !strcmp(guest_domain(), "u:r:resource_schedule_executor:s0")) {
        const struct file *node = by_fd(x[0]);
        const char *p = node && node->path ? node->path : "";
        const char *leaf = strrchr(p, '/');
        const char *kind = !strncmp(p, "/dev/cpuctl/", 12) ?
                            (leaf && !strcmp(leaf, "/cpu.boost") ? "cpu_boost" : "cpuctl") :
                            !strncmp(p, "/dev/cpuset/", 12) ? "cpuset" :
                            socperf_path(p) ? "socperf" :
                            !strncmp(p, "/proc/", 6) ? "proc" :
                            !strncmp(p, "/sys/", 5) ? "sysfs" : "other";
        const int attr = vx_fs_index(p);
        static unsigned n;
        ++n;
        if (n <= 32 || !(n & (n - 1))) {
            char line[160];
            snprintf(line, sizeof line, "FL_RES_WRITE kind=%s attr=%d count=%lu rc=%ld n=%u\n",
                     kind, attr, (unsigned long)x[2], rc, n);
            zx_debug_write(line, strlen(line));
        }
    }
    if (nr == FL_renameat2 && (unsigned)x[4] > 1) {
        static unsigned samples;
        if (++samples <= 12) {
            char msg[112];
            unsigned id, u, g;
            guest_ids(&id, &u, &g);
            snprintf(msg, sizeof msg, "FL_RENAME pid=%u flags=%u rc=%ld\n", id, (unsigned)x[4], rc);
            zx_debug_write(msg, strlen(msg));
        }
    }
    if (!rc && nr == FL_unlinkat && !(x[2] & 0x200) && path[0] == '/')
        (void)hub_wsfile_move(path, NULL);
    if (!rc && (nr == FL_unlinkat || nr == FL_renameat || nr == FL_renameat2))
        fifo_reap_slots();
    if (!rc && (nr == FL_fchmodat || nr == FL_fchmodat2 || nr == FL_fchownat) && path[0] == '/') {
        struct file *wf = workspace(path, 0);
        int wi = param_index(wf);
        if (wi >= 0 && params[wi].ws_shared)
            share_wsfile(wf);
    }
    if (nr == FL_ioctl && ((unsigned)x[1] == 0x40044203 || (unsigned)x[1] == 0x40044202 ||
                           (unsigned)x[1] == 0x4048420b)) {
        unsigned pid, u, g;
        guest_ids(&pid, &u, &g);
        const struct file *f = by_fd(x[0]);
        char line[180];
        snprintf(line, sizeof line, "FL_BBOX_CTL pid=%u cmd=%x fd=%d native=%d bbox=%d board=%d rc=%ld\n",
                 pid, (unsigned)x[1], (int)x[0], installed_linux_fd(x[0]),
                 !!bbox_node(f), !!fl_board_bbox_ioctl, rc);
        zx_debug_write(line, strlen(line));
    }
    if (nr == FL_ioctl) {
        unsigned dcmd = (unsigned)x[1];
        if (dcmd == 0xc0184410u || dcmd == 0x4004441bu || dcmd == 0x44384411u ||
            dcmd == 0xc0204411u || dcmd == 0x40044412u || dcmd == 0xc0204412u ||
            dcmd == 0xc0044309u || (dcmd >= 0xc0304301u && dcmd <= 0xc0304304u) ||
            dcmd == 0xc0104307u || dcmd == 0xc0104308u) {
            static unsigned disp_raw_n;
            unsigned dn = ++disp_raw_n;
            if (dn <= 256) {
                const struct file *df = by_fd(x[0]);
                unsigned dpid, du, dg;
                guest_ids(&dpid, &du, &dg);
                char dline[240];
                snprintf(dline, sizeof dline,
                         "FL_DISP_RAW pid=%u fd=%ld cmd=%x rc=%ld native=%d fb=%d cmdlist=%d path=%s\n",
                         dpid, (long)x[0], dcmd, rc, installed_linux_fd(x[0]),
                         df && fb_descriptor(x[0]) > 0, display_cmdlist_file(df),
                         df && df->path ? df->path : "-");
                zx_debug_write(dline, strlen(dline));
            }
        }
        if (rc < 0 && !strcmp(guest_domain(), "u:r:composer_host:s0")) {
            static unsigned disp_err_n;
            unsigned en = ++disp_err_n;
            if (en <= 96) {
                const struct file *df = by_fd(x[0]);
                unsigned dpid, du, dg;
                guest_ids(&dpid, &du, &dg);
                char eline[256];
                int elen = snprintf(eline, sizeof eline,
                                    "FL_DISP_ERR pid=%u fd=%ld cmd=%x rc=%ld native=%d fb=%d cmdlist=%d path=%.80s\n",
                                    dpid, (long)x[0], dcmd, rc, installed_linux_fd(x[0]),
                                    df && fb_descriptor(x[0]) > 0, display_cmdlist_file(df),
                                    df && df->path ? df->path : "-");
                if (elen > 0)
                    zx_debug_write(eline, (size_t)elen < sizeof eline ? (size_t)elen : sizeof eline - 1);
            }
        }
    }
    // AppSpawn switches to a per-app domain before loading native modules.
    // Sample the actual lookup result, independently of the service-only
    // bundle RPC. No second lookup or change in the original errno.
    if ((nr == FL_openat || nr == FL_newfstatat || nr == FL_faccessat || nr == FL_faccessat2) &&
        fs_view->root[0] && fl_spawn_app_image() && path[0] == '/') {
        size_t len = strnlen(path, sizeof path);
        unsigned area = len < sizeof path ? spawn_so_area(path, len) : SO_OTHER;
        if (area != SO_OTHER) {
            static unsigned counts[SO_AREA_COUNT][2][4];
            static const char *const areas[] = {"other", "bundle", "image", "sandbox"};
            unsigned n = ++counts[area][nr == FL_openat][spawn_so_result(rc)];
            if (n && !(n & (n - 1))) {
                unsigned p, u, g;
                guest_ids(&p, &u, &g);
                char line[128];
                snprintf(line, sizeof line, "FL_SPAWN_SO pid=%u area=%s op=%s rc=%ld samples=%u\n",
                         p, areas[area], nr == FL_openat ? "open" : "probe", rc < 0 ? rc : 0, n);
                zx_debug_write(line, strlen(line));
            }
        }
    }
    if (nr == FL_openat && rc == -ENOENT && fl_spawn_app_image() && path[0] == '/') {
        const char *so_base = spawn_so_basename(path);
        if (so_base) {
            unsigned p, u, g;
            guest_ids(&p, &u, &g);
            static struct fl_so_miss_entry so_miss_seen[128];
            if (fl_so_miss_first(so_miss_seen, 128, p, so_base)) {
                char line[112];
                int w = snprintf(line, sizeof line, "FL_SO_MISS pid=%u lib=%s\n", p, so_base);
                if (w > 0)
                    zx_debug_write(line, (size_t)w < sizeof line ? (size_t)w : sizeof line - 1);
            }
        }
    }
    if ((nr == FL_openat || nr == FL_readlinkat || nr == FL_newfstatat) &&
        path[0] == '/' && !strncmp(path, "/data/", 6) && strstr(path, "arkwebcore/")) {
        static unsigned web_probes;
        const char *leaf = strrchr(path, '/') + 1;
        if (web_probes < 32 && (!strcmp(leaf, "entry.hap") || !strcmp(leaf, "feature.hap") ||
                                !strcmp(leaf, "icudtl.dat") || !strcmp(leaf, "resources.pak"))) {
            unsigned p, u, g;
            guest_ids(&p, &u, &g);
            if (nr == FL_openat && rc >= 0 && !strcmp(leaf, "entry.hap"))
                atomic_store(&web_client_pid, p);
            char line[112];
            snprintf(line, sizeof line, "FL_WEB_FILE pid=%u leaf=%s nr=%ld rc=%ld n=%u\n",
                     p, leaf, nr, rc, ++web_probes);
            zx_debug_write(line, strlen(line));
        }
    }
    hap_lib_miss_log(nr, rc, path);
    // Bound this common negative result per runner, before copying the
    // pathname for diagnostics. A per-path budget grows with every HAP.
    if (nr == FL_readlinkat && rc == -EINVAL) {
        static unsigned probes;
        unsigned n = ++probes;
        if (n <= 2) {
            unsigned p, u, g;
            guest_ids(&p, &u, &g);
            char msg[192];
            snprintf(msg, sizeof msg, "FL_READLINK_INVAL pid=%u res=%.100s rc=%ld samples=%u\n",
                     p, path, rc, n);
            zx_debug_write(msg, strlen(msg));
        }
    } else if (rc < 0 && (nr == FL_openat || nr == FL_newfstatat || nr == FL_faccessat || nr == FL_readlinkat ||
                   nr == FL_fchmodat || nr == FL_fchmodat2 || nr == FL_fchownat)) {
        char orig[128] = "";
        __arch_copy_from_user(orig, (const void *)x[1], sizeof orig - 1);
        orig[sizeof orig - 1] = 0;
        const char *s = orig[0] ? orig : path;
        if (strstr(s, "ns/mnt") || strstr(s, "/passwd") || strstr(s, "secure_storage") ||
            strstr(s, "/system/bin/sa_main") || strstr(s, "/system/bin/storage_daemon") ||
            strstr(s, "no_watermark") || strstr(s, "pressure/memory") || strstr(s, "iolimit")) {
            static unsigned logged;
            unsigned n = ++logged;
            if (n <= 200 || !(n & (n - 1))) {
                unsigned p, u, g;
                guest_ids(&p, &u, &g);
                char msg[240];
                int w = snprintf(msg, sizeof msg,
                                 "FL_PATH_FAIL nr=%ld rc=%ld pid=%u orig=%.50s res=%.60s root=%.40s cwd=%.40s mcnt=%u\n",
                                 nr, rc, p, orig, path, fs_view->root, fs_view->cwd, fs_view->mount_count);
                if (w > 0)
                    zx_debug_write(msg, (size_t)w < sizeof msg ? (size_t)w : sizeof msg - 1);
            }
        }
    }
    vfs_io_fail_trace(nr, x, rc, path);
    if (nr == FL_write && rc == -EFAULT && !strcmp(guest_domain(), "u:r:render_service:s0")) {
        // Do not log pointers, filenames or payloads. FL_EVENT alone does
        // not identify an eventfd: any eight-byte write gets that marker.
        const struct file *node = by_fd(x[0]);
        const char *kind = !node ? "closed" : node == &event_node ? "eventfd" :
            node == &fb_node ? "fb" : dma_by_fd(x[0]) ? "dma" :
            node == &linux_slot ? "liblinux" : handles[x[0]].connected ? "socket" : "other";
        static unsigned errors;
        unsigned n = ++errors;
        if (!(n & (n - 1))) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            char line[144];
            snprintf(line, sizeof line,
                     "FL_RENDER_WRITE_FAULT pid=%u fd=%u kind=%s bytes=%lu samples=%u\n",
                     pid, (unsigned)x[0], kind, x[2], n);
            zx_debug_write(line, strlen(line));
        }
    }
    // The commercial directory-policy setter uses F2FS command 84. Observe
    // both the vendor family and Linux fscrypt requests after dispatch,
    // including late ENOTTY errors. Never inspect a key or policy buffer.
    if (nr == FL_ioctl) {
        unsigned cmd = (unsigned)x[1], type = (cmd >> 8) & 255, op = cmd & 255;
        if (type == 0xf5 || (type == 'f' && op >= 19 && op <= 30)) {
            const struct file *node = by_fd(x[0]);
            binder_el5_ioctl(cmd, node ? node->mode >> 12 : 0, rc,
                             el5_trace_scope(node ? node->path : NULL));
        }
    }
    if (restricted)
        return rc;
    if (nr == FL_openat2)
        nr = FL_openat;
    if (nr == FL_openat && rc >= 0 && rc < MAXFD && (x[2] & OA_PATH))
        handles[rc].flags = x[2] & (OA_PATH | OA_NOFOLLOW | OA_DIR);
    if (nr == FL_setns || (nr == FL_ioctl && by_fd(x[0]) == &encaps_node)) {
        static unsigned counts[2][2];
        unsigned n = ++counts[nr == FL_setns][rc < 0];
        if (n <= 4 || !(n & (n - 1))) {
            char text[112];
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            int len = snprintf(text, sizeof text, "FL_%s pid=%u rc=%ld samples=%u\n",
                               nr == FL_setns ? "SETNS" : "ENCAPS", pid, rc, n);
            if (len > 0 && (size_t)len < sizeof text)
                zx_debug_write(text, len);
        }
    }
    if (!rc && (nr == FL_mount || nr == FL_umount2 || nr == FL_pivot_root ||
                nr == FL_move_mount || nr == FL_mount_setattr))
        proc_mount_changed();
    if ((nr == FL_unshare || nr == FL_mount || nr == FL_pivot_root || nr == FL_chroot ||
         nr == FL_chdir || nr == FL_umount2) && !strcmp(exe_path, "/system/bin/appspawn")) {
        // Optional early mounts must not consume the budget for errors or root changes.
        static unsigned samples[3];
        unsigned n = ++samples[nr == FL_mount ? (rc < 0) : 2];
        if (nr != FL_mount || n <= 4 || !(n & (n - 1))) {
            char msg[176], src[512];
            const char *kind = "none";
            if (nr == FL_mount && (x[3] & 4096) && !pathname(src, x[0]))
                kind = below(src, "/data/app/el1/bundle/public") ? "bundle" :
                       below(src, "/data/app") ? "appdata" :
                       storage_child(src) ? "storage" :
                       virtual_mount_path(src) ? "virtual" :
                       image_mount_path(src) ? "image" : "other";
            unsigned long flags = nr == FL_mount ? x[3] : nr == FL_unshare ? x[0] :
                                  nr == FL_umount2 ? x[1] : 0;
            unsigned caller, uid, gid;
            guest_ids(&caller, &uid, &gid);
            snprintf(msg, sizeof msg, "FL_SANDBOX_NS nr=%ld flags=%lx rc=%ld source=%s pid=%u ms=%ld samples=%u\n",
                     nr, flags, rc, kind, caller, (long)(zx_clock_get_monotonic() / 1000000), n);
            zx_debug_write(msg, strlen(msg));
        }
    }
    // Both commercial and emulator init create the native registry under
    // el0. Only trace file outcomes, never data, token IDs or guest names.
    if (nr == FL_openat || nr == FL_read || nr == FL_write || nr == FL_renameat ||
        nr == FL_renameat2 || nr == FL_ftruncate || nr == FL_newfstatat || nr == FL_faccessat) {
        const struct file *node = nr == FL_read || nr == FL_write || nr == FL_ftruncate
                                      ? by_fd(x[0]) : NULL;
        const char *name = node ? node->path : path;
        if (name && !strcmp(name, HUB_NATIVE_FILE)) {
            static unsigned samples[3][3][3];
            unsigned role = !strcmp(guest_domain(), "u:r:init:s0") ? 0 :
                            !strcmp(guest_domain(), "u:r:accesstoken_service:s0") ? 1 : 2;
            unsigned n = ++samples[role][nr == FL_read ? 1 : nr == FL_write ? 2 : 0]
                                  [rc < 0 ? 0 : rc == 0 ? 1 : 2];
            if (n <= 4 || !(n & (n - 1))) {
                char msg[120];
                snprintf(msg, sizeof msg, "FL_NATIVE_FILE role=%s nr=%ld rc=%ld samples=%u\n",
                         role == 0 ? "init" : role == 1 ? "service" : "other", nr, rc, n);
                zx_debug_write(msg, strlen(msg));
            }
        }
    }
    // OH NotifyResToParent writes one int. Include only timing and
    // direction for candidate pipe transfers, never the result payload.
    if (pipe_pid) {
        char msg[144];
        snprintf(msg, sizeof msg, "FL_SPAWN_%s pid=%u nr=%ld fd=%u rc=%ld ms=%ld pipe=%llu\n",
                 prefork ? "PREFORK" : "PIPE",
                 pipe_pid, nr, (unsigned)x[0], rc, (long)pipe_io_ms, pipe_id);
        zx_debug_write(msg, strlen(msg));
    }
    if (spawn_side && spawn_side <= 4) {
        // Record transfer outcomes only, never application parcels.
        static unsigned samples[4][256][3];
        unsigned n = ++samples[spawn_side - 1][nr][rc < 0 ? 0 : rc == 0 ? 1 : 2];
        if (!(n & (n - 1))) {
            char line[128];
            snprintf(line, sizeof line, "FL_%s_IO side=%u nr=%ld rc=%ld samples=%u ms=%ld\n",
                     spawn_side <= 2 ? "APPSPAWN" : "TEE", spawn_side, nr, rc, n,
                     (long)(zx_clock_get_monotonic() / 1000000));
            zx_debug_write(line, strlen(line));
        }
    }
    if ((nr == FL_openat || nr == FL_newfstatat || nr == FL_faccessat) &&
        rc != -14 && rc != -36 && path[0] && !strcmp(guest_domain(), "u:r:foundation:s0")) {
        static const char *const libs[] = {"libwms.z.so", "libscreen_session_manager.z.so",
                                           "libscene_session_manager.z.so"};
        static unsigned seen[3];
        const char *leaf = strrchr(path, '/');
        for (unsigned j = 0; j < 3; ++j) {
            unsigned bit = (nr == FL_openat ? 1 : nr == FL_newfstatat ? 4 : 16) << (rc < 0);
            if ((seen[j] & bit) || strcmp(leaf ? leaf + 1 : path, libs[j]))
                continue;
            seen[j] |= bit;
            char msg[128];
            snprintf(msg, sizeof msg, "FL_WINDOW_LIB foundation file=%s nr=%ld rc=%ld\n",
                     libs[j], nr, rc);
            zx_debug_write(msg, strlen(msg));
        }
    }
    if (nr == FL_openat || nr == FL_mkdirat || nr == FL_unlinkat ||
        nr == FL_renameat || nr == FL_renameat2 || nr == FL_newfstatat || nr == FL_faccessat) {
        bms_sample(path, nr, rc, nr == FL_openat ? x[2] : 0);
    } else if (nr == FL_write || nr == FL_pwrite64 || nr == FL_pread64 ||
               nr == FL_fsync || nr == FL_fdatasync || nr == FL_fcntl || nr == FL_ftruncate) {
        const struct file *node = origin ? origin : by_fd(x[0]);
        if (node)
            bms_io_sample(node->path, nr, rc);
    }
    if (nr == FL_sendfile || nr == FL_copy_file_range) {
        static unsigned samples[2][3];
        unsigned n = ++samples[nr == FL_sendfile][rc < 0 ? 0 : rc == 0 ? 1 : 2];
        if (!(n & (n - 1))) {
            char msg[120];
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            snprintf(msg, sizeof msg, "FL_TRANSFER pid=%u nr=%ld result=%s rc=%ld samples=%u\n",
                     pid, nr, rc < 0 ? "error" : rc ? "copied" : "empty", rc, n);
            zx_debug_write(msg, strlen(msg));
        }
    }
    if (nr == FL_read || nr == FL_pread64 || nr == FL_lseek || nr == FL_fstat) {
        const struct file *node = origin ? origin : by_fd(x[0]);
        if (node && node->path && !strncmp(node->path, "/system/app/SceneBoard/", 23)) {
            static unsigned counts[4][2];
            unsigned op = nr == FL_read ? 0 : nr == FL_pread64 ? 1 : nr == FL_lseek ? 2 : 3;
            unsigned n = ++counts[op][rc < 0];
            if (!(n & (n - 1))) {
                unsigned pid, uid, gid;
                guest_ids(&pid, &uid, &gid);
                char msg[96];
                snprintf(msg, sizeof msg, "FL_SCENE_IO pid=%u nr=%ld error=%ld samples=%u\n",
                         pid, nr, rc < 0 ? rc : 0, n);
                zx_debug_write(msg, strlen(msg));
            }
        }
    }
    // Distinguish a denied database open from the optional ACL operation.
    // Only classify the settings provider's database, never print paths.
    if ((nr == FL_openat || nr == FL_faccessat || nr == FL_newfstatat) &&
        !strcmp(guest_domain(), "u:r:distributeddata:s0") && rc != -14 && rc != -36 &&
        strstr(path, "/database/com.ohos.settingsdata/")) {
        static unsigned totals[3][4];
        unsigned n = ++totals[nr == FL_openat ? 0 : nr == FL_faccessat ? 1 : 2]
                            [rc >= 0 ? 0 : rc == -2 ? 1 : rc == -13 ? 2 : 3];
        if (!(n & (n - 1))) {
            char msg[128];
            snprintf(msg, sizeof msg, "FL_DDMS_DB nr=%ld error=%ld n=%u ms=%ld\n",
                     nr, rc < 0 ? rc : 0L, n, (long)(zx_clock_get_monotonic()/1000000));
            zx_debug_write(msg, strlen(msg));
        }
    }
    // Keep diagnostics independent of the initial per-process syscall trace budget.
    if (rc < 0 && rc >= -127 && nr >= 0 && nr < 320 &&
        (nr == FL_mkdirat || nr == FL_renameat || nr == FL_renameat2 || nr == FL_unlinkat ||
         nr == FL_fchmodat || nr == FL_fchownat || nr == FL_fsetxattr ||
         nr == FL_setxattr || nr == FL_lsetxattr || nr == FL_getxattr ||
         nr == FL_lgetxattr || nr == FL_fgetxattr || nr == FL_write || (nr == FL_openat && (x[2] & 67))) &&
        (!strcmp(guest_domain(), "u:r:foundation:s0") || !strcmp(guest_domain(), "u:r:installs:s0"))) {
        static unsigned counts[320][128];
        unsigned n = ++counts[nr][-rc];
        if (!(n & (n - 1))) {
            const struct file *target = nr == FL_write ? by_fd(x[0]) : NULL;
            const char *name = target && target->path ? target->path : path;
            char msg[256], detail[112] = {0};
            if (nr == FL_write && rc == -EFAULT) {
                snprintf(detail, sizeof detail, " kind=%u bytes=%lu", target ? target->mode >> 12 : 0u, x[2]);
            } else if (nr != FL_write) {
                char pbuf[80];
                size_t plen = name ? strnlen(name, sizeof pbuf - 1) : 0;
                if (plen)
                    memcpy(pbuf, name, plen);
                pbuf[plen] = 0;
                for (size_t pi = 0; pi < plen; ++pi)
                    if ((unsigned char)pbuf[pi] < 32 || (unsigned char)pbuf[pi] > 126)
                        pbuf[pi] = '.';
                snprintf(detail, sizeof detail, " path=%s", plen ? pbuf : "?");
            }
            snprintf(msg, sizeof msg, "FL_BMS_FS nr=%ld rc=%ld tree=%d samples=%u installer=%d%s\n",
                     nr, rc, storage_tree(name), n, !strcmp(guest_domain(), "u:r:installs:s0"), detail);
            zx_debug_write(msg, strlen(msg));
        }
    }
    // Extra bounded BMS directory-tree diagnostics: getdents64 entry/empty
    // counts, O_DIRECTORY openat, and path-prefix-scoped newfstatat. Only parse
    // user dirent headers on samples that are actually emitted.
    if (nr == FL_getdents64 || (nr == FL_openat && (x[2] & 0x10000)) || nr == FL_newfstatat) {
        int installer = !strcmp(guest_domain(), "u:r:installs:s0");
        if (installer || !strcmp(guest_domain(), "u:r:foundation:s0")) {
            const char *sp = fs_view->root[0] && below(path, fs_view->root) ?
                             path + strlen(fs_view->root) : path;
            const char *area = NULL;
            if (nr == FL_newfstatat && sp) {
                if (!strncmp(sp, "/data/app", 9) && (!sp[9] || sp[9] == '/'))
                    area = "app";
                else if (!strncmp(sp, "/data/storage", 13) && (!sp[13] || sp[13] == '/'))
                    area = "storage";
                else if (!strncmp(sp, "/data/service", 13) && (!sp[13] || sp[13] == '/'))
                    area = "service";
            }
            if (nr != FL_newfstatat || area) {
                enum { K_DIRREAD, K_ODIR, K_STAT } kind = nr == FL_getdents64 ? K_DIRREAD :
                    nr == FL_openat ? K_ODIR : K_STAT;
                int outcome = rc < 0 ? 0 : rc == 0 ? 1 : 2;
                static unsigned counts[3][3];
                unsigned n = ++counts[kind][outcome];
                if (n <= 16 || !(n & (n - 1))) {
                    char msg[224];
                    int w;
                    if (kind == K_DIRREAD) {
                        const struct file *gf = x[0] < MAXFD ? by_fd(x[0]) : NULL;
                        const char *gp = gf && gf->path ? gf->path : sp;
                        unsigned entries = 0;
                        uint64_t total = rc > 0 ? (uint64_t)rc : 0;
                        for (uint64_t off = 0; off + 18 <= total && entries < 128;) {
                            uint16_t reclen = 0;
                            if (__arch_copy_from_user(&reclen, (const void *)(uintptr_t)(x[1] + off + 16), 2) ||
                                reclen < 20 || reclen > total - off)
                                break;
                            ++entries;
                            off += reclen;
                        }
                        w = snprintf(msg, sizeof msg,
                                     "FL_BMS_FS nr=%ld rc=%ld tree=%d samples=%u installer=%d kind=dirread entries=%u bytes=%ld empty=%d\n",
                                     nr, rc, storage_tree(gp ? gp : ""), n, installer, entries, rc, rc == 0);
                    } else if (kind == K_ODIR) {
                        const struct file *of = rc >= 0 && rc < MAXFD ? by_fd(rc) : NULL;
                        const char *nm = of && of->path ? of->path : sp;
                        w = snprintf(msg, sizeof msg,
                                     "FL_BMS_FS nr=%ld rc=%ld tree=%d samples=%u installer=%d kind=odir flags=%lx type=%u\n",
                                     nr, rc, storage_tree(nm ? nm : ""), n, installer,
                                     (unsigned long)x[2], of ? of->mode >> 12 : 0u);
                    } else {
                        w = snprintf(msg, sizeof msg,
                                     "FL_BMS_FS nr=%ld rc=%ld tree=%d samples=%u installer=%d kind=stat area=%s flags=%lx\n",
                                     nr, rc, storage_tree(sp), n, installer, area, (unsigned long)x[3]);
                    }
                    if (w > 0)
                        zx_debug_write(msg, (size_t)w < sizeof msg ? (size_t)w : sizeof msg - 1);
                }
            }
        }
    }
    if (nr == FL_ioctl && (x[1] == FL_FSGETXATTR || x[1] == FL_FSSETXATTR) &&
        !strcmp(exe_path, "/system/bin/storage_daemon")) {
        static unsigned samples;
        if (samples++ < 24) {
            char msg[80];
            snprintf(msg, sizeof msg, "FL_PROJECT cmd=%x rc=%ld\n", (unsigned)x[1], rc);
            zx_debug_write(msg, strlen(msg));
        }
    }
    // Record syscall classes and errno only. Storage paths can include user data.
    if (nr == FL_mount && !strcmp(exe_path, "/system/bin/storage_daemon")) {
        static unsigned attempts;
        if (attempts++ < 32) {
            char msg[96];
            snprintf(msg, sizeof msg, "FL_STORAGE mount flags=%lx rc=%ld\n", x[3], rc);
            zx_debug_write(msg, strlen(msg));
        }
    }
    if (nr == FL_mkdirat && !strcmp(exe_path, "/system/bin/storage_daemon")) {
        static unsigned samples;
        if (samples++ < 32) {
            char msg[96];
            const char *root = storage_tree(path) == 1 ? "data" : storage_tree(path) == 2 ? "mnt" :
                               storage_tree(path) == 3 ? "storage" : "other";
            snprintf(msg, sizeof msg, "FL_STORAGE mkdir tree=%s rc=%ld\n", root, rc);
            zx_debug_write(msg, strlen(msg));
        }
    }
    if ((notify_list || (fl_fanotify_mask() & (I_OPEN | I_ACCESS | I_MODIFY))) &&
        (rc > 0 || (!rc && (nr == FL_openat || nr == FL_openat2)))) {
        if ((nr == FL_openat || nr == FL_openat2) && !(x[2] & 0x200000))
            notify_change(by_fd(rc), I_OPEN, 0);
        else if (nr == FL_read || nr == FL_pread64)
            notify_change(origin ? origin : by_fd(x[0]), I_ACCESS, 0);
        else if (nr == FL_write || nr == FL_pwrite64)
            notify_change(by_fd(x[0]), I_MODIFY, 0);
    }
    if (nr == FL_inotify_add_watch && !strcmp(guest_domain(), "u:r:accountmgr:s0")) {
        static unsigned samples;
        if (samples++ < 8) {
            char msg[80];
            snprintf(msg, sizeof msg, "FL_INOTIFY accountmgr watch rc=%ld mask=%x\n", rc, (unsigned)x[2]);
            zx_debug_write(msg, strlen(msg));
        }
    }
    if (nr == FL_ioctl && (heap_device(by_fd(x[0])) || dma_by_fd(x[0]))) {
        static unsigned logged;
        if (logged++ < 12) {
            char msg[100];
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            snprintf(msg, sizeof msg, "FL_DMA pid=%u cmd=%x rc=%ld\n", pid, (unsigned)x[1], rc);
            zx_debug_write(msg, strlen(msg));
        }
    }
    ws_trim();
    if (nr != FL_openat || rc == -14 || rc == -36 || !path[0])
        return rc;
    // Count opens, including retries, without logging arbitrary package names.
    if (rc >= 0 && !strcmp(guest_domain(), "u:r:foundation:s0")) {
        size_t length = strlen(path);
        if (length > 4 && (!strcmp(path + length - 4, ".hap") || !strcmp(path + length - 4, ".hsp"))) {
            static unsigned opens, unique;
            // The FLROM index has at most 131072 entries. Count immutable
            // records by index, so symlinks and retries don't inflate progress.
            static unsigned char scanned[131072 / 8];
            uintptr_t delta = (uintptr_t)by_fd(rc) - (uintptr_t)files;
            size_t index = delta / sizeof *files;
            if (!(delta % sizeof *files) && index < file_count && index < sizeof scanned * 8) {
                unsigned mask = 1u << (index % 8);
                if (!(scanned[index / 8] & mask))
                    ++unique;
                scanned[index / 8] |= mask;
            }
            if (++opens == 1 || !(opens % 16)) {
                unsigned pid, uid, gid;
                char msg[112];
                guest_ids(&pid, &uid, &gid);
                snprintf(msg, sizeof msg, "FL_PACKAGE pid=%u hap_hsp_opens=%u unique_indexed=%u ms=%lld\n",
                         pid, opens, unique, (long long)(zx_clock_get_monotonic() / 1000000));
                zx_debug_write(msg, strlen(msg));
            }
        }
    }
    static const char *const prefixes[] = {
        "/sys_prod/etc/param/00_qemu_virt.para",
        "/dev/graphics/", "/dev/gfx_", "/dev/dpu_", "/dev/hvgr", "/dev/system_heap",
        "/dev/dma_heap", "/dev/ashmem", "/dev/express", "/dev/teleport_express",
        "/dev/hdf", "/dev/ion", "/dev/dri", "/vendor/lib64/passthrough/vulkan.",
        "/system/lib64/ndk/libxengine.so", "/system/lib64/libxengine_inner.so",
        "/vendor/anco_spec/vendor/lib64/hw/vulkan.", "/vendor/anco_spec/vendor/lib/hw/vulkan.",
        "/data/service/el1/startup/parameters/public_persist_parameters",
        "/vendor/lib64/passthrough/libhvgr", "/vendor/lib64/passthrough/libEGL",
        "/vendor/lib64/passthrough/libGLES", "/vendor/lib64/chipsetsdk/libGLES",
        "/vendor/lib64/egl/", "/vendor/lib64/chipsetsdk/libEGL", "/vendor/lib64/libEGL",
        "/system/lib64/libgallium_dri.so", "/system/app/SceneBoard", "/system/etc/app/install_list",
        "/system/app/HwStartupGuide/", "/dev/vdec", "/dev/venc", "/dev/video",
        "/system/lib64/libEGL", "/system/lib64/libGLES", "/vendor/lib64/libGLES",
        "/dev/fb", "/dev/mali", "/proc/keys", "/proc/sys/fs/verity/",
        "/dev/code_sign", "/dev/huks", "/dev/tee", "/dev/tc_ns_client", "/dev/tc_private",
        "/dev/bus/usb/", "/sys/bus/usb/", "/dev/snd/", "/dev/nearlink"
    };
    static struct { char path[112]; long result; unsigned pid; } seen[256];
    static unsigned count;
    unsigned cur_pid, uid, gid;
    guest_ids(&cur_pid, &uid, &gid);
    for (unsigned j = 0; j < sizeof prefixes / sizeof *prefixes; j++) {
        if (strncmp(path, prefixes[j], strlen(prefixes[j])))
            continue;
        long result = rc < 0 ? rc : 0;
        for (unsigned i = 0; i < count; i++)
            if (seen[i].result == result && seen[i].pid == cur_pid &&
                !strncmp(path, seen[i].path, 111))
                return rc;
        if (count == sizeof seen / sizeof seen[0])
            return rc;
        snprintf(seen[count].path, sizeof seen[count].path, "%.111s", path);
        seen[count].result = result;
        seen[count].pid = cur_pid;
        count++;
        char msg[208];
        snprintf(msg, sizeof msg, "FL_DEVICE pid=%u tid=%u path=%.111s rc=%ld\n",
                 cur_pid, fl_signal_reader(), path, rc);
        zx_debug_write(msg, strlen(msg));
        break;
    }
    return rc;
}

// Read-only socket handle metadata for cross-TU passive syscall tracing:
// -1 for non-socket/invalid fd, else kind | (connected << 8) | (connected_hilog << 16).
int file_fd_socket_meta(int fd) {
    if (fd < 0 || fd >= MAXFD || handles[fd].file != &socket_node)
        return -1;
    return (int)((unsigned)handles[fd].kind |
                 (unsigned)((handles[fd].connected != 0) ? 1u : 0u) << 8 |
                 (unsigned)(handles[fd].connected_hilog ? 1u : 0u) << 16);
}
