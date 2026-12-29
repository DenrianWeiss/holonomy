// Immutable per-VM policy. Each runner evaluates the same image data
// locally, under the policy mutex. Unknown names fail closed.
#define _GNU_SOURCE
#include "policy.h"
#include "../libsepol/src/flask.h"
#include <errno.h>
#include <liblinux/fl_port.h>
#include <regex.h>
#include <sepol/policydb/services.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zircon/syscalls.h>
#if defined(__Fuchsia__) || defined(FL_POLICY_ZIRCON_TEST)
#include <zircon/process.h>
#define FL_POLICY_TIMING 1
#endif
#define ROOT "/sys/fs/selinux"
#define TRACE(...)                                                                                 \
    do {                                                                                           \
        char buf[232];                                                                             \
        snprintf(buf, sizeof buf, __VA_ARGS__);                                                    \
        zx_debug_write(buf, strlen(buf));                                                          \
    } while (0)
static policydb_t db;
static sidtab_t sids;
static int loaded, accepted;
static const struct file *image(void) { return vendor_policy(); }
// Probe the policy independently of the commercial service's own decisions.
// These checks never grant a permission or substitute for the guest checks.
static void probe_policy(void) {
    sepol_security_class_t cls;
    sepol_access_vector_t add, get;
    if (sepol_string_to_security_class("samgr_class", &cls) ||
        sepol_string_to_av_perm(cls, "add", &add) || sepol_string_to_av_perm(cls, "get", &get))
        return;
    const char *dst = "u:object_r:sa_param_watcher:s0";
    const char *src[] = {"u:r:param_watcher:s0", "u:r:hilogd:s0"};
    sepol_security_id_t a, b;
    if (sepol_context_to_sid(dst, strlen(dst), &b))
        return;
    for (unsigned i = 0; i < 2; i++) {
        struct sepol_av_decision av;
        if (sepol_context_to_sid(src[i], strlen(src[i]), &a) ||
            sepol_compute_av(a, b, cls, add | get, &av))
            return;
        TRACE("FL_AV %s %s add=%u get=%u\n", src[i], dst, !!(av.allowed & add),
              !!(av.allowed & get));
    }
}
static int prepare_policy(int warming_appspawn) {
    if (loaded)
        return loaded > 0 ? 0 : -22;
#ifdef FL_POLICY_TIMING
    zx_info_task_runtime_t before;
    zx_time_t start = warming_appspawn ? zx_clock_get_monotonic() : 0;
    int sampled = warming_appspawn &&
        !zx_object_get_info(zx_thread_self(), ZX_INFO_TASK_RUNTIME, &before, sizeof before, NULL, NULL);
#endif
    const struct file *f = image();
    // A speculative extent lookup may fail before the first syscall. Leave
    // the synchronous path available. A *parse* failure is still terminal.
    if (!f && warming_appspawn)
        return -2;
    loaded = -1;
    extern void sepol_debug(int);
    sepol_debug(0);
    if (!f)
        return -2;
    policy_file_t pf;
    policy_file_init(&pf);
    pf.type = PF_USE_MEMORY;
    pf.data = (char *)f->data;
    pf.len = f->size;
    if (policydb_init(&db))
        return -22;
    db.te_avtab.runtime_reader = warming_appspawn ? FL_AVTAB_APPSPAWN : FL_AVTAB_RUNTIME;
#ifdef FL_POLICY_TIMING
    zx_time_t read_start = warming_appspawn ? zx_clock_get_monotonic() : 0;
#endif
    int load_error = policydb_read(&db, &pf, 0);
#ifdef FL_POLICY_TIMING
    zx_time_t read_end = warming_appspawn ? zx_clock_get_monotonic() : 0;
#endif
    if (load_error || policydb_load_isids(&db, &sids)) {
        sepol_sidtab_destroy(&sids);
        policydb_destroy(&db);
        TRACE("FL_POLICY load failed\n");
        return -22;
    }
    // Only this private service instance is immutable. Freeze after the
    // ordinary libsepol validator has checked every rule.
#ifdef FL_POLICY_TIMING
    size_t mapped = fl_avtab_mapped_bytes(&db.te_avtab);
    zx_time_t freeze_start = warming_appspawn ? zx_clock_get_monotonic() : 0;
#endif
    unsigned packed = fl_avtab_freeze(&db.te_avtab);
#ifdef FL_POLICY_TIMING
    if (warming_appspawn) {
        zx_time_t end = zx_clock_get_monotonic();
        zx_info_task_runtime_t after;
        sampled = sampled &&
            !zx_object_get_info(zx_thread_self(), ZX_INFO_TASK_RUNTIME, &after, sizeof after, NULL, NULL);
#define POLICY_US(field) (sampled && after.field >= before.field ? (long)((after.field - before.field) / 1000) : -1L)
        TRACE("FL_POLICY_TIME start_ms=%ld end_ms=%ld mapped=%zu setup_us=%ld read_us=%ld sid_us=%ld "
              "freeze_us=%ld cpu_us=%ld queue_us=%ld fault_us=%ld lock_us=%ld\n",
              (long)(start / 1000000), (long)(end / 1000000), mapped, (long)((read_start - start) / 1000),
              (long)((read_end - read_start) / 1000), (long)((freeze_start - read_end) / 1000),
              (long)((end - freeze_start) / 1000), POLICY_US(cpu_time), POLICY_US(queue_time),
              POLICY_US(page_fault_time), POLICY_US(lock_contention_time));
#undef POLICY_US
    }
#endif
    sepol_set_policydb(&db);
    sepol_set_sidtab(&sids);
    if (!sepol_context_to_sid("u:r:flinux_undefined:s0", strlen("u:r:flinux_undefined:s0"), NULL))
        return -22;
    TRACE("FL_POLICY version=%u classes=%u unknown rejected packed=%u\n", db.policyvers, db.p_classes.nprim, packed);
    // The restoring thread has not necessarily assigned exe_path yet.
    if (!warming_appspawn && !strcmp(exe_path, "/system/bin/samgr"))
        probe_policy();
    loaded = 1;
    return 0;
}
static int prepare(void) { return prepare_policy(0); }
int security_path(const char *p) { return !strcmp(p, ROOT) || !strncmp(p, ROOT "/", sizeof ROOT); }
static struct {
    char path[96];
    unsigned mode;
} policy_modes[32];
static unsigned policy_modes_n;

static unsigned policy_node_mode(const char *path, unsigned mode) {
    for (unsigned i = 0; i < policy_modes_n; i++)
        if (!strcmp(policy_modes[i].path, path))
            return (mode & 0170000u) | policy_modes[i].mode;
    return mode;
}

static int policy_open(struct security_file *f, const char *path) {
    if (!security_path(path) || strlen(path) >= sizeof f->name)
        return -2;
    const char *n = path + strlen(ROOT);

    if (prepare())
        return -22;
    static int opentrace;
    if (opentrace++ < 18)
        TRACE("FL_SEOPEN %.50s %.90s\n", exe_path, n);
    strcpy(f->name, path);
    f->node = (struct file){f->name, (const unsigned char *)f->response, 0, 0100444};
    f->response[0] = 0;
    if (!*n || !strcmp(n, "/class"))
        f->node.mode = 0040555;
    else if (!strcmp(n, "/enforce"))
        strcpy(f->response, "1");
    else if (!strcmp(n, "/deny_unknown"))
        strcpy(f->response, db.handle_unknown == ALLOW_UNKNOWN ? "0" : "1");
    else if (!strcmp(n, "/policyvers"))
        snprintf(f->response, sizeof f->response, "%u", db.policyvers);
    else if (!strcmp(n, "/status")) {
        uint32_t status[5] = {1, 0, 1, 0, db.handle_unknown != ALLOW_UNKNOWN};
        memcpy(f->response, status, sizeof status);
        f->node.size = sizeof status;
        f->node.mode = policy_node_mode(path, f->node.mode);
        return 0;
    } else if (!strcmp(n, "/policy")) {
        const struct file *img = image();
        if (!img || !img->data)
            return -2;
        f->node.data = img->data;
        f->node.size = img->size;
        f->node.mode = policy_node_mode(path, f->node.mode);
        return 0;
    } else if (!strcmp(n, "/access") || !strcmp(n, "/context") || !strcmp(n, "/load"))
        f->node.mode = 0100600;
    else if (!strncmp(n, "/class/", 7)) {
        char name[128], rest[160] = {0};
        if (sscanf(n + 7, "%127[^/]/%159s", name, rest) < 1)
            return -2;
        sepol_security_class_t cls;
        if (sepol_string_to_security_class(name, &cls))
            return -2;
        if (!*rest || !strcmp(rest, "perms"))
            f->node.mode = 0040555;
        else if (!strcmp(rest, "index"))
            snprintf(f->response, sizeof f->response, "%u", cls);
        else if (!strncmp(rest, "perms/", 6)) {
            sepol_access_vector_t bit;
            if (sepol_string_to_av_perm(cls, rest + 6, &bit) || !bit)
                return -2;
            snprintf(f->response, sizeof f->response, "%u", __builtin_ctz(bit) + 1);
        } else
            return -2;
    } else {
        TRACE("FL_POLICY missing %.140s\n", n);
        return -2;
    }
    f->node.size = strlen(f->response);
    f->node.mode = policy_node_mode(path, f->node.mode);
    return 0;
}

static long policy_write(struct security_file *f, uintptr_t ptr, size_t len) {
    const char *n = f->name + strlen(ROOT);
    if (!strcmp(n, "/enforce")) {
        // Immutable mode. Accept only an idempotent request by PID 1.
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        char value[2] = {0};
        if (pid != 1 || uid || !len || len > 2)
            return -13;
        if (__arch_copy_from_user(value, (void *)ptr, len))
            return -14;
        if (value[0] != '1' || (value[1] && value[1] != '\n'))
            return -13;
        return len;
    }
    if (!strcmp(n, "/load")) {
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        if (pid != 1 || uid || len != image()->size)
            return -13;
        char data[4096];
        for (size_t off = 0; off < len; off += sizeof data) {
            size_t k = len - off < sizeof data ? len - off : sizeof data;
            if (__arch_copy_from_user(data, (void *)(ptr + off), k))
                return -14;
            if (memcmp(image()->data + off, data, k))
                return -13;
        }
        accepted = 1;
        TRACE("FL_POLICY accepted bytes=%zu\n", len);
        return len;
    }
    char request[1024] = {0};
    if (!len || len >= sizeof request)
        return -22;
    if (__arch_copy_from_user(request, (void *)ptr, len))
        return -14;
    sepol_security_id_t a, b;
    if (!strcmp(n, "/context")) {
        if (strlen(request) >= sizeof f->response ||
            sepol_context_to_sid(request, strlen(request), &a))
            return -22;
        static int traces;
        if (traces++ < 8 || !strcmp(request, "u:r:param_watcher:s0"))
            TRACE("FL_CONTEXT %s validated %.100s\n", exe_path, request);
        strcpy(f->response, request);
        f->node.size = strlen(request) + 1;
    } else if (!strcmp(n, "/access")) {
        static int traces;
        if (traces++ < 6)
            TRACE("FL_ACCESS %.140s\n", request);
        char src[256], dst[256];
        unsigned cls, mask;
        struct sepol_av_decision av;
        if (sscanf(request, "%255s %255s %u %x", src, dst, &cls, &mask) != 4 || !cls ||
            cls > db.p_classes.nprim || sepol_context_to_sid(src, strlen(src), &a) ||
            sepol_context_to_sid(dst, strlen(dst), &b) || sepol_compute_av(a, b, cls, mask, &av))
            return -22;
        f->node.size = snprintf(f->response, sizeof f->response, "%x %x %x %x %u 0", av.allowed,
                                av.decided, av.auditallow, av.auditdeny, av.seqno);
        TRACE("FL_POLICY %.55s -> %.55s class=%u mask=%x allowed=%x\n", src, dst, cls, mask,
              av.allowed);
    } else
        return -13;
    return len;
}

// Require all three permissions for the read-only parameter VMO mapping.
static int policy_map(const char *subject, const char *object) {
    if (!*subject || !*object || prepare())
        return 0;
    sepol_security_class_t cls;
    sepol_security_id_t a, b;
    sepol_access_vector_t read, open, map;
    struct sepol_av_decision av;
    if (sepol_string_to_security_class("file", &cls) ||
        sepol_string_to_av_perm(cls, "read", &read) ||
        sepol_string_to_av_perm(cls, "open", &open) || sepol_string_to_av_perm(cls, "map", &map) ||
        sepol_context_to_sid(subject, strlen(subject), &a) ||
        sepol_context_to_sid(object, strlen(object), &b))
        return 0;
    unsigned mask = read | open | map;
    return !sepol_compute_av(a, b, cls, mask, &av) && (av.allowed & mask) == mask;
}

// The IPC registry and syscall threads share libsepol's mutable SID table.
#include <threads.h>
static once_flag once = ONCE_FLAG_INIT;
static mtx_t mutex;
static int ready;
static void init_lock(void) { ready = mtx_init(&mutex, mtx_plain) == thrd_success; }
static int enter(void) {
    call_once(&once, init_lock);
    return ready && mtx_lock(&mutex) == thrd_success;
}
int security_prepare_appspawn(void) {
    // Serialize with every actual SID/capability lookup. The helper works
    // on this runner's immutable vendor policy only, never a parent's SID.
    if (!enter())
        return -5;
    int rc = prepare_policy(1);
    mtx_unlock(&mutex);
    return rc;
}
int security_open(struct security_file *f, const char *path) {
    if (!enter())
        return -5;
    int result = policy_open(f, path);
    mtx_unlock(&mutex);
    return result;
}
long security_write(struct security_file *f, uintptr_t p, size_t len) {
    if (!enter())
        return -5;
    long result = policy_write(f, p, len);
    mtx_unlock(&mutex);
    return result;
}
int security_can_map(const char *subject, const char *object) {
    if (!enter())
        return 0;
    int result = policy_map(subject, object);
    static unsigned map_fail_samples;
    if (!result) {
        unsigned n = ++map_fail_samples;
        if (n <= 16 || !(n & (n - 1)))
            TRACE("FL_PARAM_MAP_FAIL n=%u subject=%.80s object=%.96s\n",
                  n, subject ? subject : "?", object ? object : "?");
    } else if (!strcmp(subject, "u:r:shell:s0")) {
        TRACE("FL_PARAM_MAP %s %s read=%d\n", subject, object, result);
    }
    mtx_unlock(&mutex);
    return result;
}

// The loaded policy is immutable: /load only accepts bytes equal to image(),
// so the ROM image buffer is the exact loaded binary policy blob.
int security_chmod_path(const char *path, unsigned mode) {
    if (!path || !security_path(path))
        return -2;
    if (!enter())
        return -5;
    struct security_file tmp;
    int rc = policy_open(&tmp, path);
    unsigned pid = 0, uid = 0, gid = 0;
    if (rc == 0) {
        guest_ids(&pid, &uid, &gid);
        if (uid)
            rc = -1; // selinuxfs nodes are root-owned; inode_owner_or_capable
        else {
            unsigned m = mode & 07777u;
            unsigned i = 0;
            for (; i < policy_modes_n; i++)
                if (!strcmp(policy_modes[i].path, path))
                    break;
            if (i < policy_modes_n) {
                policy_modes[i].mode = m;
                rc = 0;
            } else if (policy_modes_n < sizeof policy_modes / sizeof *policy_modes) {
                snprintf(policy_modes[i].path, sizeof policy_modes[i].path, "%s", path);
                policy_modes[i].mode = m;
                policy_modes_n++;
                rc = 0;
            } else {
                rc = -28;
            }
        }
    }
    mtx_unlock(&mutex);
    return rc;
}

// The class and permission names remain immutable for the lifetime of the VMO.
static const char *perm_by_index(hashtab_t table, size_t index) {
    for (unsigned i = 0; i < table->size; i++) {
        for (hashtab_ptr_t p = table->htable[i]; p; p = p->next) {
            perm_datum_t *value = p->datum;
            if (value->s.value == index + 1)
                return p->key;
        }
    }
    return NULL;
}
const char *security_entry(const char *dir, size_t index, unsigned *type) {
    *type = 4;
    if (!strcmp(dir, ROOT)) {
        static const struct {
            const char *name;
            unsigned type;
        } root_nodes[] = {
            {".", 4}, {"..", 4}, {"access", 8}, {"class", 4}, {"context", 8},
            {"deny_unknown", 8}, {"enforce", 8}, {"load", 8}, {"policy", 8}, {"policyvers", 8}, {"status", 8}
        };
        if (index >= sizeof root_nodes / sizeof *root_nodes)
            return NULL;
        *type = root_nodes[index].type;
        return root_nodes[index].name;
    }
    if (!strcmp(dir, ROOT "/class"))
        return index < db.p_classes.nprim ? db.p_class_val_to_name[index] : NULL;
    char name[128], rest[160] = {0};
    if (sscanf(dir, ROOT "/class/%127[^/]/%159s", name, rest) < 1)
        return NULL;
    *type = 8;
    if (!*rest) {
        if (index == 0)
            return "index";
        *type = 4;
        return index == 1 ? "perms" : NULL;
    }
    if (strcmp(rest, "perms") || index >= 32)
        return NULL;
    for (unsigned i = 0; i < db.p_classes.nprim; i++) {
        if (strcmp(db.p_class_val_to_name[i], name))
            continue;
        class_datum_t *cls = db.class_val_to_struct[i];
        const char *key = perm_by_index(cls->permissions.table, index);
        if (!key && cls->comdatum)
            key = perm_by_index(cls->comdatum->permissions.table, index);
        return key;
    }
    return NULL;
}

int security_fd_use(const char *receiver, const char *owner) {
    if (!*receiver || !*owner || !enter())
        return 0;
    sepol_security_id_t src, dst;
    sepol_security_class_t cls;
    sepol_access_vector_t use;
    struct sepol_av_decision av;
    int allowed = !prepare() &&
        !sepol_context_to_sid(receiver, strlen(receiver), &src) &&
        !sepol_context_to_sid(owner, strlen(owner), &dst) &&
        (src == dst || (!sepol_string_to_security_class("fd", &cls) &&
                        !sepol_string_to_av_perm(cls, "use", &use) &&
                        !sepol_compute_av(src, dst, cls, use, &av) && (av.allowed & use)));
    mtx_unlock(&mutex);
    return allowed;
}

int security_cap_mask(const char *subject, unsigned long long *out) {
    static const char *const names[] = {
        "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid",
        "setuid", "setpcap", "linux_immutable", "net_bind_service", "net_broadcast",
        "net_admin", "net_raw", "ipc_lock", "ipc_owner", "sys_module", "sys_rawio",
        "sys_chroot", "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice",
        "sys_resource", "sys_time", "sys_tty_config", "mknod", "lease", "audit_write",
        "audit_control", "setfcap", "mac_override", "mac_admin", "syslog", "wake_alarm",
        "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore"
    };
    _Static_assert(sizeof names / sizeof *names == 41, "Linux CAP_LAST_CAP");
    if (!out)
        return -22;
    *out = 0;
    if (!subject || !*subject || !enter())
        return -22;
    sepol_security_id_t sid;
    int rc = -13;
    if (!prepare() && !sepol_context_to_sid(subject, strlen(subject), &sid)) {
        for (unsigned i = 0; i < 41; ++i) {
            sepol_security_class_t cls;
            sepol_access_vector_t perm;
            struct sepol_av_decision av;
            if (!sepol_string_to_security_class(i < 32 ? "capability" : "capability2", &cls) &&
                !sepol_string_to_av_perm(cls, names[i], &perm) &&
                !sepol_compute_av(sid, sid, cls, perm, &av) && (av.allowed & perm))
                *out |= 1ULL << i;
        }
        rc = 0;
    }
    mtx_unlock(&mutex);
    return rc;
}

static int inode_relabel(const char *, const char *, const char *, int, const char *, const char *);

int security_domain_sid(const char *subject, unsigned *sid) {
    if (!subject || !*subject || !sid || !enter())
        return -22;
    sepol_security_id_t value = 0;
    int rc = prepare() || sepol_context_to_sid(subject, strlen(subject), &value) ? -13 : 0;
    mtx_unlock(&mutex);
    if (!rc)
        *sid = (unsigned)value;
    return rc;
}

int security_chr_relabel(const char *subject, const char *old, const char *target,
                         int need_fowner) {
    return inode_relabel(subject, old, target, need_fowner, "tmpfs", "chr_file");
}

int security_blk_relabel(const char *subject, const char *old, const char *target,
                         int need_fowner) {
    return inode_relabel(subject, old, target, need_fowner, "tmpfs", "blk_file");
}

static int policy_allows(sepol_security_id_t src, sepol_security_id_t dst,
                       sepol_security_class_t cls, const char *name) {
    sepol_access_vector_t mask;
    struct sepol_av_decision av;
    return !sepol_string_to_av_perm(cls, name, &mask) &&
           !sepol_compute_av(src, dst, cls, mask, &av) && (av.allowed & mask) == mask;
}

int security_execmem(const char *subject) {
    if (!subject || !*subject || !enter())
        return 0;
    sepol_security_id_t sid;
    sepol_security_class_t cls;
    int ok = !prepare() && !sepol_string_to_security_class("process", &cls) &&
             !sepol_context_to_sid(subject, strlen(subject), &sid) &&
             policy_allows(sid, sid, cls, "execmem");
    mtx_unlock(&mutex);
    return ok;
}

int security_uevent_socket(const char *subject, const char *owner, const char *permission) {
    if (!subject || !*subject || !owner || !*owner || !permission || !*permission || !enter())
        return 0;
    // Huawei 6.6 security/selinux/hooks.c socket_sockcreate_sid(). Derive
    // the object SID from the original creator, not the current fd user.
    sepol_security_id_t src, creator, dst;
    sepol_security_class_t cls;
    int allowed = !prepare() &&
        !sepol_string_to_security_class("netlink_kobject_uevent_socket", &cls) &&
        !sepol_context_to_sid(subject, strlen(subject), &src) &&
        !sepol_context_to_sid(owner, strlen(owner), &creator) &&
        !sepol_transition_sid(creator, creator, cls, &dst) &&
        policy_allows(src, dst, cls, permission);
    mtx_unlock(&mutex);
    return allowed;
}

int security_stream_connect(const char *subject, const char *server) {
    if (!subject || !*subject || !server || !*server || !enter())
        return 0;
    sepol_security_id_t src, dst;
    sepol_security_class_t cls;
    int allowed = !prepare() &&
        !sepol_context_to_sid(subject, strlen(subject), &src) &&
        !sepol_context_to_sid(server, strlen(server), &dst) &&
        !sepol_string_to_security_class("unix_stream_socket", &cls) &&
        policy_allows(src, src, cls, "connect") && policy_allows(src, dst, cls, "connectto");
    mtx_unlock(&mutex);
    return allowed;
}

static int security_read_object(const char *subject, const char *owner, const char *type) {
    if (!subject || !*subject || !owner || !*owner || !enter())
        return 0;
    sepol_security_id_t src, dst;
    sepol_security_class_t cls;
    int allowed = !prepare() &&
        !sepol_context_to_sid(subject, strlen(subject), &src) &&
        !sepol_context_to_sid(owner, strlen(owner), &dst) &&
        !sepol_string_to_security_class(type, &cls) &&
        policy_allows(src, dst, cls, "open") && policy_allows(src, dst, cls, "read");
    mtx_unlock(&mutex);
    return allowed;
}

int security_proc_read(const char *subject, const char *owner) {
    return security_read_object(subject, owner, "file");
}

int security_dir_read(const char *subject, const char *object) {
    return security_read_object(subject, object, "dir");
}

// libsepol's sepol_transition_sid handles type, role and MLS defaults
// but has no dentry argument. Apply the filename-specific type override
// as in security/selinux/ss/services.c before checking create permission.
static int filename_transition(sepol_security_id_t src, sepol_security_id_t dir,
                               sepol_security_class_t cls, const char *name,
                               sepol_security_id_t *created) {
    if (!name || !db.filename_trans_count)
        return 0;
    const context_struct_t *subject = sepol_sidtab_search(&sids, src);
    const context_struct_t *parent = sepol_sidtab_search(&sids, dir);
    const context_struct_t *base = sepol_sidtab_search(&sids, *created);
    if (!subject || !parent || !base)
        return -13;
    filename_trans_key_t key = {.ttype = parent->type, .tclass = cls, .name = (char *)name};
    filename_trans_datum_t *rule = hashtab_search(db.filename_trans, (const char *)&key);
    for (; rule; rule = rule->next) {
        if (!ebitmap_get_bit(&rule->stypes, subject->type - 1))
            continue;
        // Borrow the immutable MLS range. The sidtab copies new contexts.
        context_struct_t result = *base;
        result.type = rule->otype;
        if (!policydb_context_isvalid(&db, &result))
            return -13;
        return sepol_sidtab_context_to_sid(&sids, &result, created);
    }
    return 0;
}

static int filesystem_sid(const char *type, sepol_security_id_t *sid) {
    unsigned behavior;
    return !sepol_fs_use(type, &behavior, sid) &&
           (behavior == SECURITY_FS_USE_XATTR || behavior == SECURITY_FS_USE_TRANS);
}

static int policy_inode_label(const char *subject, const char *parent, const char *name,
                              const char *object_class, const char *filesystem_type,
                              char *label, size_t capacity) {
    sepol_security_id_t src, dir, created, fs;
    sepol_security_class_t cls, dir_cls, filesystem;
    char *context = NULL;
    size_t len;
    if (!subject || !*subject || !parent || !*parent || !label ||
        prepare() || sepol_string_to_security_class("dir", &dir_cls) ||
        sepol_string_to_security_class(object_class, &cls) ||
        sepol_context_to_sid(subject, strlen(subject), &src) ||
        sepol_context_to_sid(parent, strlen(parent), &dir) ||
        !policy_allows(src, dir, dir_cls, "search") ||
        !policy_allows(src, dir, dir_cls, "add_name") ||
        sepol_transition_sid(src, dir, cls, &created) ||
        filename_transition(src, dir, cls, name, &created) ||
        !policy_allows(src, created, cls, "create") ||
        (filesystem_type && (sepol_string_to_security_class("filesystem", &filesystem) ||
                             !filesystem_sid(filesystem_type, &fs) ||
                             !policy_allows(created, fs, filesystem, "associate"))) ||
        sepol_sid_to_context(created, &context, &len))
        return -13;
    size_t bytes = strlen(context) + 1;
    if (bytes <= capacity)
        memcpy(label, context, bytes);
    free(context);
    return bytes <= capacity ? 0 : -34;
}

static int inode_label(const char *subject, const char *parent, const char *name,
                       const char *object_class, enum security_label_fs fs,
                       char *label, size_t capacity) {
    const char *filesystem_type = NULL;
    if (name) {
        if (!*name || strchr(name, '/') || !strcmp(name, ".") || !strcmp(name, ".."))
            return -22;
        if (fs == SECURITY_LABEL_EXT4)
            filesystem_type = "ext4";
        else if (fs == SECURITY_LABEL_TMPFS)
            filesystem_type = "tmpfs";
        else
            return -22;
    }
    if (!enter())
        return -5;
    int result = policy_inode_label(subject, parent, name, object_class, filesystem_type,
                                    label, capacity);
    mtx_unlock(&mutex);
    return result;
}

int security_dir_label_named(const char *subject, const char *parent, const char *name,
                             enum security_label_fs fs, char *label, size_t capacity) {
    return name ? inode_label(subject, parent, name, "dir", fs, label, capacity) : -22;
}

int security_file_label_named(const char *subject, const char *parent, const char *name,
                              enum security_label_fs fs, char *label, size_t capacity) {
    return name ? inode_label(subject, parent, name, "file", fs, label, capacity) : -22;
}

int security_dir_label(const char *subject, const char *parent, char *label, size_t capacity) {
    return inode_label(subject, parent, NULL, "dir", 0, label, capacity);
}

int security_file_label(const char *subject, const char *parent, char *label, size_t capacity) {
    return inode_label(subject, parent, NULL, "file", 0, label, capacity);
}

// Linux 6.6 inode_mode_to_security_class().
static const char *inode_mode_class(unsigned mode) {
    switch (mode & 0170000u) {
    case 0140000u: return "sock_file";
    case 0120000u: return "lnk_file";
    case 0100000u: return "file";
    case 0060000u: return "blk_file";
    case 0040000u: return "dir";
    case 0020000u: return "chr_file";
    case 0010000u: return "fifo_file";
    default: return "file";
    }
}

// Linux 6.6 selinux_is_sblabel_mnt().
static int filesystem_sblabel_mnt(unsigned behavior, const char *type) {
    switch (behavior) {
    case SECURITY_FS_USE_XATTR:
    case SECURITY_FS_USE_TRANS:
    case SECURITY_FS_USE_TASK:
        return 1;
    case SECURITY_FS_USE_GENFS:
        return type && (!strcmp(type, "sysfs") || !strcmp(type, "pstore") ||
                        !strcmp(type, "debugfs") || !strcmp(type, "tracefs") ||
                        !strcmp(type, "rootfs"));
    default:
        return 0;
    }
}

// Linux 6.6.127 selinux_inode_setxattr for security.selinux (after VFS
// inode_owner_or_capable): SBLABEL_MNT, relabelfrom, context_to_sid(target),
// relabelto, validatetrans, and filesystem:associate against sbsec->sid (the
// fs_use SID). No inode:setattr and no relabelself. Returns 0, -EINVAL for an
// invalid target context, -EOPNOTSUPP without SBLABEL_MNT, or -EACCES on
// policy denial.
static int inode_relabel_rc(const char *subject, const char *old, const char *target,
                            int need_fowner, const char *filesystem_type, const char *object_class) {
    if (!subject || !*subject || !old || !*old || !target || !*target || !enter())
        return -13;
    sepol_security_id_t src = 0, from = 0, to = 0, fs = 0;
    sepol_security_class_t cls, filesystem, cap;
    unsigned behavior = 0;
    char *reason = NULL;
    int rc = -13;
    // Linux returns -EOPNOTSUPP on non-SBLABEL_MNT without an AVC audit.
    enum { SETUP, SOURCE, OWNER, FROM, TARGET, TO, TRANSITION, ASSOCIATE, OK };
    unsigned stage = SETUP;
    if (!filesystem_type || !*filesystem_type || prepare() ||
        sepol_string_to_security_class(object_class, &cls) ||
        sepol_string_to_security_class("filesystem", &filesystem))
        goto done;
    if (sepol_fs_use(filesystem_type, &behavior, &fs) ||
        !filesystem_sblabel_mnt(behavior, filesystem_type)) {
        rc = -EOPNOTSUPP;
        goto done;
    }
    if (sepol_context_to_sid(subject, strlen(subject), &src))
        goto done;
    stage = SOURCE;
    if (sepol_context_to_sid(old, strlen(old), &from))
        goto done;
    stage = OWNER;
    if (need_fowner && (sepol_string_to_security_class("capability", &cap) ||
                         !policy_allows(src, src, cap, "fowner")))
        goto done;
    stage = FROM;
    if (!policy_allows(src, from, cls, "relabelfrom"))
        goto done;
    stage = TARGET;
    if (sepol_context_to_sid(target, strlen(target), &to)) {
        rc = -22; // security_context_to_sid: unknown/invalid context -> EINVAL
        goto done;
    }
    stage = TO;
    if (!policy_allows(src, to, cls, "relabelto"))
        goto done;
    stage = TRANSITION;
    if (sepol_validate_transition_reason_buffer(from, to, src, cls, &reason, 0))
        goto done;
    stage = ASSOCIATE;
    if (policy_allows(to, fs, filesystem, "associate"))
        stage = OK;
done:
    if (stage != OK && rc != -EOPNOTSUPP) {
        static const char *const names[] = {"setup", "source", "fowner", "relabelfrom",
                                             "target", "relabelto", "validatetrans", "associate"};
        static unsigned samples[OK];
        unsigned n = ++samples[stage];
        if (n <= 16 || !(n & (n - 1))) {
            char msg[384];
            int len = snprintf(msg, sizeof msg,
                               "FL_RELABEL denied=%s same=%d sample=%u class=%s fs=%s src=%.56s old=%.96s tgt=%.96s\n",
                               names[stage], !strcmp(old, target), n, object_class, filesystem_type,
                               subject, old, target);
            if (len > 0)
                zx_debug_write(msg, (size_t)len < sizeof msg ? (size_t)len : sizeof msg - 1);
        }
    } else if (stage == OK) {
        rc = 0;
    }
    free(reason);
    mtx_unlock(&mutex);
    return rc;
}

static int inode_relabel(const char *subject, const char *old, const char *target,
                         int need_fowner, const char *filesystem_type, const char *object_class) {
    return inode_relabel_rc(subject, old, target, need_fowner, filesystem_type, object_class) == 0;
}

int security_tmpfs_label(char *label, size_t capacity) {
    if (!label || !capacity || !enter())
        return -22;
    sepol_security_id_t sid;
    char *context = NULL;
    size_t len = 0;
    int rc = -5;
    if (!prepare() && filesystem_sid("tmpfs", &sid) &&
        !sepol_sid_to_context(sid, &context, &len)) {
        size_t bytes = strlen(context) + 1;
        if (bytes <= capacity) {
            memcpy(label, context, bytes);
            rc = 0;
        } else {
            rc = -34;
        }
    }
    free(context);
    mtx_unlock(&mutex);
    return rc;
}

// Derive the initial SELinux label for an inode per Linux
// selinux_inode_init_security -> selinux_determine_inode_label ->
// security_transition_sid(tsec->sid, dir_sid, inode_mode_to_security_class(mode), name):
// subject is the creating task context, parent is the parent directory label.
// Pure label derivation: inode_init_security computes the SID even when a
// separate may_create hook denies creation. Falls back to the tmpfs filesystem
// SID context only when the parent label is unavailable. No policy grant.
int security_inode_initial_label(const char *subject, const char *parent, const char *name,
                                 unsigned mode, char *label, size_t capacity) {
    if (!label || !capacity || !subject || !*subject || !enter())
        return -22;
    sepol_security_id_t src, dir, created;
    sepol_security_class_t cls;
    char *context = NULL;
    size_t len = 0;
    int rc = -13;
    if (prepare() || sepol_string_to_security_class(inode_mode_class(mode), &cls) ||
        sepol_context_to_sid(subject, strlen(subject), &src))
        goto done;
    if (parent && *parent) {
        if (sepol_context_to_sid(parent, strlen(parent), &dir) ||
            sepol_transition_sid(src, dir, cls, &created))
            goto done;
        if (name && *name && !strchr(name, '/') && strcmp(name, ".") && strcmp(name, "..") &&
            filename_transition(src, dir, cls, name, &created))
            goto done;
    } else if (!filesystem_sid("tmpfs", &dir)) {
        goto done;
    } else {
        // Parent label unknown: fall back to the tmpfs filesystem default SID.
        created = dir;
    }
    if (sepol_sid_to_context(created, &context, &len))
        goto done;
    if (strlen(context) + 1 > capacity) {
        rc = -34;
        goto done;
    }
    memcpy(label, context, strlen(context) + 1);
    rc = 0;
done:
    free(context);
    mtx_unlock(&mutex);
    return rc;
}

int security_socket_initial_label(const char *subject, const char *parent, const char *name,
                                  char *label, size_t capacity) {
    return security_inode_initial_label(subject, parent, name, 0140000u, label, capacity);
}

// Linux selinux_inode_setxattr on an inode whose object class comes from mode.
int security_inode_relabel_fs(const char *subject, const char *old, const char *target,
                              int need_fowner, const char *filesystem_type, unsigned mode) {
    const char *cls = inode_mode_class(mode);
    const char *fst = (filesystem_type && *filesystem_type) ? filesystem_type : "tmpfs";
    if (old && *old)
        return inode_relabel_rc(subject, old, target, need_fowner, fst, cls);
    if (!subject || !*subject || !enter())
        return -13;
    sepol_security_id_t sid = 0;
    unsigned behavior = 0;
    char *initial = NULL;
    size_t len = 0;
    int ok = !prepare() && !sepol_fs_use(fst, &behavior, &sid) &&
             filesystem_sblabel_mnt(behavior, fst) &&
             !sepol_sid_to_context(sid, &initial, &len);
    mtx_unlock(&mutex);
    if (!ok) {
        free(initial);
        int rc2 = -13;
        if (enter()) {
            unsigned b = 0;
            sepol_security_id_t fsid = 0;
            if (!prepare() &&
                (sepol_fs_use(fst, &b, &fsid) || !filesystem_sblabel_mnt(b, fst)))
                rc2 = -EOPNOTSUPP;
            mtx_unlock(&mutex);
        }
        return rc2;
    }
    int rc = inode_relabel_rc(subject, initial, target, need_fowner, fst, cls);
    free(initial);
    return rc;
}

// Set security.selinux on a sock_file inode living on filesystem_type (ext4 on
// /data storage trees, tmpfs elsewhere). Passes filesystem_type through for
// sbsec->sid (fs_use) associate checks instead of collapsing to tmpfs.
int security_socket_relabel_fs(const char *subject, const char *old, const char *target,
                               int need_fowner, const char *filesystem_type) {
    const char *fst = (filesystem_type && *filesystem_type) ? filesystem_type : "tmpfs";
    if (old && *old)
        return inode_relabel_rc(subject, old, target, need_fowner, fst, "sock_file");
    if (!enter())
        return -13;
    sepol_security_id_t sid = 0;
    unsigned behavior = 0;
    char *initial = NULL;
    size_t len = 0;
    int ok = !prepare() && !sepol_fs_use(fst, &behavior, &sid) &&
             filesystem_sblabel_mnt(behavior, fst) &&
             !sepol_sid_to_context(sid, &initial, &len);
    mtx_unlock(&mutex);
    int rc = ok ? inode_relabel_rc(subject, initial, target, need_fowner, fst, "sock_file") : -13;
    free(initial);
    return rc;
}

// Fallback for callers without an explicit socket filesystem label context.
int security_socket_relabel(const char *subject, const char *old, const char *target,
                            int need_fowner) {
    return security_socket_relabel_fs(subject, old, target, need_fowner, "tmpfs") == 0;
}

int security_workspace_relabel(const char *subject, const char *old, const char *target,
                               int need_fowner) {
    return inode_relabel(subject, old, target, need_fowner, "tmpfs", "dir");
}

int security_workspace_file_relabel(const char *subject, const char *old, const char *target,
                                    int need_fowner) {
    return inode_relabel(subject, old, target, need_fowner, "tmpfs", "file");
}

int security_ext4_relabel(const char *subject, const char *old, const char *target,
                          int need_fowner) {
    return inode_relabel(subject, old, target, need_fowner, "ext4", "dir");
}

int security_ext4_file_relabel(const char *subject, const char *old, const char *target,
                               int need_fowner) {
    return inode_relabel(subject, old, target, need_fowner, "ext4", "file");
}

int security_dir_relabel(const char *subject, const char *old, const char *target) {
    if (!subject || !*subject || !old || !*old || !target || !*target || !enter())
        return 0;
    sepol_security_id_t src, from, to;
    sepol_security_class_t cls;
    int allowed = !prepare() &&
           !sepol_string_to_security_class("dir", &cls) &&
           !sepol_context_to_sid(subject, strlen(subject), &src) &&
           !sepol_context_to_sid(old, strlen(old), &from) &&
           !sepol_context_to_sid(target, strlen(target), &to) &&
           policy_allows(src, from, cls, "relabelfrom") && policy_allows(src, to, cls, "relabelto");
    mtx_unlock(&mutex);
    return allowed;
}

#define FC_MAX_SPECS 8192
struct fc_spec {
    regex_t *re;
    char *rx;
    char *ctx;
    size_t prefix_len;
    int invalid;
};
static struct fc_spec fc_specs[FC_MAX_SPECS];
static size_t fc_count;
static int fc_loaded;
// One owned, tokenized copy per input. Both files and the policy are
// immutable for the life of this runner. Only candidate rules need a
// compiled ERE. The policy mutex serializes initial load and first use.
static char *fc_text[2];
static unsigned fc_compiled;

static void fc_load_file(unsigned slot, const char *path) {
    const struct file *f = lookup(path);
    if (!f || !f->data || !f->size)
        return;
    char *text = malloc(f->size + 1);
    if (!text)
        return;
    memcpy(text, f->data, f->size);
    text[f->size] = 0;
    char *p = text;
    while (*p && fc_count < FC_MAX_SPECS) {
        char *nl = strchr(p, '\n');
        if (nl)
            *nl = 0;
        while (*p == ' ' || *p == '\t' || *p == '\r')
            p++;
        if (*p && *p != '#') {
            char *tok[3] = {0};
            unsigned ntok = 0;
            char *cur = p;
            while (*cur && ntok < 3) {
                while (*cur == ' ' || *cur == '\t' || *cur == '\r')
                    cur++;
                if (!*cur)
                    break;
                size_t len = strcspn(cur, " \t\r");
                tok[ntok++] = cur;
                cur += len;
                if (*cur) {
                    *cur = 0;
                    cur++;
                }
            }
            if (ntok >= 2) {
                char *rx = tok[0];
                size_t plen = strcspn(rx, "\\.^$*+?[]{}|()");
                // Alternation can change the entire prefix. A quantifier
                // may also make the last literal optional.
                if (strchr(rx, '|'))
                    plen = 0;
                else if (plen && (rx[plen] == '*' || rx[plen] == '?' || rx[plen] == '{'))
                    --plen;
                fc_specs[fc_count++] = (struct fc_spec){
                    .rx = rx, .ctx = ntok >= 3 ? tok[2] : tok[1], .prefix_len = plen,
                };
            }
        }
        if (!nl)
            break;
        p = nl + 1;
    }
    fc_text[slot] = text;
}

static int fc_match(struct fc_spec *s, const char *path) {
    if (s->invalid || strncmp(path, s->rx, s->prefix_len))
        return 0;
    if (!s->rx[s->prefix_len])
        return !path[s->prefix_len];
    if (!s->re) {
        size_t n = strlen(s->rx) + 5;
        char *pat = malloc(n);
        regex_t *re = malloc(sizeof *re);
        if (!pat || !re) {
            free(pat);
            free(re);
            return -ENOMEM;
        }
        snprintf(pat, n, "^(%s)$", s->rx);
        int rc = regcomp(re, pat, REG_EXTENDED | REG_NOSUB);
        free(pat);
        if (rc) {
            free(re);
            if (rc == REG_ESPACE)
                return -ENOMEM;
            s->invalid = 1;
            return 0;
        }
        s->re = re;
        ++fc_compiled;
    }
    int rc = regexec(s->re, path, 0, NULL, 0);
    return rc == REG_ESPACE ? -ENOMEM : rc == 0;
}

// Reverse (inputno, lineno) order: vendor file_contexts lines after system
// lines are visited first; within a file later lines precede earlier ones.
// Caller holds mutex after enter(). Output unchanged on error.
static int file_context_label_locked(const char *path, char *label, size_t capacity) {
    if (!path || path[0] != '/' || !label || !capacity)
        return -22;
#ifdef FL_POLICY_TIMING
    zx_time_t start = !fc_loaded ? zx_clock_get_monotonic() : 0;
#endif
    if (!fc_loaded) {
        fc_load_file(0, "/system/etc/selinux/targeted/contexts/file_contexts");
        fc_load_file(1, "/vendor/etc/selinux/targeted/contexts/file_contexts");
        fc_loaded = 1;
    }
    int rc = -2;
    for (size_t i = fc_count; i-- > 0;) {
        struct fc_spec *s = &fc_specs[i];
        int match = fc_match(s, path);
        if (match < 0)
            return match;
        if (!match)
            continue;
        if (!strcmp(s->ctx, "<<none>>"))
            break;
        size_t bytes = strlen(s->ctx) + 1;
        if (bytes > capacity)
            rc = -34;
        else {
            memcpy(label, s->ctx, bytes);
            rc = 0;
        }
        break;
    }
#ifdef FL_POLICY_TIMING
    if (start && exe_path && !strcmp(exe_path, "/system/bin/appspawn")) {
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        TRACE("FL_SPAWN_FC pid=%u start_ms=%ld elapsed_us=%ld rules=%zu compiled=%u rc=%d\n",
              pid, (long)(start / 1000000), (long)((zx_clock_get_monotonic() - start) / 1000),
              fc_count, fc_compiled, rc);
    }
#endif
    return rc;
}

int security_file_context_label(const char *path, char *label, size_t capacity) {
    if (!path || path[0] != '/' || !label || !capacity)
        return -22;
    if (!enter())
        return -5;
    int rc = file_context_label_locked(path, label, capacity);
    mtx_unlock(&mutex);
    return rc;
}

static int relabel_perms_locked(sepol_security_id_t src, sepol_security_id_t from,
                                sepol_security_id_t to, sepol_security_class_t cls) {
    if (!policy_allows(src, from, cls, "relabelfrom") ||
        !policy_allows(src, to, cls, "relabelto"))
        return 0;
    char *reason = NULL;
    int ok = !sepol_validate_transition_reason_buffer(from, to, src, cls, &reason, 0);
    free(reason);
    return ok;
}

// Initial label for a newly created inode (and fallback for unlabeled inodes on
// labeled filesystems such as ext4). Mode must carry S_IFMT bits for Linux object
// class selection. Creator type_transition / filename transition is accepted
// when permission-checked; otherwise plain parent inheritance. A specific
// file_contexts child label replaces pure inheritance only when the creator
// cannot relabel base->fc and either is init (whose restorecon is file_contexts
// driven, so prelabeling fc makes restorecon a same-label no-op) or lacks
// relabelfrom on base anyway. Installer domains that can relabel from base keep
// base so their later lifecycle relabel (e.g. to appdat) still succeeds.
// Relabel MAC checks themselves stay unchanged.
int security_inode_create_label(const char *subject, const char *parent,
                                const char *path, const char *name, unsigned mode,
                                const char *filesystem_type,
                                char *label, size_t capacity) {
    if (!label || !capacity || !subject || !*subject || !enter())
        return -22;
    sepol_security_id_t src, dir, created;
    sepol_security_class_t cls, dir_cls;
    char *context = NULL, *fc = NULL, *parent_fc = NULL;
    size_t len = 0;
    int rc = -13;
    if (prepare() || sepol_string_to_security_class(inode_mode_class(mode), &cls) ||
        sepol_string_to_security_class("dir", &dir_cls) ||
        sepol_context_to_sid(subject, strlen(subject), &src))
        goto done;
    int have_parent = parent && *parent;
    if (have_parent) {
        if (sepol_context_to_sid(parent, strlen(parent), &dir))
            goto done;
    } else {
        const char *fst = filesystem_type && *filesystem_type ? filesystem_type : "tmpfs";
        if (!filesystem_sid(fst, &dir))
            goto done;
    }
    if (sepol_transition_sid(src, dir, cls, &created))
        goto done;
    if (have_parent && name && *name && !strchr(name, '/') &&
        strcmp(name, ".") && strcmp(name, "..") &&
        filename_transition(src, dir, cls, name, &created))
        goto done;

    if (!have_parent || !policy_allows(src, dir, dir_cls, "search") ||
        !policy_allows(src, dir, dir_cls, "add_name") ||
        !policy_allows(src, created, cls, "create")) {
        created = dir;
        if (!have_parent)
            goto emit_created;
    }

    if (created != dir)
        goto emit_created;

    // /data/app always uses runtime inheritance below. Do not force
    // a cold contexts lookup whose result would be discarded.
    if (path && path[0] == '/' && strncmp(path, "/data/app/", 10) && strlen(path) < 512) {
        fc = malloc(256);
        if (fc && !file_context_label_locked(path, fc, 256)) {
            char parent_path[512];
            int parent_fc_ok = 0;
            strcpy(parent_path, path);
            char *slash = strrchr(parent_path, '/');
            if (slash) {
                if (slash == parent_path)
                    parent_path[1] = 0;
                else
                    *slash = 0;
                parent_fc = malloc(256);
                if (parent_fc && !file_context_label_locked(parent_path, parent_fc, 256))
                    parent_fc_ok = 1;
            }
            sepol_security_id_t fc_sid;
            // /data/app is the runtime installer lifecycle tree: kernel
            // inheritance keeps children on data_app_el*_file so installs can
            // relabel them to appdat/*_hap_data_file (ROM policy grants nobody
            // relabelfrom on *_database_file). Never prelabel /data/app with fc.
            if ((!parent_fc_ok || strcmp(fc, parent_fc) != 0) &&
                !sepol_context_to_sid(fc, strlen(fc), &fc_sid) && fc_sid != dir &&
                !relabel_perms_locked(src, dir, fc_sid, cls) &&
                (!strcmp(subject, "u:r:init:s0") || !policy_allows(src, dir, cls, "relabelfrom"))) {
                size_t bytes = strlen(fc) + 1;
                if (bytes > capacity) {
                    rc = -34;
                    goto done;
                }
                memcpy(label, fc, bytes);
                rc = 0;
                goto done;
            }
        }
    }

emit_created:
    if (sepol_sid_to_context(created, &context, &len))
        goto done;
    size_t bytes = strlen(context) + 1;
    if (bytes > capacity) {
        rc = -34;
        goto done;
    }
    memcpy(label, context, bytes);
    rc = 0;
done:
    free(context);
    free(fc);
    free(parent_fc);
    mtx_unlock(&mutex);
    return rc;
}

// OpenHarmony code_sign_avc_has_perm uses the task SID for both sides.
// Resolve names in the loaded policy, not kernel numeric class constants.
int security_code_sign_chain(const char *subject, int remove) {
    if (!subject || !*subject || (remove != 0 && remove != 1) || !enter())
        return 0;
    sepol_security_id_t sid;
    sepol_security_class_t cls;
    sepol_access_vector_t perm;
    struct sepol_av_decision av;
    int allowed = !prepare() &&
        !sepol_context_to_sid(subject, strlen(subject), &sid) &&
        !sepol_string_to_security_class("code_sign", &cls) &&
        !sepol_string_to_av_perm(cls, remove ? "remove_cert_chain" : "add_cert_chain", &perm) &&
        perm && !sepol_compute_av(sid, sid, cls, perm, &av) && (av.allowed & perm) == perm;
    mtx_unlock(&mutex);
    return allowed;
}

// PID 1 requests its process context through procfs after loading policy.
// Resolve the initial kernel SID and require both process permissions.
int security_initial_transition(const char *target) {
    if (!target || !*target || !enter())
        return -22;
    sepol_security_id_t src = SECINITSID_KERNEL, next;
    sepol_security_class_t cls;
    int rc = -13;
    if (accepted && !prepare() && !sepol_string_to_security_class("process", &cls) &&
        !sepol_context_to_sid(target, strlen(target), &next)) {
        int attr = policy_allows(src, src, cls, "setcurrent");
        int change = policy_allows(src, next, cls, "dyntransition");
        TRACE("FL_INIT_CONTEXT setcurrent=%d dyntransition=%d\n", attr, change);
        if (attr && change && src != next)
            rc = 0;
    }
    mtx_unlock(&mutex);
    return rc;
}

// The forked chipset worker still runs the init ELF. It uses setcon,
// not an exec transition. Evaluate the same immutable vendor policy locally.
static int dynamic_transition(const char *source, const char *target, int app) {
    if (!enter())
        return -13;
    sepol_security_id_t src, next;
    sepol_security_class_t cls;
    int rc = -13;
    if (!prepare() && !sepol_string_to_security_class("process", &cls) &&
        !sepol_context_to_sid(source, strlen(source), &src) &&
        !sepol_context_to_sid(target, strlen(target), &next)) {
        int attr = policy_allows(src, src, cls, "setcurrent");
        int change = policy_allows(src, next, cls, "dyntransition");
        if (app)
            TRACE("FL_APP_CONTEXT setcurrent=%d dyntransition=%d\n", attr, change);
        else
            TRACE("FL_SUBINIT_CONTEXT setcurrent=%d dyntransition=%d\n", attr, change);
        if (attr && change && src != next)
            rc = 0;
    }
    mtx_unlock(&mutex);
    return rc;
}

int security_subinit_transition(const char *source, const char *target) {
    if (!source || !target || strcmp(source, "u:r:init:s0") || strcmp(target, "u:r:chipset_init:s0"))
        return -13;
    return dynamic_transition(source, target, 0);
}

int security_app_transition(const char *source, const char *target) {
    if (!source || !target || (strcmp(source, "u:r:appspawn:s0") && strcmp(source, "u:r:nwebspawn:s0")))
        return -13;
    return dynamic_transition(source, target, 1);
}
