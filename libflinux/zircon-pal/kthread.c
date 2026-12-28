// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/thread.h>
#include <liblinux/terminal.h>
#include <pthread.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdatomic.h>
#include <zircon/process.h>
#include <zircon/syscalls/profile.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>

// TIDs are private to the kernel supervisor. A recycled slot must never
// let an old task join or rename a different Zircon thread.
enum { FIRST_TID = 0x20000, SLOTS = 256 };
struct worker {
    pthread_t thread;
    liblinux_pal_thread_handle_t id;
    void *(*fn)(void *);
    void *arg;
    struct task_struct *task;
    _Atomic unsigned long affinity;
    atomic_uint level;
    int nice, boost, vip;
    int ready, released, joining;
};
static struct worker workers[SLOTS];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static _Thread_local struct worker *self;

// Huawei kernel/sched/qos.c tracks one donation per lock owner. Keep the
// chain in the supervisor, keyed by the Zircon KOID, never a recycled TID.
struct waiter {
    unsigned long long koid;
    unsigned base, thread;
    struct waiter *donor, *next;
};
static _Thread_local struct waiter current_waiter;
static struct waiter *waiters;
static pthread_mutex_t qos_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_key_t qos_key;
static pthread_once_t qos_once = PTHREAD_ONCE_INIT;

static void forget_waiter(void *arg) {
    struct waiter *gone = arg;
    pthread_mutex_lock(&qos_lock);
    struct waiter **p = &waiters;
    while (*p) {
        if (*p == gone) {
            *p = gone->next;
            continue;
        }
        if ((*p)->donor == gone)
            (*p)->donor = NULL;
        p = &(*p)->next;
    }
    pthread_mutex_unlock(&qos_lock);
}
static void init_qos(void) {
    if (pthread_key_create(&qos_key, forget_waiter))
        __builtin_trap();
}
unsigned long long liblinux_pal_thread_sched_cref(void) {
    struct waiter *w = &current_waiter;
    if (w->koid)
        return w->koid;
    zx_info_handle_basic_t info;
    if (zx_object_get_info(zx_thread_self(), ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
        return 0;
    pthread_once(&qos_once, init_qos);
    if (pthread_setspecific(qos_key, w))
        return 0;
    pthread_mutex_lock(&qos_lock);
    w->koid = info.koid;
    w->thread = zx_thread_self();
    w->next = waiters;
    waiters = w;
    pthread_mutex_unlock(&qos_lock);
    return info.koid;
}

// Only a supervisor can supply a handle. Match both handle and KOID to
// a live PAL waiter before mutating a thread on behalf of its sibling.
int fl_lock_qos_apply(unsigned long long cref, unsigned thread, unsigned profile, unsigned level) {
    if (!thread || !cref || !profile || level > 7)
        return -22;
    int rc = -3;
    pthread_mutex_lock(&qos_lock);
    for (struct waiter *w = waiters; w; w = w->next) {
        if (w->koid != cref || w->thread != thread)
            continue;
        zx_status_t status = zx_object_set_profile(thread, profile, 0);
        if (!status)
            w->base = level;
        rc = !status ? 0 : status == ZX_ERR_ACCESS_DENIED ? -13 :
             status == ZX_ERR_BAD_HANDLE || status == ZX_ERR_BAD_STATE ? -3 : -5;
        break;
    }
    pthread_mutex_unlock(&qos_lock);
    return rc;
}
int fl_lock_qos_set(unsigned level) {
    if (level > 9)
        return -22;
    if (!liblinux_pal_thread_sched_cref())
        return -3;
    pthread_mutex_lock(&qos_lock);
    current_waiter.base = level;
    pthread_mutex_unlock(&qos_lock);
    return 0;
}

unsigned liblinux_pal_thread_get_qos(void) {
    unsigned level = 0;
    pthread_mutex_lock(&qos_lock);
    for (struct waiter *w = &current_waiter; w; w = w->donor)
        if (w->base > level)
            level = w->base;
    pthread_mutex_unlock(&qos_lock);
    return level;
}

int liblinux_pal_thread_sched_trans(unsigned long long src, unsigned long long dst, bool restore) {
    if (!src || !dst || restore != (src == dst))
        return -22;
    pthread_mutex_lock(&qos_lock);
    struct waiter *from = NULL, *to = NULL;
    for (struct waiter *w = waiters; w; w = w->next) {
        if (w->koid == src)
            from = w;
        if (w->koid == dst)
            to = w;
    }
    int rc = -3;
    if (from && to) {
        if (restore) {
            to->donor = NULL;
            rc = 0;
        } else if (to->donor) {
            rc = -16;
        } else {
            rc = -35;
            struct waiter *w = from;
            while (w && w != to)
                w = w->donor;
            if (!w) {
                to->donor = from;
                rc = 0;
            }
        }
    }
    pthread_mutex_unlock(&qos_lock);
    return rc;
}

int liblinux_pal_is_thread_ctx(void) { return self != NULL; }

static struct worker *lookup(const liblinux_pal_thread_handle_t *h) {
    if (!h || h->tid < FIRST_TID || h->tid >= FIRST_TID + SLOTS)
        return NULL;
    struct worker *w = workers + (h->tid - FIRST_TID);
    return w->id.tcb_cref && w->id.tcb_cref == h->tcb_cref && w->id.handle == h->handle ? w : NULL;
}

int fl_kthread_setname(const liblinux_pal_thread_handle_t *h, const char *name, unsigned long n) {
    pthread_mutex_lock(&lock);
    struct worker *w = lookup(h);
    int rc = w ? (zx_object_set_property(w->id.handle, ZX_PROP_NAME, name, n) ? -5 : 0) : -3;
    pthread_mutex_unlock(&lock);
    return rc;
}

static void *enter(void *data) {
    struct worker *w = data;
    self = w;
    zx_handle_t handle = ZX_HANDLE_INVALID;
    unsigned long long cref = liblinux_pal_thread_sched_cref();
    pthread_mutex_lock(&lock);
    if (!cref || zx_handle_duplicate(zx_thread_self(), ZX_RIGHT_SAME_RIGHTS, &handle)) {
        w->ready = -1;
        pthread_cond_broadcast(&changed);
        pthread_mutex_unlock(&lock);
        return NULL;
    }
    w->id.handle = handle;
    w->id.tcb_cref = cref;
    w->ready = 1;
    pthread_cond_broadcast(&changed);
    while (!w->released)
        pthread_cond_wait(&changed, &lock);
    pthread_mutex_unlock(&lock);
    // kernel_thread_helper reads raw_get_current before setting up
    // its own preemption state and the TCB binding in fork.c.
    liblinux_pal_thread_set_my_data(w->task);
    return w->fn(w->arg);
}

int liblinux_pal_thread_create_task_init(void *(*fn)(void *), void *arg,
        liblinux_pal_thread_handle_t *h, struct task_struct *task,
        void (*init)(struct task_struct *, liblinux_pal_thread_handle_t *)) {
    if (!fn || !task || !h || !init)
        return -22;
    pthread_mutex_lock(&lock);
    unsigned i = 0;
    while (i < SLOTS && workers[i].fn)
        ++i;
    if (i == SLOTS) {
        pthread_mutex_unlock(&lock);
        return -11;
    }
    struct worker *w = &workers[i];
    *w = (struct worker){.fn = fn, .arg = arg, .task = task, .id.tid = FIRST_TID + (int)i, .affinity = ~0UL};
    int rc = pthread_create(&w->thread, NULL, enter, w);
    if (rc) {
        w->fn = NULL;
        pthread_mutex_unlock(&lock);
        return -rc;
    }
    while (!w->ready)
        pthread_cond_wait(&changed, &lock);
    if (w->ready < 0) {
        pthread_join(w->thread, NULL);
        w->fn = NULL;
        pthread_mutex_unlock(&lock);
        return -5;
    }
    *h = w->id;
    pthread_mutex_unlock(&lock);
    init(task, h);
    // The child may immediately free both arg and h after this point.
    pthread_mutex_lock(&lock);
    w->released = 1;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&lock);
    return 0;
}

_Noreturn void liblinux_pal_thread_exit_ex(void *code) { pthread_exit(code); }

int liblinux_pal_thread_join_ex(const liblinux_pal_thread_handle_t *h, void **code) {
    if (!h || !code)
        return -22;
    pthread_mutex_lock(&lock);
    struct worker *w = lookup(h);
    if (!w || w == self || w->joining || !w->released) {
        pthread_mutex_unlock(&lock);
        return !w ? -3 : w == self ? -35 : -16;
    }
    w->joining = 1;
    pthread_mutex_unlock(&lock);
    int rc = pthread_join(w->thread, code);
    pthread_mutex_lock(&lock);
    if (!rc) {
        zx_handle_close(w->id.handle);
        *w = (struct worker){0};
    } else {
        w->joining = 0;
    }
    pthread_mutex_unlock(&lock);
    return -rc;
}

// The guest mask governs Linux logical CPU selection, independent of
// Zircon's scheduling of the underlying physical worker.
static _Thread_local unsigned long local_mask = ~0UL;
// One guest process per supervisor. Guest IDs never overlap worker TIDs.
// Publish before thrd_create so a parent may select the child immediately.
static _Atomic unsigned long guest_masks[FL_THREAD_SLOTS];
static _Atomic unsigned guest_leader;
void fl_guest_affinity_seed(unsigned tid, unsigned long mask) {
    if (tid && tid < FL_PID_LIMIT && mask)
        guest_leader = tid;
    unsigned slot = fl_thread_slot(tid, guest_leader);
    if (slot)
        atomic_store(&guest_masks[slot], mask);
}
static unsigned guest_tid(void) {
    return !self && liblinux_pal_tcb_task_struct_get() ? (unsigned)zircon_linux_tid() : 0;
}
unsigned long fl_guest_affinity_current(void) {
    unsigned tid = guest_tid();
    unsigned long mask = atomic_load(&guest_masks[fl_thread_slot(tid, guest_leader)]);
    return mask ? mask : local_mask;
}
void liblinux_pal_thread_set_slv(const liblinux_pal_thread_handle_t *id, unsigned level) {
    if (level > 2)
        return;
    pthread_mutex_lock(&lock);
    struct worker *w = lookup(id);
    if (w)
        atomic_store(&w->level, level);
    pthread_mutex_unlock(&lock);
}

static int affinity(const liblinux_pal_thread_handle_t *id, int tid, unsigned long *get,
                    unsigned long set) {
    unsigned guest = !id && !self ? (tid ? (unsigned)tid : guest_tid()) : 0;
    unsigned slot = fl_thread_slot(guest, guest_leader);
    if (slot) {
        unsigned long prior = atomic_load(&guest_masks[slot]);
        if (prior) {
            unsigned long online;
            int rc = fl_online_mask(&online);
            if (rc)
                return rc;
            if (get) {
                *get = prior & online;
                return *get ? 0 : -11;
            }
            if (!(set & online))
                return -22;
            atomic_store(&guest_masks[slot], set & online);
            return 0;
        }
    }
    int local = !id && (!tid || (self && self->id.tid == tid) ||
                        (!self && liblinux_pal_tcb_task_struct_get() && zircon_linux_tid() == tid));
    struct worker *w = self;
    if (!local) {
        pthread_mutex_lock(&lock);
        w = id ? lookup(id) :
            (tid >= FIRST_TID && tid < FIRST_TID + SLOTS ? &workers[tid - FIRST_TID] : NULL);
        if (!w || w->ready != 1) {
            pthread_mutex_unlock(&lock);
            return -3;
        }
    }
    unsigned long allowed = 0;
    int rc = fl_worker_mask(&allowed, w ? atomic_load(&w->level) : 0);
    if (get) {
        *get = rc ? 0 : (w ? atomic_load(&w->affinity) : local_mask) & allowed;
        if (!rc && !*get)
            rc = -11;
    } else if (!rc) {
        if (!(set & allowed))
            rc = -22;
        else if (w)
            atomic_store(&w->affinity, set & allowed);
        else
            local_mask = set & allowed;
    }
    if (!local)
        pthread_mutex_unlock(&lock);
    return rc;
}

int liblinux_pal_thread_setaffinity(const liblinux_pal_thread_handle_t *h, unsigned long mask) {
    return affinity(h, 0, NULL, mask);
}
int liblinux_pal_thread_getaffinity(const liblinux_pal_thread_handle_t *h, unsigned long *mask) {
    return mask ? affinity(h, 0, mask, 0) : -22;
}
int liblinux_pal_sched_setaffinity(int tid, unsigned long mask) {
    return affinity(NULL, tid, NULL, mask);
}
int liblinux_pal_sched_getaffinity(int tid, unsigned long *mask) {
    return mask ? affinity(NULL, tid, mask, 0) : -22;
}

// samples/ldk/freezer.c checks the process flag before entering the PAL.
// A worker parks only at a cooperative checkpoint, never under its creator's
// lock. Do not use this count to infer suspend readiness of guest processes.
static pthread_mutex_t freezer_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t thaw = PTHREAD_COND_INITIALIZER;
static _Atomic bool freeze_requested;
static _Thread_local bool freezable, skip_freeze;
static unsigned parked;

void fl_freezer_request(bool active) {
    pthread_mutex_lock(&freezer_lock);
    atomic_store(&freeze_requested, active);
    if (!active)
        pthread_cond_broadcast(&thaw);
    pthread_mutex_unlock(&freezer_lock);
}

unsigned fl_freezer_parked(void) {
    pthread_mutex_lock(&freezer_lock);
    unsigned n = parked;
    pthread_mutex_unlock(&freezer_lock);
    return n;
}

bool liblinux_pal_thread_freezing(void) {
    return freezable && !skip_freeze && atomic_load(&freeze_requested);
}

int liblinux_pal_thread_try_to_freeze(void) {
    if (!liblinux_pal_thread_freezing())
        return 0;
    pthread_mutex_lock(&freezer_lock);
    int waited = 0;
    if (atomic_load(&freeze_requested)) {
        ++parked;
        do {
            pthread_cond_wait(&thaw, &freezer_lock);
        } while (atomic_load(&freeze_requested));
        --parked;
        waited = 1;
    }
    pthread_mutex_unlock(&freezer_lock);
    return waited;
}

int liblinux_pal_thread_set_freezable(void) {
    if (!self)
        return -22;
    freezable = true;
    return liblinux_pal_thread_try_to_freeze();
}

void liblinux_pal_thread_freezer_count(bool count, bool forward) {
    // In linux/freezer.h forward is set for non-PF_KTHREAD callers.
    // Those activations belong to the guest process, outside the worker pool.
    if (forward || !self)
        return;
    skip_freeze = !count;
    if (count)
        (void)liblinux_pal_thread_try_to_freeze();
}

// io_schedule_finish clears only the outermost wait (token == 0).
static _Thread_local struct fl_io_wait io_wait;
static _Thread_local zx_time_t io_begin;

void liblinux_pal_set_iowait(void) {
    if (io_wait.pending)
        return;
    io_begin = zx_clock_get_monotonic();
    io_wait.caller = (unsigned long)__builtin_return_address(0);
    io_wait.pending = true;
}

struct fl_io_wait fl_io_wait_read(void) {
    struct fl_io_wait result = io_wait;
    if (result.pending)
        result.elapsed_ns += zx_clock_get_monotonic() - io_begin;
    return result;
}

void liblinux_pal_clr_iowait(void) {
    if (io_wait.pending) {
        io_wait = fl_io_wait_read();
        io_wait.pending = false;
        io_wait.caller = 0;
    }
}

// dmabuf_swap.h uses 0/1 on the current thread around resume. The board
// scheduler chooses the actual profiles, not a guest-supplied priority.
static _Thread_local zx_handle_t resume_profiles[2];
static _Thread_local unsigned resume_depth;
int fl_bind_resume_profiles(unsigned normal, unsigned resume) {
    if (resume_depth)
        return -16;
    if (normal || resume) {
        zx_info_handle_basic_t info;
        unsigned profiles[] = {normal, resume};
        for (unsigned i = 0; i < 2; i++)
            if (zx_object_get_info(profiles[i], ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL)
                || info.type != ZX_OBJ_TYPE_PROFILE)
                return -22;
    }
    resume_profiles[0] = normal;
    resume_profiles[1] = resume;
    return 0;
}

int liblinux_pal_thread_set_vip_prio_by_tid(int tid, int priority) {
    if (tid || (unsigned)priority > 1)
        return -22;
    if (!resume_profiles[priority])
        return -95;
    if (!priority && !resume_depth)
        return -22;
    if (priority && resume_depth == UINT32_MAX)
        return -75;
    if (resume_depth == (priority ? 0u : 1u) &&
        zx_object_set_profile(zx_thread_self(), resume_profiles[priority], 0))
        return -5;
    if (priority)
        resume_depth++;
    else
        resume_depth--;
    return 0;
}

// Relative priorities for liblinux workers only. A board supplies a profile
// resource during supervisor startup. Never accept guest Zircon handles.
static zx_handle_t nice_profiles[40];
// Borrow immutable normal profiles only after fl_worker_profiles_init.
// The owning launcher retains the originals and never delegates the resource.
unsigned fl_worker_normal_profile(unsigned bucket) {
    return bucket < 3 ? nice_profiles[30 - 5 * bucket] : 0;
}

static zx_handle_t sched_priority_profiles[FL_SCHED_PROFILES];
static zx_handle_t sched_profile_resource;
static const int sched_profile_levels[FL_SCHED_PROFILES] = {
    0, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 27, 28, 30, 31,
};

static unsigned sched_slot_for_priority(int priority) {
    unsigned best = 0;
    for (unsigned i = 1; i < FL_SCHED_PROFILES; ++i)
        if (abs(sched_profile_levels[i] - priority) < abs(sched_profile_levels[best] - priority))
            best = i;
    return best;
}

unsigned fl_sched_priority_profile(int priority) {
    if (priority < 0 || priority > 31)
        return 0;
    unsigned slot = sched_slot_for_priority(priority);
    if (sched_priority_profiles[slot])
        return sched_priority_profiles[slot];
    pthread_mutex_lock(&lock);
    if (!sched_priority_profiles[slot] && sched_profile_resource) {
        zx_profile_info_t p = {.flags = ZX_PROFILE_INFO_FLAG_PRIORITY,
                               .priority = sched_profile_levels[slot]};
        if (zx_profile_create(sched_profile_resource, 0, &p, &sched_priority_profiles[slot]))
            sched_priority_profiles[slot] = 0;
    }
    unsigned handle = sched_priority_profiles[slot];
    pthread_mutex_unlock(&lock);
    return handle;
}

unsigned fl_sched_profile_slot_handle(unsigned slot) {
    return slot < FL_SCHED_PROFILES ? sched_priority_profiles[slot] : 0;
}

void fl_sched_adopt_profile(unsigned slot, unsigned handle) {
    if (slot >= FL_SCHED_PROFILES || !handle)
        return;
    pthread_mutex_lock(&lock);
    if (sched_priority_profiles[slot]) {
        pthread_mutex_unlock(&lock);
        zx_handle_close(handle);
        return;
    }
    sched_priority_profiles[slot] = handle;
    pthread_mutex_unlock(&lock);
}

int fl_worker_profiles_init(unsigned resource) {
    pthread_mutex_lock(&lock);
    if (nice_profiles[0]) {
        pthread_mutex_unlock(&lock);
        return -16;
    }
    if (!sched_profile_resource)
        zx_handle_duplicate(resource, ZX_RIGHT_SAME_RIGHTS, &sched_profile_resource);
    for (unsigned i = 0; i < FL_SCHED_PROFILES; ++i) {
        zx_profile_info_t sp = {.flags = ZX_PROFILE_INFO_FLAG_PRIORITY,
                                .priority = sched_profile_levels[i]};
        if (zx_profile_create(resource, 0, &sp, &sched_priority_profiles[i]))
            sched_priority_profiles[i] = 0;
    }
    for (int i = 0; i < 40; ++i) {
        // Bound normal workers to LOW..HIGH, with nice 0 at DEFAULT.
        int nice = i - 20;
        int weight = nice < 0 ? (-nice * 8 + 10) / 20 : -(nice * 8 + 9) / 19;
        zx_profile_info_t p = {.flags = ZX_PROFILE_INFO_FLAG_PRIORITY,
                               .priority = ZX_PRIORITY_DEFAULT + weight};
        if (zx_profile_create(resource, 0, &p, &nice_profiles[i])) {
            while (i) {
                --i;
                zx_handle_close(nice_profiles[i]);
                nice_profiles[i] = 0;
            }
            pthread_mutex_unlock(&lock);
            return -13;
        }
    }
    pthread_mutex_unlock(&lock);
    return 0;
}
static int update_priority(struct worker *w, int nice, int boost, int vip) {
    if (!w || w->ready != 1 || !w->id.handle)
        return -3;
    // The vendor network worker uses hint 3. Cap its floor at the
    // nice -10 profile without changing the saved baseline.
    int effective = boost && nice > -10 ? -10 : nice;
    // native_gfp.c selects 1 (middle) or 10 (high) under pressure.
    // Keep both independent of the network boost and the caller's nice.
    if (vip && effective > (vip == 10 ? -20 : -10))
        effective = vip == 10 ? -20 : -10;
    zx_handle_t profile = nice_profiles[effective + 20];
    if (!profile)
        return -95;
    if (zx_object_set_profile(w->id.handle, profile, 0))
        return -5;
    w->nice = nice;
    w->boost = boost;
    w->vip = vip;
    return 0;
}
static int apply_nice(struct worker *w, int nice) {
    return w ? update_priority(w, nice, w->boost, w->vip) : -3;
}
int liblinux_pal_thread_set_vip_prio(const liblinux_pal_thread_handle_t *id, int priority) {
    if (priority != 0 && priority != 1 && priority != 10)
        return -22;
    pthread_mutex_lock(&lock);
    struct worker *w = id ? lookup(id) : self;
    int rc = w ? update_priority(w, w->nice, w->boost, priority) : -3;
    pthread_mutex_unlock(&lock);
    return rc;
}
void liblinux_pal_thread_set_task_boost(const liblinux_pal_thread_handle_t *id, int boost) {
    if (boost != 0 && boost != 3)
        return;
    pthread_mutex_lock(&lock);
    struct worker *w = lookup(id);
    if (w)
        (void)update_priority(w, w->nice, boost, w->vip);
    pthread_mutex_unlock(&lock);
}
int liblinux_pal_set_user_nice(int tid, int nice) {
    if (nice < -20 || nice > 19)
        return -22;
    pthread_mutex_lock(&lock);
    struct worker *w = tid == 0 ? self :
        (tid >= FIRST_TID && tid < FIRST_TID + SLOTS ? &workers[tid - FIRST_TID] : NULL);
    int rc = apply_nice(w, nice);
    pthread_mutex_unlock(&lock);
    return rc;
}
int liblinux_pal_thread_setscheduler(const liblinux_pal_thread_handle_t *id,
                                    int priority, int policy) {
    if (policy == 1 || policy == 2)
        return priority >= 1 && priority <= 99 ? -95 : -22;
    if (policy == 3 || policy == 5)
        return -95;
    if (policy != 0 || priority)
        return -22;
    pthread_mutex_lock(&lock);
    int rc = apply_nice(lookup(id), 0);
    pthread_mutex_unlock(&lock);
    return rc;
}

// Called by sched_show_task in preemptible context. Snapshot scheduler
// metadata while the worker handle is owned, then log outside the lock.
void liblinux_pal_thread_dump(int tid) {
    zx_info_thread_t info;
    zx_info_task_runtime_t runtime;
    char name[ZX_MAX_NAME_LEN] = {0}, line[192];
    pthread_mutex_lock(&lock);
    struct worker *w = tid >= FIRST_TID && tid < FIRST_TID + SLOTS ?
        &workers[tid - FIRST_TID] : NULL;
    zx_handle_t h = !tid ? zx_thread_self() : w && w->ready == 1 ? w->id.handle : 0;
    if (!h && !self && liblinux_pal_tcb_task_struct_get() && tid == zircon_linux_tid())
        h = zx_thread_self();
    int ok = h && !zx_object_get_info(h, ZX_INFO_THREAD, &info, sizeof info, NULL, NULL) &&
             !zx_object_get_info(h, ZX_INFO_TASK_RUNTIME, &runtime, sizeof runtime, NULL, NULL) &&
             !zx_object_get_property(h, ZX_PROP_NAME, name, sizeof name);
    pthread_mutex_unlock(&lock);
    int n;
    if (ok)
        n = snprintf(line, sizeof line, "FL_THREAD_DUMP tid=%d name=%.31s state=%u cpu_ns=%ld queue_ns=%ld\n",
                     tid, name, info.state, (long)runtime.cpu_time, (long)runtime.queue_time);
    else
        n = snprintf(line, sizeof line, "FL_THREAD_DUMP tid=%d unavailable\n", tid);
    if (n > 0 && n < (int)sizeof line)
        zx_debug_write(line, n);
}
