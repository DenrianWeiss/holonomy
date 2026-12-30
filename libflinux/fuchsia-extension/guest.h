#pragma once
// Huawei 6.6 include/uapi/linux/fs.h INR_OPEN_CUR and INR_OPEN_MAX.
enum { FL_NOFILE_INITIAL = 1024, FL_NOFILE_MAX = 32768 };
int fd_table_init(void);
int guest_workspace_attach(void);
#include <stddef.h>
#include <stdint.h>
struct file {
    const char *path;
    const unsigned char *data;
    size_t size;
    unsigned mode;
};
enum guest_mount_kind { GM_BIND = 0, GM_TMPFS = 1, GM_CGROUP = 2, GM_EXT4 = 3, GM_SHAREFS = 4 };
extern const struct file *files;
extern size_t file_count;
int map_guest_files(void);
int guest_graphics_profile(void);
void fl_appmgr_probe(unsigned tid, int launch) __attribute__((weak));
int seed_graphics_gl(void);
const struct file *by_fd(long fd);
unsigned guest_open_flags(unsigned flags);
unsigned guest_export_flags(unsigned flags);
int guest_path_fd(long fd);
int guest_memfd(long fd);
#ifdef FL_NVE
int guest_oem_node(const struct file *);
int guest_oem_map(long fd, unsigned prot, unsigned type, uint64_t off, uint64_t size, uint32_t *view);
#endif
struct guest_pidfd_ref { int target; unsigned generation; };
// Internal to the supervisor, called under the guest gate.
int guest_pidfd_install(struct guest_pidfd_ref ref, uint32_t process, unsigned flags);
int guest_pidfd_get(int fd, struct guest_pidfd_ref *ref, unsigned *flags);
int memfd_map_begin(long fd, unsigned prot, unsigned type, uint64_t offset,
                    uint64_t size, uint32_t *view);
void memfd_map_end(long fd);
#ifdef FL_CORE_IMAGES
int guest_qos_ioctl(unsigned command, uintptr_t arg);
#endif
// BlockAware is process-local. All calls below require the guest gate.
struct fl_ba;
struct fl_ba *guest_block_state(void);
int guest_block_monitor(int fd, uintptr_t cond_addr);
void guest_block_notify(void);
struct fl_dma *dma_by_fd(long fd);
int fb_descriptor(long fd);
const char *take_bms_topic(void);
long file_call(long nr, uint64_t *x);
int guest_bbox_stack(int tid, char *out, int size);
long vm_call(long nr, uint64_t *x);
// Caller holds the VM gate. name is borrowed until the next VM change.
// On a miss end is the next known interval or zero at the end of the table.
enum { CONFIGFS_DIR = 2, WS_METADATA, WS_IMPORT };
struct guest_vma_info {
    uintptr_t end;
    uint64_t offset;
    const char *name;
    int shared, file;
    uintptr_t start;
};
uint32_t guest_code_region(unsigned index);
int guest_jitfort_authorize(unsigned permission);
// A trusted board supplies the alternate thread address space and validator.
// Enter borrows non-executable staging handles until leave, mapping them only
// for the given slot. Failure must leave no mappings. Leave first revokes the
// thread view, then reports one dirty base (0 if unmodified). On error it
// must retain ownership so a failed close cannot silently reopen a window.
struct guest_jit_view {
    uintptr_t address;
    size_t size;
    uint32_t staging;
    const struct guest_jit_view *next;
};
struct guest_jit_windows {
    int (*enter)(unsigned slot, const struct guest_jit_view *views);
    int (*leave)(unsigned slot, uintptr_t *dirty);
    int (*verify)(uintptr_t address, uint32_t readonly_vmo, size_t bytes);
};
struct guest_jit_space {
    struct guest_jit_writer *writer;
    int (*authorize)(unsigned permission);
    const struct guest_jit_windows *windows;
};
long guest_jit_reserve(struct guest_jit_space *space, size_t size);
long guest_jitfort_reserve(size_t size);
int guest_jit_enter(struct guest_jit_space *space, unsigned slot);
int guest_jit_active(struct guest_jit_space *space, unsigned slot);
int guest_jit_leave(struct guest_jit_space *space, unsigned slot, int discard);
void guest_jit_release(struct guest_jit_space *space);
int guest_jit_mapped(void);
// Supervisor-only publication under the guest VM gate. Callbacks are trusted
// board policy, never pointers supplied by a guest. Both must return 0 for
// success or a negative Linux errno, and must not reenter the VM gate.
struct guest_jit_policy {
    int (*authorize)(void *ctx, unsigned permission);
    // A borrowed, readable, non-executable handle to the exact frozen image.
    int (*verify)(void *ctx, uint32_t readonly_vmo, size_t bytes);
    void *ctx;
};
struct guest_jit_image;
// The policy context must remain live until destroy or reset_vm. Each
// published address stays valid until then. Sizes and offsets are in bytes.
int guest_jit_create(struct guest_jit_image **out, size_t bytes,
                     const struct guest_jit_policy *policy);
int guest_jit_write(struct guest_jit_image *image, size_t offset, const void *src, size_t bytes);
int guest_jit_publish(struct guest_jit_image *image, uintptr_t *entry);
void guest_jit_destroy(struct guest_jit_image **image);
int guest_ro_seal(uintptr_t addr, size_t len);
int guest_ro_sealed(uintptr_t addr, size_t len);
int guest_ro_snapshot(uintptr_t, size_t, uint64_t, uint32_t *);
int guest_ro_restore(uintptr_t addr, size_t len);
uintptr_t guest_vma_image_base(uintptr_t pc);
int guest_vma_lookup(uintptr_t addr, struct guest_vma_info *out);
// Non-private futexes on MAP_SHARED mappings use the exact live backing VMO
// identity and byte offset.  Success returns an owned VMO handle.  Zero means
// the address is not a shareable mapping; a shared mapping without a verified
// handle is an explicit error, never a silent local-futex fallback.
struct guest_futex_word {
    uint32_t vmo;
    uint64_t koid, offset;
};
int guest_shared_futex_word(uintptr_t addr, struct guest_futex_word *out);
// Each function consumes word.vmo. The wait itself blocks only on a local event.
int guest_shared_futex_wait(struct guest_futex_word word, int value, uint32_t mask,
                            int64_t deadline, void (*boundary)(int));
int guest_shared_futex_wake(struct guest_futex_word word, uint32_t count, uint32_t mask);
int guest_shared_futex_requeue(struct guest_futex_word source, uint32_t wake_count,
                               struct guest_futex_word destination, uint32_t move_count,
                               const int *expected);
int guest_shared_futex_wake_op(struct guest_futex_word first, uint32_t count,
                               struct guest_futex_word second, uint32_t count2, uint32_t encoded);
// zircon_guest_wake() calls this after its local clear-tid/robust wake. It is
// separate from private-flag dispatch, which must never wake the broker key.
int fl_guest_shared_wake(uintptr_t addr, uint32_t count, uint32_t mask, int *shared);
int guest_vma_set_name(uintptr_t addr, size_t size, uintptr_t name);
int guest_vma_save(uint32_t vmo, size_t *off, size_t *bytes);
int guest_vma_restore(uint32_t vmo, size_t end, size_t bytes);
const struct file *lookup(const char *);
#include "device-limits.h"
int boot_device_index(const struct file *);
const struct file *boot_devices(size_t *count);
const struct file *boot_sys_devices(size_t *count);
const struct file *guest_board_child(const char *dir);
int getpath(char *, uintptr_t);
void reset_vm(void);
void close_on_exec(void);
int bind_linux_socket(unsigned fd, void *file, void *node, unsigned (*query)(void *),
                      void (*get)(void *));
int bind_linux_files(void (*)(void *));
// Register before launching tasks. get/put and set_flags can run under the
// guest gate and cannot block or reenter it. io runs unlocked with a pinned
// file, owns f_pos and validates guest buffers. Never re-resolve args[0].
struct guest_linux_file_ops {
    void (*get)(void *);
    void (*put)(void *);
    long (*io)(void *, long, const uint64_t *);
    int (*set_flags)(void *, unsigned);
    // Optional board-owned guest swap provider. Validate the backing object
    // and swap header, and manage active references across swapoff.
    long (*swap)(const struct file *, int enable, unsigned flags);
};
int bind_linux_file_ops(const struct guest_linux_file_ops *);
uint32_t backing(const struct file *);
// Returns an owned VMO for ordinary guest storage, zero for other backends.
long storage_view(long fd, unsigned prot, unsigned type, size_t off, size_t len, uint32_t *out);
void bms_io_sample(const char *, long, long);
#define FL_PRELINK_SPAN (8UL << 30)
int guest_prelink_cache(const uint64_t aux[2], uintptr_t *hint);
long guest_prelink_reserve(uintptr_t hint);
long guest_prelink_reserve_window(uintptr_t hint, uint32_t window);
uint32_t guest_arena(void);
void param_ws_guard_region(uint32_t region);
#define FL_CMDLIST_POOL_SIZE 0x100000u
int cmdlist_descriptor(long fd);
uint32_t cmdlist_pool_vmo(int fd);
long fl_event_sync_ioctl(int fd, unsigned long cmd, uintptr_t arg);
uint32_t guest_low_arena(void);
size_t guest_map_cursor(void);
void restore_map_state(uint32_t handle, uintptr_t start, size_t length, size_t position);
void snapshot_fs_context(char label[128], char dir[512]);
int restore_fs_context(const char label[128], const char dir[512]);
size_t guest_heap_bytes(void);
int set_arena(uint32_t, uintptr_t, size_t, size_t, size_t);
void inherit_console(void);
int snapshot_socketpairs(uint32_t, unsigned *);
int inherit_socketpairs(uint32_t, unsigned);
extern const char *exe_path;
int guest_is_limits_path(const char *name);
unsigned guest_threads_max(void);
unsigned guest_cmdline_gid(void);
int guest_cmdline_chown(unsigned uid, unsigned gid);
long guest_task_limits(void *out, size_t count, size_t offset);
long guest_task_status(int per_thread, void *out, size_t count, size_t offset);
// Call under the guest gate. IDs belong to this process, not the host.
void proc_task_domain_changed(void);
int guest_hidepid(void);
unsigned proc_next_pid(unsigned start);
unsigned proc_task_ids(unsigned *ids, unsigned capacity);
int proc_task_text(const char *path, char *buf, size_t capacity);
#include "proc-comm.h"
long guest_cmdline(void *out, size_t count, size_t offset);

void lock_guest(void);
void unlock_guest(void);
int guest_wait_observed(void);
void guest_wait_unlock(void);
void guest_wait_lock(void);
extern uintptr_t block_page;
unsigned guest_creation_mode(unsigned);
unsigned guest_real_uid(void);
int guest_supplementary_group(unsigned);
void guest_ids(unsigned *, unsigned *, unsigned *);
uintptr_t guest_interpreter_base(void);
int guest_oom_adj(int target, int write, int *value, unsigned *uid, unsigned *gid);

void switch_root(void);
const struct file *lookup_link(const char *);
const struct file *vendor_policy(void);
int volume_pages(const struct file *, size_t, size_t, uint32_t, size_t);
int volume_package_read(const struct file *, size_t, size_t, uintptr_t);
int volume_prefetch(const struct file *, size_t, size_t);
int guest_rom_file(const struct file *);
int guest_package_io_locked(long, const uint64_t *, long *);
unsigned guest_rom_image(void);
int volume_snapshot(uint64_t, size_t, size_t, size_t *);
uint32_t volume_restore(size_t, size_t);
uint32_t volume_slice(const struct file *, uint64_t, size_t);
uint32_t volume_private(const struct file *, uint64_t, size_t);

#include "fork-parameters.h"
void snapshot_parameter_index(struct fork_parameters *);
int snapshot_parameter_indexed(const struct fork_parameters *, uint64_t, uintptr_t, uint32_t *);
int snapshot_parameter(uint64_t koid, uintptr_t addr, uint32_t *out);
int bind_parameter_mapping(uintptr_t addr, uint32_t vmo);
const char *inherited_parameter(uintptr_t addr, uint64_t koid, uint32_t **view);
void take_file_mapping(uint32_t, uintptr_t, size_t);
int snapshot_file_copy(uint64_t, uintptr_t, size_t, size_t, uint32_t *);
int snapshot_private_mapping(uint64_t, uintptr_t, size_t, size_t, uint32_t *);
int take_private_mapping(uint32_t, uintptr_t, size_t, unsigned);

int guest_stack_address(uintptr_t);
uintptr_t guest_private_stack_limit(uintptr_t);
size_t guest_stack_left(uintptr_t);
const char *guest_module(uintptr_t, uintptr_t *, uintptr_t *, uintptr_t *);
void guest_socket_sigpipe(void);
int guest_code_fault(uintptr_t addr, unsigned esr);
int guest_shared_eof_fault(uintptr_t);
void guest_memory_fault_diag(const uint64_t *, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
void report_pc(int, uintptr_t);

int snapshot_reserve_directories(uint32_t, uint64_t);
int snapshot_directories(uint32_t, uint64_t, unsigned *);
int inherit_directories(uint32_t, uint64_t, unsigned);

void report_hilog(int pid, int tid);
void hilog_dump_exit_tail(unsigned pid, unsigned tid);
int fl_spawn_app_image(void);
void fl_spawn_app_errors(unsigned pid, unsigned tid);

enum binder_buffer_kind { FL_BUFFER_DMA = 1, FL_BUFFER_ASHMEM = 2, FL_BUFFER_ROM = 3,
                          FL_BUFFER_PIPE, FL_BUFFER_EVENT, FL_BUFFER_SEMAPHORE, FL_BUFFER_MEMFD,
                          FL_BUFFER_STREAM, FL_BUFFER_FILE };
struct binder_fd_metadata {
    unsigned flags, kind;
    char owner[128];
    uint32_t rom_index, rom_image;
    uint64_t rom_size, rom_pos;
    unsigned peer_ids[3], passcred, sndbuf, rcvbuf;
    char peer_domain[128];
    int64_t timeout[2];
    uint64_t file_size, file_pos_init;
    unsigned file_mode, sock_kind, file_src, unix_netns;
};
int binder_export_fd(int fd, struct binder_fd_metadata *, uint32_t *);
int binder_import_fd(const struct binder_fd_metadata *, const uint32_t *);
void binder_revoke_fd(int fd);
int fl_private_netns(void);
unsigned fl_netns_id(void);
int guest_net_capable(unsigned);
int guest_fowner_capable(void);
int guest_mount_capable(void);
int boot_mount_metadata(void);
int guest_chroot_capable(void);
struct guest_roots { char root[512], old_root[512], put_old[512]; };
void snapshot_roots(struct guest_roots *);
int restore_roots(const struct guest_roots *);
const char *guest_fs_root(void);
const struct file *guest_exec_lookup(const char *);
int guest_exec_domain_pending(void);
struct guest_mount_ns;
struct guest_mount_ns *mount_ns_retain(void);
void mount_ns_release(struct guest_mount_ns *);
void mount_ns_adopt(struct guest_mount_ns *);
// The descriptor table and the pending signal queues share the guest gate.
unsigned fl_signal_reader(void);
uint64_t fl_signal_pending(unsigned tid);
long fl_signal_take(uint64_t mask, uintptr_t dst);
int fl_signal_watch_children(void);
void fl_signalfd_refresh(void);
void fl_poll_refresh(void);
int fl_poll_interrupted(void);
void fl_poll_wake_consumed(uint32_t port);
int fl_poll_begin(uintptr_t ptr, size_t size, uint32_t port, uint32_t *event);
long fl_poll_end(long result);
unsigned guest_nofile_limit(void);
int guest_files_shared(void);
