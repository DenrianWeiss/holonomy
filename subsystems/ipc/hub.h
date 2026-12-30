#pragma once
#include <stddef.h>
#include <zircon/types.h>
zx_handle_t hub_start(void);
// Process-shared futexes are keyed by the backing VMO koid and byte offset.
// These calls consume every supplied VMO handle, including on transport errors.
// Waiting itself is local: the hub only registers and later signals a per-wait event.
int hub_futex_shared_wait(zx_handle_t vmo, uint64_t koid, uint64_t offset, int value,
                          uint32_t mask, zx_time_t deadline, void (*boundary)(int));
int hub_futex_shared_wake(zx_handle_t vmo, uint64_t koid, uint64_t offset,
                          uint32_t count, uint32_t mask);
int hub_futex_shared_requeue(zx_handle_t source, uint64_t source_koid, uint64_t source_offset,
                             uint32_t wake_count, zx_handle_t destination, uint64_t destination_koid,
                             uint64_t destination_offset, uint32_t move_count, const int *expected);
int hub_futex_shared_wake_op(zx_handle_t first, uint64_t first_koid, uint64_t first_offset,
                             uint32_t count, zx_handle_t second, uint64_t second_koid,
                             uint64_t second_offset, uint32_t count2, uint32_t encoded);
#include "fanotify.h"
#include "input.h"
int hub_kevent(enum vi_op, unsigned id, const struct hk_event *, struct vi_reply *, zx_handle_t *);
int hub_input(enum vi_op, unsigned id, unsigned arg, int member, struct vi_reply *, zx_handle_t *);
int hub_fan(enum hub_fan_op, unsigned group, unsigned flags, unsigned mask,
            const char *path, const char *dest, struct hub_fan_record *, zx_handle_t *);
#define HUB_NATIVE_FILE "/data/service/el0/access_token/nativetoken.json"
int hub_native_file_publish(zx_handle_t, uint64_t, unsigned mode, unsigned owner, unsigned group);
zx_handle_t hub_native_file_open(uint64_t *, unsigned *);
struct spm_call;
int hub_spm(struct spm_call *);
struct fl_permission_data;
int hub_hap_update(unsigned, const struct fl_permission_data *, unsigned, unsigned);
int hub_native_register(struct fl_permission_data *);
int hub_permission_bit(unsigned token, unsigned code);
int hub_native_lookup(struct fl_permission_data *, unsigned caller);
void hub_attach(zx_handle_t);
#define HUB_APPSPAWN "/dev/unix/socket/AppSpawn"
zx_handle_t hub_spawn_connect(zx_handle_t *control);
zx_handle_t hub_unix_connect(const char *name, zx_handle_t *control);
// Registry name only. The abstract AF_UNIX address replaces '#' with NUL.
#define HUB_TEE_SOCKET "#tc_ns_socket"
#define HUB_TEE_DOMAIN "u:r:teecd:s0"
#define HUB_TEE_UID 6668u
// Reverse direction of the connection's rights channel, supervisor only.
// One generation word followed by the exact argv bytes, never environment.
#define HUB_ARG_SPACE 32768u
zx_handle_t hub_endpoint(const char *name, int bind);
zx_handle_t hub_listener_attach(const char *name);
// Read-only parameter VMO. Distinguish absent (-ENOENT), denied (-EACCES)
// and registry transport failure. No handle is returned on any error.
zx_handle_t hub_parameter_lookup(const char *name, int *rpc_err);
// Datagram hub endpoint lookup/publish: *rpc_err is 0 on success. For bind == 0
// *rpc_err carries the registry's -ENOENT (no bound slot) or -ECONNREFUSED
// (receiver peer closed), -ENODEV when the hub is not attached, -ETIMEDOUT for a
// registry RPC timeout, or -EIO for a channel/transport failure. Callers map
// transient/internal lookup errors to Linux sendto errnos (never -EIO).
// For other bind values *rpc_err is 0 when the registry answered.
zx_handle_t hub_datagram_endpoint(const char *name, int bind, int *rpc_err);
// Pathname AF_UNIX socket inodes shared by all runners. mode in hub_sock_info
// includes S_IFSOCK (0140000); hub_sock_bind takes permission bits in perm.
// Label buffers are supervisor-owned, never raw guest pointers.
struct hub_sock_info { unsigned mode, uid, gid, ino; };
int hub_sock_bind(const char *path, unsigned perm, unsigned uid, unsigned gid, struct hub_sock_info *info);
int hub_sock_stat(const char *path, struct hub_sock_info *info);
int hub_sock_chmod(const char *path, unsigned mode_perm);
int hub_sock_chown(const char *path, unsigned uid, unsigned gid); // UINT32_MAX leaves field unchanged
int hub_sock_unlink(const char *path); // removes inode label and metadata with the name
long hub_sock_label_set(const char *path, const void *value, size_t size, unsigned flags);
long hub_sock_label_get(const char *path, char label[256]); // bytes including NUL, or negative errno
long hub_sock_label_present(const char *path); // 1 if a label is stored, 0 otherwise
// Cgroup labels keyed by (tree, inode) so labels die with the cgroup inode serial.
long hub_cg_label_set(unsigned tree, unsigned inode, const void *value, size_t size, unsigned flags);
long hub_cg_label_get(unsigned tree, unsigned inode, char label[256]);
long hub_cg_label_present(unsigned tree, unsigned inode);
long hub_sock_user_set(const char *path, const char *key, const void *value, size_t size, unsigned flags);
long hub_sock_user_get(const char *path, const char *key, char value[256]);
long hub_sock_user_remove(const char *path, const char *key);
long hub_sock_label_remove(const char *path);
long hub_sock_xattr_list(const char *path, char list[1088]);
struct hub_dev_meta { unsigned mode, uid, gid; };
int hub_dev_meta_change(const char *path, const struct hub_dev_meta *base, int chmod, unsigned first, unsigned second);
int hub_dev_meta_get(const char *path, struct hub_dev_meta *out);
// 0 with a wait-only peer, 1 if absent, negative on transport errors.
int hub_binder_reply(unsigned id, int lookup, zx_handle_t *out);
int hub_binder_watch(unsigned owner, zx_handle_t *peer);
// Wait for the first context registration, never for an SA or a userland reply.
int hub_binder_wait_context(zx_time_t deadline);
int hub_binder_boot_waiters(void);
void hub_set_inet_control(zx_handle_t h);
// Consumes ch_srv on both success and failure.
int hub_inet_open_with_caps(int family, int type, int protocol, uint64_t caps, unsigned netns,
                            zx_handle_t ch_srv, zx_handle_t *ev_out);
int hub_inet_open(int family, int type, int protocol, unsigned netns, zx_handle_t ch_srv, zx_handle_t *ev_out);
zx_handle_t hub_client(void);
zx_handle_t hub_child(unsigned pid, unsigned generation);
int guest_directory_child(unsigned child, unsigned generation, unsigned uid);
void hub_publish(const char *name, zx_handle_t vmo);
// Replaces *source with its returned handle even on a rejected proof.
int hub_parameter_fork(const char *name, zx_handle_t *source, zx_handle_t *copy);

struct peer_info {
    unsigned ids[3];
    char domain[128];
};
zx_handle_t hub_tee_connect(zx_handle_t *control, struct peer_info *server);
zx_handle_t hub_unix_connect_peer(const char *name, zx_handle_t *control, struct peer_info *server);
const char *guest_domain(void);
void commit_domain(void);

// Stage consumes the channel. Only the destination endpoint can claim it.
int hub_stage_checked(zx_handle_t destination, zx_handle_t channel, uint64_t *ticket);
uint64_t hub_stage(zx_handle_t destination, zx_handle_t channel);
int hub_stage_epoll(zx_handle_t destination, zx_handle_t channel, zx_handle_t object, uint64_t *ticket);
zx_handle_t hub_claim(zx_handle_t receiver, uint64_t ticket);
void hub_cancel(zx_handle_t destination, uint64_t ticket);
int hub_watch_publish(zx_handle_t object, unsigned slot, unsigned generation, zx_handle_t source);
int hub_watch_claim(zx_handle_t object, unsigned slot, unsigned generation, zx_handle_t *source);
int hub_watch_remove(zx_handle_t object, unsigned slot, unsigned generation);
int hub_watch_drop(zx_handle_t object);

// Only provisioning services publish boot directories. Directory requests
// carry metadata only.
struct hub_dir {
    unsigned mode, uid, gid, project, inherit, hmfs_flags;
    char label[256];
};
int hub_install_directory(const char *);
int hub_directory_move(const char *, const char *, int);
int hub_directory_update(const char *, const struct hub_dir *);
#ifdef FL_CORE_IMAGES
#ifdef FL_CHILD
// Require an existing native policy on this exact published inode.
int hub_el5_verify(const char *path, const uint8_t id[8], const struct hub_dir *dir);
int hub_el5_apply(const char *path, const uint8_t id[8], const struct hub_dir *dir);
#endif
int hub_directory_relabel(const char *path, unsigned owner, const char *old, const char *label);
#endif
int hub_directory_read(const char *, struct hub_dir *); // 0 or negative errno
int hub_directory_lookup(const char *, struct hub_dir *);

// ACLs on published directories and shared workspace files. file_vmo is
// borrowed (zero for directories). A successful operation and -ENODATA
// return the inode's current mode and optional owner IDs. -ENOENT denotes an unpublished inode.
// On set, the trusted VFS caller checks inode ownership or CAP_FOWNER;
// the registry checks that owner has not changed. NULL bytes removes an ACL.
#define HUB_ACL_MAX 1024u
long hub_acl_get(const char *path, zx_handle_t file_vmo, int is_default,
                 void *bytes, size_t maxlen, unsigned *mode, unsigned *uid, unsigned *gid);
int hub_acl_set(const char *path, zx_handle_t file_vmo, int is_default,
                const void *bytes, size_t size, unsigned flags, unsigned owner, unsigned *mode);

// Cross-process regular workspace files sharing one backing VMO through the hub.
struct hub_range {
    uint64_t first, last;
    unsigned type, description, query;
    int pid;
};
int hub_ws_lock(zx_handle_t vmo, struct hub_range *range);
struct hub_wsfile {
    unsigned mode, uid, gid, create_only;
    uint64_t size;
    char label[256];
};
// 0 published, negative errno otherwise. Caller retains its own VMO handle.
// dest present creates an atomic hard link, NULL queries by VMO. Returns nlink or -errno.
int hub_wsfile_inode(const char *path, zx_handle_t vmo, const char *dest, struct hub_wsfile *info);
int hub_wsfile_publish(const char *path, zx_handle_t vmo, const struct hub_wsfile *info);
// 1 found (caller owns *vmo duplicate handle), 0 not found or transport failure.
int hub_wsfile_read(const char *, struct hub_wsfile *, zx_handle_t *); // 0 or negative errno
int hub_wsfile_lookup(const char *path, struct hub_wsfile *info, zx_handle_t *vmo);
// dest non-NULL: atomically rename shared name (replacing an existing one).
// dest NULL: remove the shared name (open VMO handles stay alive).
int hub_wsfile_exchange(const char *, const char *);
int hub_wsfile_move(const char *path, const char *dest);

// Positions are registry slots, so skipped local shadows do not renumber cookies.
unsigned hub_inode_limit(void);
void *hub_slot_storage(size_t stride);
#define HUB_DIR_LIMIT (hub_inode_limit())
#define HUB_BUNDLE_LIMIT 65536
#ifndef HUB_BUNDLE_INITIAL
#define HUB_BUNDLE_INITIAL 256
#endif
#define HUB_CHILD_LIMIT (HUB_DIR_LIMIT + HUB_BUNDLE_LIMIT)
struct hub_children {
    unsigned txid, count;
    struct {
        unsigned slot;
        char path[512];
    } entries[4];
};
int hub_directory_children(const char *, unsigned, struct hub_children *);

// Named public bundle files only. The publisher keeps its VMO. The reader
// owns a restricted duplicate and must revalidate on each new path lookup.
int hub_bundle_path(const char *path);
#ifdef FL_CHILD
// Metadata only. The caller must check parent DAC before unlink.
int hub_installer_file(const char *path, int remove, uint64_t *size, unsigned *mode);
#endif
int hub_bundle_publish_labeled(const char *path, zx_handle_t vmo, uint64_t size, unsigned mode,
                               const char *label);
#ifdef FL_CORE_IMAGES
int hub_bundle_resize_snapshot(const char *path, zx_handle_t source, uint64_t size,
                               unsigned mode, const char *label, uint64_t object,
                               uint64_t old_size);
int hub_bundle_move(const char *, const char *, zx_handle_t, uint64_t, unsigned, const char *);
int hub_bundle_set_mode(const char *path, zx_handle_t source, uint64_t size, unsigned mode,
                        const char *label);
int hub_bundle_relabel(const char *path, zx_handle_t source, const char *old, const char *label);
// Private labels never enter the public bundle index. The caller checks
// ownership, CAP_FOWNER, and the file-class policy against the actual inode.
int hub_private_relabel(zx_handle_t source, const char *old, const char *label);
int hub_private_release(zx_handle_t source);
#endif
int hub_bundle_publish(const char *path, zx_handle_t vmo, uint64_t size, unsigned mode);
// Pass NULL for out for a metadata-only lookup of the current generation.
int hub_bundle_lookup(const char *path, uint64_t *size, unsigned *mode, uint64_t *inode, zx_handle_t *out);
zx_handle_t hub_bundle_open(const char *path, uint64_t *size, unsigned *mode);

int hub_proc_read(unsigned id, unsigned offset, char *text);
int hub_proc_ext_read(unsigned id, unsigned offset, char *text);
int hub_proc_ext_write(unsigned id, const char *text, unsigned len);
#ifdef FL_CORE_IMAGES
struct fl_usb_op;
int hub_usb(struct fl_usb_op *);
struct fl_utsname;
int hub_proc_set_uts(unsigned id, char *text);
int hub_proc_read(unsigned id, unsigned offset, char *text);
int hub_uname(struct fl_utsname *out);
#include "uevent.h"
int hub_uevent(struct ue_command cmd, zx_handle_t *socket, struct ue_state *state);
int hub_sign_chain(unsigned fd, int remove, const char *subject, const char *issuer,
                   unsigned type, unsigned depth);
int hub_sign_local(unsigned fd, int remove, const unsigned char *der, size_t length);
int hub_sign_activate(unsigned fd, const unsigned char *der, size_t length);
int hub_sign_deactivate(unsigned fd, const unsigned char *der, size_t length);
int hub_sign_parse(unsigned fd, const unsigned char *der, size_t length);
int hub_sign_device(unsigned fd, int mode); // -1 closes the native open
int hub_verity_listing(void *, size_t);
struct hub_pin {
    uint64_t object, ino, size, blocks, attributes, mask;
    uint32_t flags;
    zx_handle_t vmo; // Caller owns this restricted read-only handle.
    zx_koid_t verified_source; // Runner-local proof of a completed byte comparison.
};
int hub_bundle_kstat(const char *path, zx_handle_t source, struct hub_pin *out);
int hub_bundle_refresh(const char *path, zx_handle_t source, uint64_t object, struct hub_pin *out);
int hub_bundle_pin(const char *path, zx_handle_t source, struct hub_pin *out);
int hub_bundle_seal(const char *path, uint64_t object, zx_koid_t source, unsigned op,
                    void *data, size_t len, struct hub_pin *after);
int hub_bundle_verity(const char *path, uint64_t object, unsigned op, void *data, size_t len);
int hub_init_verity(int enable, unsigned char value[2]);
int hub_tee_store(unsigned action, const uint32_t id[3], uint8_t key[64]);
int hub_tee_object(unsigned action, uint32_t domain, const void *id, size_t id_size,
                   void *data, size_t *data_size);
#ifdef FL_CHILD
struct fl_crypt_packet;
// Consumes the input. Only the ABI response prefix survives on success.
int hub_fscrypt(unsigned cmd, struct fl_crypt_packet *packet);
#endif
int hub_volume_attach(zx_handle_t channel);
long hub_ext4_rpc(unsigned op, uint64_t id, uint64_t off, void *buf, size_t len);
int hub_bundle_stage(const char *path, zx_handle_t vmo);
#endif

#ifdef FL_NVE
#include "../nve-driver/nve.h"
#include "../nve-driver/oeminfo.h"
int hub_oeminfo(unsigned mode, zx_handle_t *view);
enum { NVE_OWNER, NVE_ASSIGN, NVE_OPEN, NVE_TRANSFER };
int hub_nve(unsigned op, struct fl_nve_request *item);
#endif

#ifdef FL_CHILD
#define HUB_WORKSPACE_ROOT "/data/service/el1/public/bms/"
enum workspace_action { WS_NEXT, WS_PUT, WS_REMOVE, WS_MOVE, WS_EXCHANGE };
struct workspace_record {
    char path[512];
    struct hub_dir attr;
    int64_t sec[3];
    uint32_t nsec[3], mask;
    uint64_t size;
};
int hub_workspace(enum workspace_action, struct workspace_record *, const char *dest,
                  zx_handle_t *vmo, unsigned *cursor);
#endif
