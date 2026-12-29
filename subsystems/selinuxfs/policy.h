#pragma once
#include "guest.h"
struct security_file {
    struct file node;
    char name[512], response[512];
};
int security_path(const char *);
int security_prepare_appspawn(void);
int security_open(struct security_file *, const char *);
long security_write(struct security_file *, uintptr_t, size_t);
int security_can_map(const char *subject, const char *object);
const char *security_entry(const char *dir, size_t index, unsigned *type);
int security_execmem(const char *subject);
int security_fd_use(const char *receiver, const char *owner);
int security_stream_connect(const char *subject, const char *server);
// Check exactly one netlink_kobject_uevent_socket operation in the loaded
// policy. Use the socket's creation context as owner, including after dup.
// A true return grants only the named operation. Unknown names deny.
int security_uevent_socket(const char *subject, const char *owner, const char *permission);
int security_dir_read(const char *subject, const char *object);
int security_proc_read(const char *subject, const char *owner);
// Resolve a trusted source context to allowed Linux capabilities only.
// Policy-local numeric SIDs are never exposed to the kernel.
int security_cap_mask(const char *, unsigned long long *);
int security_domain_sid(const char *subject, unsigned *sid);
int security_chr_relabel(const char *subject, const char *old, const char *target, int need_fowner);
int security_blk_relabel(const char *subject, const char *old, const char *target, int need_fowner);
enum security_label_fs { SECURITY_LABEL_EXT4 = 1, SECURITY_LABEL_TMPFS };
int security_tmpfs_label(char *label, size_t capacity);
// Check creation against the parent, basename, object class and actual filesystem.
// The output is unchanged on error. Return zero or a negative Linux errno.
int security_dir_label_named(const char *subject, const char *parent, const char *name,
                             enum security_label_fs fs, char *label, size_t capacity);
int security_file_label_named(const char *subject, const char *parent, const char *name,
                              enum security_label_fs fs, char *label, size_t capacity);
// Default context queries only, without a dentry or filesystem association.
int security_file_label(const char *subject, const char *parent, char *label, size_t capacity);
int security_dir_label(const char *subject, const char *parent, char *label, size_t capacity);
// For the volatile /data workspace only. Caller checks identity and ownership.
int security_workspace_relabel(const char *subject, const char *old, const char *target, int need_fowner);
int security_workspace_file_relabel(const char *subject, const char *old, const char *target, int need_fowner);
// Only for labels committed to the native ext4 volume.
int security_ext4_relabel(const char *subject, const char *old, const char *target, int need_fowner);
int security_ext4_file_relabel(const char *subject, const char *old, const char *target, int need_fowner);
int security_socket_relabel(const char *subject, const char *old, const char *target, int need_fowner);
// Same SELinux checks as security_socket_relabel on a sock_file inode, but with the
// socket inode's filesystem label context ("ext4" -> labeledfs SID, or "tmpfs") for
// the associate check. Returns 0, -EINVAL for an invalid target context, or -EACCES.
int security_socket_relabel_fs(const char *subject, const char *old, const char *target,
                               int need_fowner, const char *filesystem_type);
// Linux selinux_inode_setxattr on security.selinux: inode object class from mode
// (S_IFMT), SBLABEL_MNT check, relabelfrom/relabelto, validatetrans and
// filesystem:associate against the superblock's fs_use SID. Returns 0 or a
// negative Linux errno (-EACCES, -EINVAL for unknown target context, -EOPNOTSUPP
// for filesystems without SBLABEL_MNT). An empty old label uses the fs default SID.
int security_inode_relabel_fs(const char *subject, const char *old, const char *target,
                              int need_fowner, const char *filesystem_type, unsigned mode);
// Initial inode label from creator transition + filename transition on parent
// SID, falling back to the tmpfs filesystem SID when parent label is unknown.
int security_inode_initial_label(const char *subject, const char *parent, const char *name,
                                 unsigned mode, char *label, size_t capacity);
// Initial label for a newly created inode or an unlabeled labeledfs inode.
// Permission-checked creator transition/inheritance; specific file_contexts
// child label substituted only when creator base->fc relabel is denied and
// creator is init or lacks relabelfrom on base. Never relaxes relabel MAC.
int security_inode_create_label(const char *subject, const char *parent,
                                const char *path, const char *name, unsigned mode,
                                const char *filesystem_type,
                                char *label, size_t capacity);
int security_socket_initial_label(const char *subject, const char *parent, const char *name,
                                  char *label, size_t capacity);
// Lookup-only file_contexts label matching libselinux reverse spec precedence
// over system and vendor file_contexts. Returns 0 or -ENOENT/-ERANGE/-EINVAL.
int security_file_context_label(const char *path, char *label, size_t capacity);
int security_chmod_path(const char *path, unsigned mode);
int security_dir_relabel(const char *subject, const char *old, const char *target);
int security_code_sign_chain(const char *subject, int remove);
int security_initial_transition(const char *target);
int security_app_transition(const char *source, const char *target);
int security_subinit_transition(const char *source, const char *target);
