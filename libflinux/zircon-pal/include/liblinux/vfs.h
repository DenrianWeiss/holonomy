// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
typedef long (*fl_file_dispatch)(long, uint64_t *);
#include <threads.h>
// Bind before starting kernel threads. The runner owns this mutex for the
// lifetime of the descriptor table, including temporary drops during waits.
int fl_bind_vfs(fl_file_dispatch, mtx_t *);
void lock_guest(void);
void unlock_guest(void);
long liblinux_pal_ksys_read(int, void *, unsigned);
// With the guest gate held, query with NULL/0 or read a complete firmware file.
int liblinux_pal_fw_acquire_contents(const char *, void *, unsigned, unsigned *);
struct stat;
int liblinux_vfs_open(const char *, unsigned, unsigned);
long liblinux_vfs_read(int, void *, unsigned);
int liblinux_vfs_close(int);
int liblinux_vfs_fstat(int, struct stat *);
int liblinux_ksys_fstatat(int, const char *, struct stat *, unsigned);
int liblinux_pal_ksys_readlinkat(int, const char *, char *, unsigned);
int liblinux_pal_ksys_readlink(const char *, char *, unsigned);
int liblinux_vfs_ioctl(int, unsigned, unsigned long, int);
int liblinux_pal_vfs_ioctl(int, unsigned, unsigned long, int);
int liblinux_pal_ksys_sync(void);
int ksys_ioctl(unsigned, unsigned, unsigned long);
int ksys_getdents64(unsigned, void *, unsigned);
int ksys_fsync(unsigned);
long ksys_mkdir(const char *, unsigned short);
long ksys_unlink(const char *);
long ksys_rename(const char *, const char *);
long ksys_access(const char *, int);
long do_sys_open(int, const char *, int, unsigned short);
long ksys_write(unsigned, const void *, unsigned long);
long ksys_lseek(unsigned, long, unsigned);
struct statfs;
long ksys_statfs(const char *, struct statfs *);
long ksys_rmdir(const char *);
struct iovec;
long liblinux_pal_ksys_preadv(int, const struct iovec *, int, long);
long liblinux_pal_ksys_pwritev(int, const struct iovec *, int, long);
long ksys_symlink(const char *, const char *);

// Private supervisor API. Never submit these functions or their arguments
// through guest syscall numbers.
struct fl_fd_backend {
    int (*reserve)(unsigned);
    void (*cancel)(unsigned);
    int (*install)(unsigned, void *, const unsigned *);
    void *(*acquire)(int, int, int, void (*)(void *));
};
struct dh_fd_install_context;
int fl_bind_fd_backend(const struct fl_fd_backend *);
int liblinux_pal_get_unused_fd_flags(unsigned);
void liblinux_pal_put_unused_fd(unsigned);
void liblinux_pal_fd_install_ex(unsigned, void *, struct dh_fd_install_context *);
void liblinux_pal_fd_install(unsigned, void *);
int liblinux_pal_alloc_unused_fd(unsigned, void *, struct dh_fd_install_context *);
void *liblinux_pal_fget_ex(int, int, void (*)(void *));
void *liblinux_pal_pidfd_anon_fget(int, int, void (*)(void *));

// Huawei lnxbase file.c registration ABI. Only a Linux filesystem provider
// may supply dentry references. The runner's flat file index is not a dentry.
typedef void *(*lnxbase_gdentry_fn_t)(const char *);
typedef void (*lnxbase_pdentry_fn_t)(void *, void *);
typedef int (*lnxbase_ipermission_fn_t)(const char *, int);
int lnxbase_register_dentry(lnxbase_gdentry_fn_t, lnxbase_pdentry_fn_t);
int lnxbase_register_inode(lnxbase_ipermission_fn_t);
void *liblinux_pal_gdentry(const char *);
void liblinux_pal_pdentry(void *, void *);
int liblinux_pal_ipermission(const char *, int);

// Extended AArch64 VFS operations, called with the guest gate held.
long fl_pal_sendfile(int out, int in, long *offset, size_t count);
long fl_pal_copy_file_range(int in, long *src, int out, long *dst, size_t count, unsigned flags);
