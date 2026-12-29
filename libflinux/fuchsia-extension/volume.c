// SPDX-License-Identifier: GPL-2.0-only
// Private native storage for Zircon-backed liblinux.
#include <dlfcn.h>
#include <pthread.h>
#include <liblinux/caps.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <zircon/syscalls.h>

#include "volume.h"
#include "proc-global.h"
#include "proc-ext-table.h"
#include "volume-rpc.h"
#include "fsinfo.h"
#include "code-sign.h"
#include <errno.h>
#include "hguard-volume.inc"
#include "bbox-volume.inc"
struct kernel_path { void *mount, *dentry; };

static int report(const char *operation, long result) {
    char line[120];
    snprintf(line, sizeof line, "FL_EXT4 op=%s rc=%ld\n", operation, result);
    zx_debug_write(line, strlen(line));
    return result != 0;
}

static long file_error(void *file) {
    return !file ? -9 : (uintptr_t)file >= (uintptr_t)-4095 ? (long)file : 0;
}

struct handle { void *bdev; };
struct buffer { uint64_t state; void *next, *page; uint64_t block, size; void *data, *bdev; };
_Static_assert(offsetof(struct buffer, data) == 0x28, "Huawei arm64 buffer_head");
static int mounted, proc_ready;
static struct handle *secure_disk;
static struct fl_utsname uts;
#include "proc-platform.inc"
static void snapshot_uts(void *kernel) {
    // In Huawei 6.6, struct uts_namespace starts with new_utsname.
    // Resolve only the public prefix. Never copy namespace internals or
    // bytes past the terminating NUL of a field to the guest.
    const char *p = dlsym(kernel, "init_uts_ns");
    struct fl_utsname result = {0};
    memset(&uts, 0, sizeof uts);
    if (!p)
        return;
    for (size_t off = 0; off < sizeof result; off += 65) {
        size_t n = strnlen(p + off, 65);
        if (n == 65)
            return;
        memcpy((char *)&result + off, p + off, n);
    }
    if (!strcmp(result.sysname, "Linux") && !strcmp(result.machine, "aarch64") &&
        result.release[0] && result.version[0]) {
        uts = result;
        set_zircon_version(zx_system_get_version_string().c_str);
    }
}
static void *identity_map;
static const unsigned supervisor_sid = 1;
static const unsigned long long mount_caps = 1ULL << 21;
static struct {
#define API(name, result, args) result (*name) args
    API(init_mkdir, int, (const char *, unsigned short));
    API(init_mount, int, (const char *, const char *, const char *, unsigned long, void *));
    API(init_umount, int, (const char *, int));
    API(kern_path, int, (const char *, unsigned, struct kernel_path *));
    API(path_put, void, (struct kernel_path *));
    API(ext4_fileattr_get, int, (void *, void *));
    API(vfs_statfs, int, (const struct kernel_path *, struct guest_statfs *));
    API(vfs_getattr, int, (const struct kernel_path *, void *, unsigned, unsigned));
    API(file_open_root, void *, (const struct kernel_path *, const char *, int, unsigned short));
    API(bdev_open_by_dev, struct handle *, (unsigned, unsigned, void *, const void *));
    API(bdev_release, void, (struct handle *));
    API(set_blocksize, int, (void *, int));
    API(__bread_gfp, struct buffer *, (void *, uint64_t, unsigned, unsigned));
    API(mark_buffer_dirty, void, (struct buffer *));
    API(sync_dirty_buffer, int, (struct buffer *));
    API(__brelse, void, (struct buffer *));
    API(vfs_write, long, (void *, const void *, size_t, int64_t *));
    API(vfs_read, long, (void *, void *, size_t, int64_t *));
    API(kernel_read, long, (void *, void *, size_t, int64_t *));
    API(try_to_free_pages, unsigned long, (void *, int, unsigned, void *));
    API(kernel_write, long, (void *, const void *, size_t, int64_t *));
    API(vfs_fsync, int, (void *, int));
    API(sync_file_range, int, (void *, int64_t, int64_t, unsigned));
    API(file_write_and_wait_range, int, (void *, int64_t, int64_t));
    API(fsverity_ioctl_measure, int, (void *, void *));
    API(fsverity_ioctl_enable_code_sign, int, (void *, const void *));
    API(sha256, void, (const unsigned char *, unsigned, unsigned char *));
    API(key_lookup, void *, (int));
    API(key_create, void *, (void *, const char *, const char *, const void *, size_t, unsigned, unsigned long));
    API(key_unlink, int, (void *, void *));
    API(key_put, void, (void *));
    API(key_validate, int, (const void *));
    API(x509_cert_parse, void *, (const void *, size_t));
    API(x509_free_certificate, void, (void *));
    API(fl_code_sign_ready, int, (void));
    API(fsverity_ioctl_enable, int, (void *, const void *));
    API(__fput_sync, void, (void *));
    API(mnt_want_write, int, (void *));
    API(mnt_drop_write, void, (void *));
    API(kern_path_locked, void *, (const char *, struct kernel_path *));
    API(done_path_create, void, (struct kernel_path *, void *));
    API(vfs_unlink, int, (void *, void *, void *, void **));
    API(vfs_rmdir, int, (void *, void *, void *));
    API(vfs_setxattr, int, (void *, void *, const char *, const void *, size_t, int));
    API(vfs_getxattr, long, (void *, void *, const char *, void *, size_t));
    API(init_chown, int, (const char *, unsigned, unsigned, int));
    API(init_chmod, int, (const char *, unsigned short));
    API(do_truncate, int, (void *, void *, int64_t, unsigned, void *));
    API(getname_kernel, void *, (const char *));
    API(putname, void, (void *));
    API(do_renameat2, int, (int, void *, int, void *, unsigned));
    API(notify_change, int, (void *, void *, void *, void *));
    API(vfs_listxattr, long, (void *, char *, size_t));
    API(vfs_removexattr, int, (void *, void *, const char *));
    API(ktime_get_real_ts64, void, (int64_t *));
    API(vfs_readlink, int, (void *, char *, int));
#undef API
} fs;

#include "klog-quota-volume.inc"

// Huawei disables block file read/write iterators under CONFIG_LIBLINUX.
// Populate the fresh ramdisk using the native block buffer API instead.
static int prepare(void *kernel, const unsigned char *image, size_t size, int packed,
                   unsigned device, const char *target, unsigned mflags) {
    if (!kernel || !image || !size || size % (packed ? 4104 : 4096) || device > 2 || !target)
        return -EINVAL;
    char source[32];
    int sn = snprintf(source, sizeof source, "/dev/ram%u", device);
    if (sn < 0 || (size_t)sn >= sizeof source)
        return -EINVAL;
    // Huawei liblinux resolves /dev/ramN through early_lookup_bdev, without
    // a devtmpfs node. Check the registered whole disk before writing: brd
    // uses major 1 and first_minor = N * max_part (1 in this kernel).
    int (*lookup)(const char *, unsigned *) = dlsym(kernel, "lookup_bdev");
    if (!lookup)
        return -ENOSYS;
    unsigned dev = 0;
    int rc = lookup(source, &dev);
    if (!rc && device < 2 && dev != ((1U << 20) | device))
        rc = -ENODEV;
    if (!rc && !dev)
        rc = -ENODEV;
    if (report("lookup-bdev", rc))
        return rc;
    rc = fs.init_mkdir(target, 0700);
    if (report("mkdir", rc))
        return rc;
    struct handle *disk = fs.bdev_open_by_dev(dev, 3, NULL, NULL);
    rc = file_error(disk);
    if (report("open", rc))
        return rc;
    rc = fs.set_blocksize(disk->bdev, 4096);
    // Both ramdisks start zero-filled. The caller validates the image first.
    static const unsigned char empty[4096];
    for (size_t i = 0; !rc && i < size; i += 4096) {
        uint64_t block = i / 4096;
        if (packed) {
            memcpy(&block, image + i, sizeof block);
            i += sizeof block;
        }
        if (!memcmp(image + i, empty, sizeof empty))
            continue;
        struct buffer *bh = fs.__bread_gfp(disk->bdev, block, 4096, 0);
        if (!bh) {
            rc = -5;
            break;
        }
        if (bh->block != block || bh->size != 4096 || !bh->data || bh->bdev != disk->bdev) {
            rc = -22;
        } else {
            memcpy(bh->data, image + i, 4096);
            fs.mark_buffer_dirty(bh);
            rc = fs.sync_dirty_buffer(bh);
        }
        fs.__brelse(bh);
    }
    if (!rc && device == 2)
        secure_disk = disk;
    else
        fs.bdev_release(disk);

    if (report("sync", rc))
        return rc;
    // Userdata fstab requests usrquota,grpquota,prjquota so accounting is active at
    // mount and native Q_GETQUOTA/Q_GETFMT/Q_GETINFO do not fail with -ESRCH. Without
    // those mount options ext4 leaves accounting off even with the quota feature.
    // Fall back to a plain mount if the kernel/image rejects the quota options.
    if (device == 0) {
        int (*mount_sys)(const char *, const char *, const char *, unsigned long, void *) =
            dlsym(kernel, "__liblinux_sys_mount");
        rc = mount_sys ? mount_sys(source, target, "ext4", mflags, (void *)"usrquota,grpquota,prjquota")
                       : -ENOSYS;
        if (rc) {
            report("quota-mount-fallback", rc);
            rc = fs.init_mount(source, target, "ext4", mflags, NULL);
        }
    } else {
        rc = fs.init_mount(source, target, "ext4", mflags, NULL);
    }
    report(device == 2 ? "secure-mount-rw" : "mount-rw", rc);
    if (rc && device == 2 && secure_disk) {
        fs.bdev_release(secure_disk);
        secure_disk = NULL;
    }
    return rc;
}

#include "usb-kernel.inc"
#include "uevent-kernel.inc"
static const unsigned long long node_caps = 1ULL << 27; // CAP_MKNOD
// No host /dev access. Resolve the dynamic misc minor from this kernel.
// Use only the private supervisor root and a single fixed node. The guest
// has no mknod operation on this filesystem.
static long prepare_sign_device(void *kernel) {
    struct kernel_path root;
    int rc = fs.kern_path("/fl-proc", 1, &root);
    if (rc)
        return rc;
    void *misc = fs.file_open_root(&root, "misc", 0, 0);
    fs.path_put(&root);
    long err = file_error(misc);
    if (err)
        return err;
    char list[4096];
    int64_t pos = 0;
    long n = fs.vfs_read(misc, list, sizeof list - 1, &pos);
    fs.__fput_sync(misc);
    if (n <= 0)
        return n ? n : -ENODEV;
    list[n] = 0;
    char *row = list, *newline;
    unsigned minor = 0;
    while ((newline = strchr(row, '\n'))) {
        *newline = 0;
        int end = 0;
        if (sscanf(row, "%u code_sign%n", &minor, &end) == 1 && end && !row[end])
            break;
        row = newline + 1;
    }
    if (!newline || minor > 0xfffff)
        return -ENODEV;
    int (*make_node)(const char *, unsigned short, unsigned) = dlsym(kernel, "init_mknod");
    if (!make_node)
        return -ENOSYS;
    rc = fs.init_mkdir("/fl-dev", 0700);
    if (rc)
        return rc;
    rc = fl_caps_enter(supervisor_sid, node_caps);
    if (rc)
        return rc;
    unsigned device = (10U << 8) | (minor & 255) | ((minor & ~255U) << 12);
    rc = make_node("/fl-dev/code_sign", 0020600, device);
    fl_caps_leave();
    return rc;
}

static int sign_ready;
static struct { uint64_t ticket; void *file; unsigned mode; } sign_files[16];

// The supervisor owns every Linux file. Tickets are allocated by the hub,
// scoped to one runner's registry connection, and never contain pointers.
static long sign_device(unsigned op, uint64_t ticket, uint64_t mode) {
    if (!sign_ready)
        return -ENODEV;
    if (!ticket || mode > 2 || (op == 15 && mode))
        return -EINVAL;
    size_t slot = 0, count = sizeof sign_files / sizeof *sign_files;
    for (size_t i = 0; i < count; ++i) {
        if (sign_files[i].ticket == ticket) {
            if (op != 15)
                return -EEXIST;
            fs.__fput_sync(sign_files[i].file);
            memset(&sign_files[i], 0, sizeof sign_files[i]);
            return 0;
        }
        if (sign_files[i].file)
            continue;
        slot = i + 1;
    }
    if (op == 15)
        return -EBADF;
    if (!slot)
        return -ENFILE;
    struct kernel_path root;
    int rc = fs.kern_path("/fl-dev", 1, &root);
    if (rc)
        return rc;
    void *file = fs.file_open_root(&root, "code_sign", (int)mode, 0);
    fs.path_put(&root);
    long err = file_error(file);
    if (!err) {
        sign_files[slot - 1].ticket = ticket;
        sign_files[slot - 1].file = file;
        sign_files[slot - 1].mode = mode;
    }
    return err;
}

#ifdef FL_CORE_LAUNCH
#include "guest.h"
// HM_SEPOL_POLICYDB delegates role transitions to a vendor hook. An empty
// policy section still consumes its little-endian count. Fail on nonempty
// sections until the linked-list reader and lookup provider are available.
struct fl_policy_file { unsigned char *data; size_t len; unsigned type; };
static void read_role_transitions(void *unused, void *db, struct fl_policy_file *fp, int *rc) {
    (void)unused;
    if (!db || !fp || fp->len < 4) {
        *rc = -EINVAL;
        return;
    }
    uint32_t count;
    memcpy(&count, fp->data, sizeof count);
    report("policy-role-section", count ? -EOPNOTSUPP : 0);
    if (count) {
        *rc = -EOPNOTSUPP;
        return;
    }
    fp->data += sizeof count;
    fp->len -= sizeof count;
    *rc = 0;
}
static int load_sign_policy(void *kernel) {
    const struct file *policy = vendor_policy();
    if (!policy || !policy->data || !policy->size)
        return -ENOENT;
    // The vendor parser delegates some policy sections to external hooks.
    // Limit this adapter to the verified layout before invoking that parser.
    static const unsigned char supported[32] = {
        0x66,0x62,0xd5,0x0c,0x39,0x16,0x28,0x03,0x61,0xa6,0x37,0xcc,0x1b,0x9f,0x15,0xa8,
        0x97,0x77,0x3a,0xed,0xf6,0x93,0xd1,0xc7,0xdc,0x9b,0xe2,0xbd,0x8e,0x48,0xc8,0x21
    };
    unsigned char digest[32];
    if (!fs.sha256 || policy->size != 3207575)
        return -EOPNOTSUPP;
    fs.sha256(policy->data, policy->size, digest);
    if (memcmp(digest, supported, sizeof digest))
        return -EOPNOTSUPP;
    void (*expedite)(void) = dlsym(kernel, "rcu_expedite_gp");
    void (*restore)(void) = dlsym(kernel, "rcu_unexpedite_gp");
    if (!expedite || !restore)
        return -ENOSYS;
    int (*bind)(void *, void *, void *) = dlsym(kernel, "tracepoint_probe_register");
    void *trace = dlsym(kernel, "__tracepoint_ldk_vh_sel_role_trans_read");
    if (!bind || !trace)
        return -ENOSYS;
    int reg = bind(trace, read_role_transitions, NULL);
    if (reg)
        return reg;
    if (!mount_usb_tree("/fl-selinux", "selinuxfs", 14))
        return -ENODEV;
    struct kernel_path root;
    int rc = fs.kern_path("/fl-selinux", 1, &root);
    if (!rc) {
        void *file = fs.file_open_root(&root, "load", 1, 0);
        fs.path_put(&root);
        rc = file_error(file);
        if (!rc) {
            int64_t pos = 0;
            // The boot thread has no periodic scheduler tick. Let the native
            // RCU implementation request quiescent states during commit.
            expedite();
            long n = fs.vfs_write(file, policy->data, policy->size, &pos);
            restore();
            fs.__fput_sync(file);
            rc = n < 0 ? n : n == (long)policy->size ? 0 : -EIO;
        }
    }
    int unmount = fs.init_umount("/fl-selinux", 0);
    return rc ? rc : unmount;
}
#endif
static void *sign_kernel;
static unsigned long added_pages;
static _Atomic unsigned long used_pages;
static const long *buddy_free_pages;
static _Atomic unsigned volume_io_phase;

// Huawei liblinux native_gfp.c implements try_to_free_pages by extending
// the buddy from the PAL. Its zonelist and nodemask are unused. Request
// up to sixteen 2 MiB blocks per batch before the write and cache copies
// exhaust the initial pool. The ordinary allocator handles short batches.
static pthread_mutex_t grow_file_pool_lock = PTHREAD_MUTEX_INITIALIZER;
#if defined(FL_CORE_LAUNCH) && defined(FL_VOLUME_SERVER)
#include "../zircon-pal/mem-pressure-policy.inc"
extern int fl_core_mem_reclaim_stats(uint64_t *, uint64_t *);
#include "volume-pool.inc"
#endif
static void grow_io_pool(unsigned op, uint64_t bytes) {
#if defined(FL_CORE_LAUNCH) && defined(FL_VOLUME_SERVER)
    if (!volume_pool_target(op, bytes))
        return;
    pthread_mutex_lock(&grow_file_pool_lock);
    volume_pool_extend(op, bytes);
    pthread_mutex_unlock(&grow_file_pool_lock);
#else
    (void)op;
    (void)bytes;
#endif
}
// The RPC layer knows the dirty tail even when the open-file cache
// collides. Size the hint for the current window only, including exact
// multiples at final fsync. Never hold the pool lock across writeback.
void fl_volume_prepare_writeback(uint64_t end) {
    if (end)
        grow_io_pool(4, 1 + (end - 1) % FL_VOLUME_DIRTY_WINDOW);
}

static void grow_file_pool(uint64_t end) {
    pthread_mutex_lock(&grow_file_pool_lock);
    if (end > FL_VOLUME_BLOCKS * 4096ULL)
        goto out;
    unsigned long pages = used_pages + fs_pages(end);
    if (!fs_pool_needs_growth(pages, FL_VOLUME_BLOCKS, added_pages, buddy_free_pages))
        goto out;
#if defined(FL_CORE_LAUNCH) && defined(FL_VOLUME_SERVER)
    if (buddy_free_pages) {
        volume_pool_extend(2, end);
        goto out;
    }
#endif
    added_pages += fs.try_to_free_pages(NULL, 9, 0xcc0, NULL); // GFP_KERNEL
out:
    pthread_mutex_unlock(&grow_file_pool_lock);
}

static void *oem_key, *dev_key;
static int release_verity_roots(void);
#ifdef FL_CORE_LAUNCH
static int load_dev_root(void);
#endif
#include "volume-image.inc"
#ifndef FL_EXT4_PROBE
#include "volume-ext4.h"
#include "secure-ext4.inc"
extern const unsigned char fl_secure_start[], fl_secure_end[];
#endif
#include "proc-boot.inc"
static int private_mounted;
#include "volume-crypt.inc"
static int (*fscrypt_read_policy)(void *, void *);
extern const unsigned char fl_private_start[], fl_private_end[];
#ifdef FL_FSCRYPT_RESTART
extern const unsigned char ext4_start[], ext4_end[];
_Static_assert(FL_PRIVATE_BLOCKS == FL_FSCRYPT_TEST_BLOCKS, "restart volume size");
#endif
static const char *directory_root(void) {
    return private_mounted ? "/fl-private" : "/fl-volume";
}

// Short-window hot-page protection for files written and read back between
// store_cache and fs-verity op=10. Only inode identity values (sb, i_ino) and a
// monotonic timestamp are kept; stored pointers are never dereferenced later.
// 1024 direct-mapped slots are O(1) per lookup/insert and ~24 KiB of BSS, so a
// burst of small HAP stores cannot push a large target out of the table as a
// small ring would. Collisions only lose a hint; exact (sb, ino) matching
// prevents protecting an unrelated inode.
enum { FL_HOT_INODE_SLOTS = 1024, FL_HOT_INODE_TTL_MS = 45000 };
struct fl_hot_inode {
    void *sb;
    unsigned long ino;
    zx_time_t at;
};
static struct fl_hot_inode fl_hot_inodes[FL_HOT_INODE_SLOTS];

// Huawei 6.6 arm64 offsets verified in out/el5-sign-core/vmlinux DWARF:
// file.f_inode=0xa8, inode.i_sb=0x38, inode.i_mapping=0x40, inode.i_ino=0x50.
#define FL_OFF_FILE_INODE 0xa8u
#define FL_OFF_INODE_SB 0x38u
#define FL_OFF_INODE_MAPPING 0x40u
#define FL_OFF_INODE_INO 0x50u

static unsigned fl_hot_slot(const void *sb, unsigned long ino) {
    uint64_t h = (uint64_t)ino * 0x9e3779b97f4a7c15ULL ^ ((uint64_t)(uintptr_t)sb >> 4);
    return (unsigned)((h ^ (h >> 32)) & (FL_HOT_INODE_SLOTS - 1));
}

static __attribute__((unused)) void volume_note_hot_io(void *file, unsigned op, size_t bytes) {
    // Every write and the bulk post-fsync readback (which warms all pages just
    // before publish) refresh the window; small scattered reads do not pin.
    if (!file || (op != 2 && (op != 3 || bytes < (64u << 10))))
        return;
    void *inode = *(void *const *)((const char *)file + FL_OFF_FILE_INODE);
    if (!inode)
        return;
    void *sb = *(void *const *)((const char *)inode + FL_OFF_INODE_SB);
    unsigned long ino = *(const unsigned long *)((const char *)inode + FL_OFF_INODE_INO);
    if (!sb || !ino)
        return;
    zx_time_t now = zx_clock_get_monotonic();
    struct fl_hot_inode *slot = &fl_hot_inodes[fl_hot_slot(sb, ino)];
    zx_time_t prev = __atomic_load_n(&slot->at, __ATOMIC_ACQUIRE);
    if (prev && __atomic_load_n(&slot->sb, __ATOMIC_RELAXED) == sb &&
        __atomic_load_n(&slot->ino, __ATOMIC_RELAXED) == ino &&
        now >= prev && now - prev < 1000000000LL)
        return;
    __atomic_store_n(&slot->sb, sb, __ATOMIC_RELAXED);
    __atomic_store_n(&slot->ino, ino, __ATOMIC_RELAXED);
    __atomic_store_n(&slot->at, now, __ATOMIC_RELEASE);
}

static __attribute__((unused)) int fl_hot_inode(const void *inode, zx_time_t now) {
    if (!inode)
        return 0;
    void *sb = *(void *const *)((const char *)inode + FL_OFF_INODE_SB);
    unsigned long ino = *(const unsigned long *)((const char *)inode + FL_OFF_INODE_INO);
    if (!sb || !ino)
        return 0;
    struct fl_hot_inode *slot = &fl_hot_inodes[fl_hot_slot(sb, ino)];
    zx_time_t at = __atomic_load_n(&slot->at, __ATOMIC_ACQUIRE);
    if (!at || now < at || now - at >= (zx_time_t)FL_HOT_INODE_TTL_MS * 1000000LL)
        return 0;
    if (__atomic_load_n(&slot->sb, __ATOMIC_RELAXED) != sb ||
        __atomic_load_n(&slot->ino, __ATOMIC_RELAXED) != ino)
        return 0;
    return __atomic_load_n(&slot->at, __ATOMIC_ACQUIRE) == at;
}

#if defined(FL_CORE_LAUNCH) && defined(FL_VOLUME_SERVER)
#include "volume-trace.inc"
#include "../virtio-block/device.h"

struct liblinux_page_allocator;
extern unsigned long fl_reclaim_pages(const struct liblinux_page_allocator *, unsigned long);
extern int fl_core_mem_vmo_stats(uint64_t *, uint64_t *);
extern size_t fl_ram_used_pages(void);

// Snapshot only the caller's scheduling counters. Block and ext4 tracepoints
// count the entire guest over the same interval, including background I/O.
struct sign_window {
    zx_info_task_runtime_t runtime;
    unsigned queued, completed, syncs;
    int valid;
};

static struct sign_window sample_sign_window(void) {
    struct sign_window w = {0};
    w.queued = atomic_load(&volume_trace.queued);
    w.completed = atomic_load(&volume_trace.completed);
    w.syncs = atomic_load(&volume_trace.exited);
    w.valid = !zx_object_get_info(zx_thread_self(), ZX_INFO_TASK_RUNTIME, &w.runtime,
                                  sizeof w.runtime, NULL, NULL);
    return w;
}

static void log_sign_window(uint64_t id, const struct fl_sign_arg *arg,
                            const struct sign_window *a, const struct sign_window *b) {
    char line[256];
    // Fault/lock intervals may overlap CPU or queue time. Do not interpret
    // wall minus runtime as disk latency. -1 means sampling was unavailable.
#define SIGN_MS(field) (a->valid && b->valid && b->runtime.field >= a->runtime.field ? \
                        (long long)(b->runtime.field - a->runtime.field) / 1000000 : -1LL)
    int n = snprintf(line, sizeof line,
        "FL_SIGN_WINDOW object=%llu tree=%s algorithm=%u cpu_ms=%lld queue_ms=%lld fault_ms=%lld lock_ms=%lld bio_queued=%u bio_done=%u sync_done=%u\n",
        (unsigned long long)id, arg->cs_version && (arg->flags & 1) ? "copy" : "build",
        arg->algorithm, SIGN_MS(cpu_time), SIGN_MS(queue_time), SIGN_MS(page_fault_time),
        SIGN_MS(lock_contention_time), b->queued - a->queued, b->completed - a->completed,
        b->syncs - a->syncs);
#undef SIGN_MS
    if (n > 0 && (size_t)n < sizeof line)
        zx_debug_write(line, (size_t)n);
}

// Slow-only traces miss the long tail of tiny libraries. Counters are
// cumulative per workload, with approximate boundaries across concurrent
// callers. Thread runtime covers the ioctl only, excluding preparation.
static void sign_stage(const struct fl_sign_arg *arg, const struct sign_window *a,
                       const struct sign_window *b, zx_time_t start, zx_time_t begin,
                       zx_time_t end) {
    static struct stage {
        _Atomic uint64_t bytes, prep, ioctl, cpu, queue, fault, lock;
        _Atomic unsigned valid, count;
    } stages[2][3];
    unsigned copy = arg->cs_version && (arg->flags & 1);
    unsigned bin = arg->data_size <= 4096 ? 0 : arg->data_size <= 65536 ? 1 : 2;
    struct stage *s = &stages[copy][bin];
#define ADD_STAGE(k, v) atomic_fetch_add_explicit(&s->k, (v), memory_order_relaxed)
    ADD_STAGE(bytes, arg->data_size);
    ADD_STAGE(prep, begin - start);
    ADD_STAGE(ioctl, end - begin);
    if (a->valid && b->valid &&
        b->runtime.cpu_time >= a->runtime.cpu_time &&
        b->runtime.queue_time >= a->runtime.queue_time &&
        b->runtime.page_fault_time >= a->runtime.page_fault_time &&
        b->runtime.lock_contention_time >= a->runtime.lock_contention_time) {
        ADD_STAGE(cpu, b->runtime.cpu_time - a->runtime.cpu_time);
        ADD_STAGE(queue, b->runtime.queue_time - a->runtime.queue_time);
        ADD_STAGE(fault, b->runtime.page_fault_time - a->runtime.page_fault_time);
        ADD_STAGE(lock, b->runtime.lock_contention_time - a->runtime.lock_contention_time);
        ADD_STAGE(valid, 1);
    }
    unsigned n = ADD_STAGE(count, 1) + 1;
#undef ADD_STAGE
    if ((n & (n - 1)) && n % 256)
        return;
    char line[288];
#define STAGE_US(k) ((unsigned long long)atomic_load(&s->k) / 1000)
    int len = snprintf(line, sizeof line,
        "FL_SIGN_STAGE ms=%lld tree=%s bin=%s n=%u bytes=%llu prep_us=%llu ioctl_us=%llu "
        "valid=%u cpu_us=%llu queue_us=%llu fault_us=%llu lock_us=%llu\n",
        (long long)end / 1000000, copy ? "copy" : "build",
        bin == 0 ? "le4k" : bin == 1 ? "le64k" : "gt64k", n,
        (unsigned long long)atomic_load(&s->bytes), STAGE_US(prep), STAGE_US(ioctl),
        atomic_load(&s->valid), STAGE_US(cpu), STAGE_US(queue), STAGE_US(fault),
        STAGE_US(lock));
#undef STAGE_US
    if (len > 0 && (size_t)len < sizeof line)
        zx_debug_write(line, (size_t)len);
}

static zx_handle_t pressure_server;
void fl_bundle_pressure_bind(zx_handle_t server) {
    __atomic_store_n(&pressure_server, server, __ATOMIC_RELEASE);
}

// Hub bundle-cache pressure is a lightweight small-lane cap. Use available
// memory (bare free + Zircon current reclaimable VMO bytes) rather than bare
// free_bytes which Zircon pins near its low watermark (~50-100 MiB) under load,
// causing low=1 to latch forever even with 4-6 GiB reclaimable VMO.
#define FL_CACHE_PRESSURE_TRIGGER_BYTES (2048ULL << 20)
#define FL_CACHE_PRESSURE_RECOVER_BYTES (3072ULL << 20)
static void bundle_pressure_update(uint64_t avail_bytes) {
    static int low;
    int desired = avail_bytes < (low ? FL_CACHE_PRESSURE_RECOVER_BYTES : FL_CACHE_PRESSURE_TRIGGER_BYTES);
    if (low == desired)
        return;
    zx_handle_t server = __atomic_load_n(&pressure_server, __ATOMIC_ACQUIRE);
    if (server && !zx_object_signal_peer(server, ZX_USER_SIGNAL_0 | ZX_USER_SIGNAL_1,
                                         desired ? ZX_USER_SIGNAL_0 : ZX_USER_SIGNAL_1))
        low = desired;
}

static int shrink_started;
static unsigned long (*shrink_invalidate_mapping)(void *, unsigned long, unsigned long);

struct fl_mem_shrink_scan {
    unsigned long max_pages;
    unsigned long pages;
    unsigned long hot_keep;
    int protect_hot;
};
static struct fl_mem_shrink_scan shrink_scan;
static _Atomic zx_time_t last_bulk_io;

static void fl_mem_shrink_probe(void *data, void *inode, void *unused_nr) {
    struct fl_mem_shrink_scan *scan = data;
    (void)unused_nr;
    // On CONFIG_LIBLINUX drop_pagecache_sb does NOT call invalidate_mapping_pages
    // itself (verified in target vmlinux: it only calls
    // __traceiter_ldk_rvh_invalidate_mapping_pages_nr); this probe performs the
    // invalidation. Skipping hot inodes here therefore protects their clean
    // page-cache pages without affecting any other reclaim path. Emergency
    // shrink rounds below 512 MiB free leave protect_hot=0.
    if (!scan || !inode || scan->pages >= scan->max_pages || !shrink_invalidate_mapping)
        return;
    if (scan->protect_hot && fl_hot_inode(inode, zx_clock_get_monotonic())) {
        ++scan->hot_keep;
        return;
    }
    void *mapping = *(void **)((char *)inode + FL_OFF_INODE_MAPPING);
    if (mapping)
        scan->pages += shrink_invalidate_mapping(mapping, 0, (unsigned long)-1);
}

static int fl_mem_shrink_main(void *arg) {
    void *kernel = arg;
    void (*iterate_supers)(void (*)(void *, void *), void *) = dlsym(kernel, "iterate_supers");
    void (*drop_pagecache)(void *, void *) = dlsym(kernel, "drop_pagecache_sb");
    int (*tp_register)(void *, void *, void *) = dlsym(kernel, "tracepoint_probe_register");
    void *tp = dlsym(kernel, "__tracepoint_ldk_rvh_invalidate_mapping_pages_nr");
    shrink_invalidate_mapping = dlsym(kernel, "invalidate_mapping_pages");
    if (!iterate_supers || !drop_pagecache || !tp_register || !tp || !shrink_invalidate_mapping) {
        const char msg[] = "FL_GUEST_SHRINK disabled missing-symbol\n";
        zx_debug_write(msg, sizeof msg - 1);
        return 0;
    }
    // Never unregistered: the worker never exits and this hook has no other
    // caller in guest.so, avoiding unregister-versus-RCU races entirely.
    if (tp_register(tp, (void *)fl_mem_shrink_probe, &shrink_scan)) {
        const char msg[] = "FL_GUEST_SHRINK disabled probe-register-failed\n";
        zx_debug_write(msg, sizeof msg - 1);
        return 0;
    }
    const char started_msg[] = "FL_GUEST_SHRINK started\n";
    zx_debug_write(started_msg, sizeof started_msg - 1);
    struct fl_shrink_policy policy;
    fl_shrink_policy_init(&policy);
    unsigned wait_ms = 10000;
    zx_time_t next_report = 0, next_drain = 0;
    struct fl_idle_pressure idle_pressure = {0};
    for (;;) {
        zx_nanosleep(zx_clock_get_monotonic() + (zx_time_t)wait_ms * 1000000ULL);
        wait_ms = 3000;
        uint64_t free_before = 0, reclaim_vmo = 0;
        if (fl_core_mem_reclaim_stats(&free_before, &reclaim_vmo))
            continue;
        uint64_t avail_before = reclaim_vmo > UINT64_MAX - free_before ?
            UINT64_MAX : free_before + reclaim_vmo;
        uint64_t headroom = fl_cache_headroom(free_before, reclaim_vmo);
        bundle_pressure_update(headroom);
        wait_ms = fl_shrink_poll_ms(free_before);
        pager_pressure(free_before);
        zx_time_t now = zx_clock_get_monotonic();
        if (now >= next_report) {
            next_report = now + 3000000000LL;
            uint64_t vmo_b = 0, recl_b = 0, vol_used = 0;
            struct kernel_path vroot;
            struct guest_statfs vst = {0};
            fl_core_mem_vmo_stats(&vmo_b, &recl_b);
            if (!fs.kern_path("/fl-volume", 1, &vroot)) {
                if (!fs.vfs_statfs(&vroot, &vst) && vst.bsize)
                    vol_used = (vst.blocks >= vst.bfree ? vst.blocks - vst.bfree : 0) * vst.bsize >> 20;
                fs.path_put(&vroot);
            }
            char rl[224];
            int rn = snprintf(rl, sizeof rl, "FL_RAM_STAT at_ms=%lld free_mib=%llu vmo_mib=%llu recl_mib=%llu ram_used_mib=%llu vol_used_mib=%llu avail_mib=%llu\n",
                              (long long)zx_clock_get_monotonic() / 1000000,
                              (unsigned long long)(free_before >> 20),
                              (unsigned long long)(vmo_b >> 20), (unsigned long long)(recl_b >> 20),
                              (unsigned long long)((uint64_t)fl_ram_used_pages() * 4096ULL >> 20),
                              (unsigned long long)vol_used, (unsigned long long)(avail_before >> 20));
            if (rn > 0 && (size_t)rn < sizeof rl)
                zx_debug_write(rl, (size_t)rn);
        }
        int regular = fl_shrink_policy_should_run(&policy, free_before, reclaim_vmo);
        int physical = !regular && fl_idle_scan_due(&idle_pressure, free_before, now);
        int drained_now = 0;
        if (!regular && !physical) {
            unsigned target = fl_idle_target(free_before);
            if (target && now >= next_drain) {
                size_t used = fl_ram_used_pages();
                (void)fl_reclaim_pages(NULL, target);
                unsigned released = target - fl_shrink_remaining(target, used, fl_ram_used_pages());
                idle_pressure.exhausted = fl_idle_shortfall(target, released);
                next_drain = zx_clock_get_monotonic() + (released ? 1000000000LL : 6000000000LL);
                char msg[112];
                snprintf(msg, sizeof msg, "FL_IDLE_DRAIN free_mib=%llu target=%u net_pages=%u\n",
                         (unsigned long long)(free_before >> 20), target, released);
                zx_debug_write(msg, strlen(msg));
                if (idle_pressure.exhausted &&
                    !fl_core_mem_reclaim_stats(&free_before, &reclaim_vmo) &&
                    fl_idle_scan_due(&idle_pressure, free_before, zx_clock_get_monotonic())) {
                    physical = drained_now = 1;
                    avail_before = reclaim_vmo > UINT64_MAX - free_before ?
                        UINT64_MAX : free_before + reclaim_vmo;
                }
            }
            if (!physical)
                continue;
        }
        idle_pressure.exhausted = 0;
        if (physical) {
            policy.in_round = 1;
            policy.target_pages = 2 * FL_SHRINK_TARGET_MIN_PAGES;
        }
        shrink_scan.pages = 0;
        shrink_scan.hot_keep = 0;
        shrink_scan.protect_hot = free_before >= FL_SHRINK_EMERGENCY_BYTES;
        zx_time_t begin = zx_clock_get_monotonic();
        char line[320];
        snprintf(line, sizeof line, "FL_SHRINK_BEGIN at_ms=%lld free_mib=%llu reclaim_mib=%llu physical=%d\n",
                 (long long)begin / 1000000, (unsigned long long)free_before >> 20,
                 (unsigned long long)reclaim_vmo >> 20, physical);
        zx_debug_write(line, strlen(line));
        atomic_store(&volume_trace.shrink_ns, begin);
        // Release idle allocator reserves before evicting clean file data.
        // r47 reached a 128 MiB target after invalidating only 17 MiB,
        // so the bulk of the release was already available to the allocator.
        size_t used = fl_ram_used_pages();
        // The immediate shortfall path just drained the allocator. Avoid
        // taking scan_lock twice before attempting file-cache reclamation.
        if (!drained_now)
            (void)fl_reclaim_pages(NULL, policy.target_pages);
        zx_time_t drained = zx_clock_get_monotonic();
        shrink_scan.max_pages = fl_shrink_remaining(policy.target_pages, used, fl_ram_used_pages());
        unsigned long idle = policy.target_pages - shrink_scan.max_pages;
        if (shrink_scan.max_pages &&
            !volume_keep_bulk(free_before, zx_clock_get_monotonic(), atomic_load(&last_bulk_io)))
            iterate_supers(drop_pagecache, NULL);
        unsigned long remaining = shrink_scan.max_pages;
        shrink_scan.max_pages = 0; // Keep the hook inactive between shrink rounds.
        zx_time_t scanned = zx_clock_get_monotonic();
        if (shrink_scan.pages)
            (void)fl_reclaim_pages(NULL, remaining);
        size_t left = fl_ram_used_pages();
        unsigned long reclaimed = used > left ? used - left : 0;
        atomic_store(&volume_trace.shrink_ns, 0);
        uint64_t free_after = free_before, reclaim_after = reclaim_vmo;
        (void)fl_core_mem_reclaim_stats(&free_after, &reclaim_after);
        uint64_t avail_after = reclaim_after > UINT64_MAX - free_after ?
            UINT64_MAX : free_after + reclaim_after;
        unsigned target_pages = policy.target_pages;
        wait_ms = fl_shrink_policy_finish(&policy, avail_before, avail_after, reclaimed);
        if (physical) {
            zx_time_t end = zx_clock_get_monotonic();
            fl_idle_scan_done(&idle_pressure, end, reclaimed);
            next_drain = end + 1000000000LL;
            wait_ms = fl_shrink_poll_ms(free_after);
        }
        int n = snprintf(line, sizeof line,
                         "FL_GUEST_SHRINK free_mib=%llu before_mib=%llu after_mib=%llu reclaimed_pages=%lu cache_pages=%lu target_pages=%u wait_ms=%u scan_ms=%lld release_ms=%lld idle_pages=%lu drain_ms=%lld hot_keep=%lu avail_mib=%llu\n",
                         (unsigned long long)(free_after >> 20), (unsigned long long)(free_before >> 20),
                         (unsigned long long)(free_after >> 20), reclaimed, shrink_scan.pages,
                         target_pages, wait_ms, (long long)(scanned - drained) / 1000000,
                         (long long)(zx_clock_get_monotonic() - scanned) / 1000000, idle,
                         (long long)(drained - begin) / 1000000, shrink_scan.hot_keep,
                         (unsigned long long)(avail_after >> 20));
        if (n > 0 && (size_t)n < sizeof line)
            zx_debug_write(line, n);
    }
}

static void fl_mem_shrink_start(void *kernel) {
    if (!kernel)
        return;
    int expected = 0;
    if (!__atomic_compare_exchange_n(&shrink_started, &expected, 1, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return;
    volume_trace_start(kernel);
    void *(*create_kthread)(int (*)(void *), void *, int, const char *, ...) =
        dlsym(kernel, "kthread_create_on_node");
    int (*wake_up)(void *) = dlsym(kernel, "wake_up_process");
    if (!create_kthread || !wake_up)
        return;
    // A guest kthread (not a plain pthread) owns a task_struct so current,
    // activation_task and cond_resched work. Created once on the kernel init
    // thread; never runs inside fl_volume_io or under any volume lock.
    void *task = create_kthread(fl_mem_shrink_main, kernel, -1, "fl-mem-shrink");
    if (!task || (uintptr_t)task >= (uintptr_t)-4095UL) {
        char line[96];
        int n = snprintf(line, sizeof line, "FL_GUEST_SHRINK disabled kthread-rc=%ld\n",
                         task ? (long)task : -22L);
        if (n > 0 && (size_t)n < sizeof line)
            zx_debug_write(line, n);
        return;
    }
    wake_up(task);
}
#endif
int fl_volume_mount(void *kernel, const unsigned char *image, size_t size) {
    if (mounted || private_mounted)
        return -EBUSY;
    if (!kernel)
        return -EINVAL;
    vol_quota_kernel = kernel;
    hg_volume_bind(kernel);
    bbox_volume_bind(kernel);
    unsigned long *capacity = dlsym(kernel, "rd_size");
    if (!capacity || *capacity != FL_VOLUME_BLOCKS * 4UL)
        return -EINVAL;
#ifdef FL_FSCRYPT_RESTART
    struct volume_image install = {ext4_start, (uintptr_t)ext4_end - (uintptr_t)ext4_start, 0};
    struct volume_image data = {image, size, 0};
#else
    struct volume_image install = {image, size, 0};
    struct volume_image data = {fl_private_start, (uintptr_t)fl_private_end - (uintptr_t)fl_private_start, 0};
#endif
    int valid = volume_image_check(&install, FL_VOLUME_BLOCKS, 0);
    if (valid)
        return valid;
    // Legacy comparison kernels have no fscrypt. Never claim encrypted
    // storage on their single, verity-only filesystem.
    int enabled = dlsym(kernel, "fscrypt_ioctl_set_policy") != NULL;
#ifdef FL_FSCRYPT_PROBE
    if (!enabled)
        return -ENOSYS;
#endif
    if (enabled) {
        fscrypt_read_policy = dlsym(kernel, "fscrypt_ioctl_get_policy_ex");
        if (!fscrypt_read_policy || bind_crypt_ops(kernel))
            return -ENOSYS;
        valid = volume_image_check(&data, FL_PRIVATE_BLOCKS, 1);
        if (report("fscrypt-feature", valid))
            return valid;
    }
#define API(name, result, args) if (!(fs.name = dlsym(kernel, #name))) return -ENOSYS
    API(init_mkdir, int, (const char *, unsigned short));
    API(init_mount, int, (const char *, const char *, const char *, unsigned long, void *));
    API(init_umount, int, (const char *, int));
    API(kern_path, int, (const char *, unsigned, struct kernel_path *));
    API(path_put, void, (struct kernel_path *));
    API(ext4_fileattr_get, int, (void *, void *));
    API(vfs_statfs, int, (const struct kernel_path *, struct guest_statfs *));
    API(vfs_getattr, int, (const struct kernel_path *, void *, unsigned, unsigned));
    API(file_open_root, void *, (const struct kernel_path *, const char *, int, unsigned short));
    API(bdev_open_by_dev, struct handle *, (unsigned, unsigned, void *, const void *));
    API(bdev_release, void, (struct handle *));
    API(set_blocksize, int, (void *, int));
    API(__bread_gfp, struct buffer *, (void *, uint64_t, unsigned, unsigned));
    API(mark_buffer_dirty, void, (struct buffer *));
    API(sync_dirty_buffer, int, (struct buffer *));
    API(__brelse, void, (struct buffer *));
    API(vfs_write, long, (void *, const void *, size_t, int64_t *));
    API(vfs_read, long, (void *, void *, size_t, int64_t *));
    API(kernel_read, long, (void *, void *, size_t, int64_t *));
    added_pages = used_pages = 0;
    buddy_free_pages = dlsym(kernel, "vm_zone_stat");
    API(try_to_free_pages, unsigned long, (void *, int, unsigned, void *));
    API(kernel_write, long, (void *, const void *, size_t, int64_t *));
    API(vfs_fsync, int, (void *, int));
    fs.sync_file_range = dlsym(kernel, "sync_file_range");
    fs.file_write_and_wait_range = dlsym(kernel, "file_write_and_wait_range");
    API(fsverity_ioctl_measure, int, (void *, void *));
    fs.fsverity_ioctl_enable_code_sign = dlsym(kernel, "fsverity_ioctl_enable_code_sign");
    fs.sha256 = dlsym(kernel, "sha256");
    fs.key_lookup = dlsym(kernel, "key_lookup");
    fs.key_create = dlsym(kernel, "key_create");
    fs.key_unlink = dlsym(kernel, "key_unlink");
    fs.key_put = dlsym(kernel, "key_put");
    fs.key_validate = dlsym(kernel, "key_validate");
    fs.x509_cert_parse = dlsym(kernel, "x509_cert_parse");
    fs.x509_free_certificate = dlsym(kernel, "x509_free_certificate");
    fs.fl_code_sign_ready = dlsym(kernel, "fl_code_sign_ready");
    if (fs.fl_code_sign_ready && fs.fsverity_ioctl_enable_code_sign && fs.fl_code_sign_ready()) {
        static const char ready[] = "FL_SIGN_HOOKS ready=1\n";
        zx_debug_write(ready, sizeof ready - 1);
    }
    API(fsverity_ioctl_enable, int, (void *, const void *));
    API(__fput_sync, void, (void *));
    API(mnt_want_write, int, (void *));
    API(mnt_drop_write, void, (void *));
    API(kern_path_locked, void *, (const char *, struct kernel_path *));
    API(done_path_create, void, (struct kernel_path *, void *));
    API(vfs_unlink, int, (void *, void *, void *, void **));
    API(vfs_rmdir, int, (void *, void *, void *));
    API(vfs_setxattr, int, (void *, void *, const char *, const void *, size_t, int));
    API(vfs_getxattr, long, (void *, void *, const char *, void *, size_t));
    API(init_chown, int, (const char *, unsigned, unsigned, int));
    API(init_chmod, int, (const char *, unsigned short));
    API(do_truncate, int, (void *, void *, int64_t, unsigned, void *));
    API(getname_kernel, void *, (const char *));
    API(putname, void, (void *));
    API(do_renameat2, int, (int, void *, int, void *, unsigned));
    API(notify_change, int, (void *, void *, void *, void *));
    API(vfs_listxattr, long, (void *, char *, size_t));
    API(vfs_removexattr, int, (void *, void *, const char *));
    API(ktime_get_real_ts64, void, (int64_t *));
    API(vfs_readlink, int, (void *, char *, int));
#undef API
    identity_map = dlsym(kernel, "nop_mnt_idmap");
    if (!identity_map)
        return -ENOSYS;
    unsigned long long allowed = mount_caps;
    if (fs.fl_code_sign_ready && fs.fl_code_sign_ready())
        allowed |= node_caps;
    int rc = fl_caps_domain(supervisor_sid, allowed);
    if (report("domain", rc))
        return rc;
    rc = fl_caps_enter(supervisor_sid, mount_caps);
    if (report("enter", rc))
        return rc;
    rc = prepare(kernel, install.data, install.bytes, install.packed, 0, "/fl-volume", 14);
    if (!rc && enabled) {
        rc = prepare(kernel, data.data, data.bytes, data.packed, 1, "/fl-private", 14);
        report("private-mount", rc);
        if (rc)
            report("install-rollback", fs.init_umount("/fl-volume", 0));
        else
            private_mounted = 1;
    }
#ifndef FL_EXT4_PROBE
    if (!rc) {
        struct volume_image sec = {fl_secure_start,
            (size_t)((uintptr_t)fl_secure_end - (uintptr_t)fl_secure_start), 0};
        int sv = volume_image_check(&sec, FL_EXT4_BLOCKS, 0);
        if (!sv)
            sv = prepare(kernel, sec.data, sec.bytes, sec.packed, 2, "/fl-secure", 6);
        if (!sv)
            sv = secure_ext4_bind();
        if (report("secure-volume", sv) && secure_disk) {
            fs.bdev_release(secure_disk);
            secure_disk = NULL;
        }
    }
#endif
    if (!rc) {
        int err = fs.init_mkdir("/fl-proc", 0700);
        if (!err || err == -EEXIST)
            err = fs.init_mount("proc", "/fl-proc", "proc", 14, NULL);
        proc_ready = !err;
        report("proc-mount", err);
        snapshot_uts(kernel);
        proc_boot_init(kernel, &install);
        report("cmdline-bytes", proc_boot.args_len);
        ue_init(kernel);
        iterate_usb = dlsym(kernel, "iterate_dir");
        link_usb = dlsym(kernel, "init_symlink");
        config_ready = mount_usb_tree("/fl-config", "configfs", 14);
        sys_ready = mount_usb_tree("/fl-sys", "sysfs", 15);
#ifdef FL_CORE_LAUNCH
        int (*supports_policy)(void) = dlsym(kernel, "fl_code_sign_policy_v31");
        if ((allowed & node_caps) && supports_policy && supports_policy()) {
            rc = load_sign_policy(kernel);
            report("sign-policy", rc);
            if (!rc)
                sign_kernel = kernel;
        }
#endif
    }
    fl_caps_leave();
    sign_ready = 0;
    if (!rc && proc_ready && (allowed & node_caps))
        sign_ready = !report("misc-node", prepare_sign_device(kernel));
#ifdef FL_CORE_LAUNCH
    if (!rc)
        rc = load_dev_root();
#endif
    mounted = !rc;
#if defined(FL_CORE_LAUNCH) && defined(FL_VOLUME_SERVER)
    if (!rc)
        fl_mem_shrink_start(kernel);
#endif
    return rc;
}

#ifdef FL_FSCRYPT_PROBE
#include "volume-fscrypt.inc"
#endif

#ifdef FL_CORE_LAUNCH
// Like the inet workers, run in a liblinux task with current and the
// supervisor namespaces. A bare pthread cannot call kernel_recvmsg or VFS.
int fl_volume_kernel_thread(int (*entry)(void *)) {
    int (*spawn)(int (*)(void *), void *, const char *, unsigned long) =
        dlsym(ue.kernel, "kernel_thread");
    return spawn ? spawn(entry, NULL, "fl-volume-ctrl", 0) : -ENOSYS;
}
#endif

#if defined(FL_CORE_LAUNCH) && !defined(FL_EXT4_PROBE)
#include "iz-volume.inc"
#endif

static unsigned io_cache_drain(void);

int fl_volume_unmount(void) {
    if (!mounted)
        return -ENODEV;
    unsigned closed = io_cache_drain();
    if (closed)
        report("cache-closed", (int)closed);
    int first = release_verity_roots();
#if defined(FL_CORE_LAUNCH) && !defined(FL_EXT4_PROBE)
    // Also drop the supervisor file on partial launcher initialization.
    int iz_rc = fl_iz_volume_close();
    if (!first)
        first = iz_rc;
#endif
    int rc = fl_caps_enter(supervisor_sid, mount_caps);
    if (rc)
        return rc;
    for (size_t i = 0; i < sizeof sign_files / sizeof *sign_files; ++i)
        if (sign_files[i].file) {
            long src = sign_device(15, sign_files[i].ticket, 0);
            if (src < 0 && !first)
                first = (int)src;
        }
    for (unsigned i = 0; i < sizeof subscriptions / sizeof *subscriptions; ++i)
        if (subscriptions[i].id) {
            long urc = ue_io(19, subscriptions[i].id, 0, NULL, 0);
            if (urc < 0 && !first)
                first = (int)urc;
        }
    if (config_ready) {
        int mrc = fs.init_umount("/fl-config", 0);
        report("config-unmount", mrc);
        if (!mrc)
            config_ready = 0;
        else if (!first)
            first = mrc;
    }
    if (sys_ready) {
        int mrc = fs.init_umount("/fl-sys", 0);
        report("sys-unmount", mrc);
        if (!mrc)
            sys_ready = 0;
        else if (!first)
            first = mrc;
    }
    if (proc_ready) {
        int mrc = fs.init_umount("/fl-proc", 0);
        report("proc-unmount", mrc);
        if (!mrc)
            proc_ready = 0;
        else if (!first)
            first = mrc;
    }
    if (private_mounted) {
        int mrc = fs.init_umount("/fl-private", 0);
        report("private-unmount", mrc);
        if (!mrc)
            private_mounted = 0;
        else if (!first)
            first = mrc;
    }
    {
        int mrc = fs.init_umount("/fl-volume", 0);
        report("main-unmount", mrc);
        if (mrc && !first)
            first = mrc;
    }
#ifndef FL_EXT4_PROBE
    if (secure_mounted) {
        sec_ext4_close_all();
        int sr = fs.init_umount("/fl-secure", 0);
        report("secure-unmount", sr);
        if (!sr) {
            secure_mounted = 0;
            secure_mnt = NULL;
        } else if (!first) {
            first = sr;
        }
    }
    if (secure_disk) {
        fs.bdev_release(secure_disk);
        secure_disk = NULL;
    }
#endif
    fl_caps_leave();
    if (!first)
        mounted = 0;
    return first;
}

// init_unlink calls the liblinux PAL override of do_unlinkat. Instead use
// the native VFS with the private, non-idmapped ext4 mount. This service
// alone owns the mount and serializes all lookups and namespace changes.
static int unlink_object(const char *path, int directory) {
    struct kernel_path root, parent;
    int rc = fs.kern_path(directory ? directory_root() : "/fl-volume", 1, &root);
    if (rc)
        return rc;
    rc = fs.mnt_want_write(root.mount);
    if (!rc) {
        void *child = fs.kern_path_locked(path, &parent);
        rc = file_error(child);
        if (rc) {
            fs.mnt_drop_write(root.mount);
        } else {
            // Huawei 6.6 arm64 dentry.d_inode, as used by kern_path_locked.
            void *dir, *inode;
            memcpy(&dir, (char *)parent.dentry + 0x30, sizeof dir);
            memcpy(&inode, (char *)child + 0x30, sizeof inode);
            rc = !inode ? -ENOENT : directory ? fs.vfs_rmdir(identity_map, dir, child) :
                 fs.vfs_unlink(identity_map, dir, child, NULL);
            // dput, inode_unlock, mnt_drop_write and path_put. The parent
            // is the selected mount root. Object names have no separators.
            fs.done_path_create(&parent, child);
        }
    }
    fs.path_put(&root);
    return rc;
}

// Use the same private file namespace as create, stage, verity and unlink.
// The caller holds a reference to the published generation. No guest path
// component participates in native lookup.
static void file_path(char *path, size_t size, uint64_t id) {
    snprintf(path, size, "/fl-volume/f%016llx", (unsigned long long)id);
}

static long write_label(struct kernel_path *object, const char *key,
                        const void *buf, size_t len, int flags) {
    int rc = fs.mnt_want_write(object->mount);
    if (rc)
        return rc;
    rc = fs.vfs_setxattr(identity_map, object->dentry, key, buf, len, flags);
    fs.mnt_drop_write(object->mount);
    if (rc)
        return rc;
    char actual[FL_VOLUME_LABEL_MAX];
    long n = fs.vfs_getxattr(identity_map, object->dentry, key, actual, sizeof actual);
    if (n < 0)
        return n;
    return (size_t)n == len && !memcmp(buf, actual, len) ? 0 : -EIO;
}

#include "volume-directory.inc"
#include "volume-appkey.inc"

static long label_io(unsigned op, uint64_t id, uint64_t offset, void *buf, size_t len) {
    if (!id)
        return -EINVAL;
    if (op == FL_VOLUME_APP_POLICY) {
        if (!private_mounted || !buf || len != sizeof(struct fl_app_policy) || offset)
            return -EINVAL;
    } else if (op == FL_VOLUME_DIRECTORY_RELABEL) {
        if (!buf || len != sizeof(struct fl_directory_labels) || offset > 1)
            return -EINVAL;
    } else if (offset > (op == FL_VOLUME_FILE_SETLABEL ? 2u : 0u) ||
               (op == 31 ? len != 0 : !buf || !len || len > FL_VOLUME_LABEL_MAX))
        return -EINVAL;
    int regular = op == FL_VOLUME_FILE_SETLABEL || op == FL_VOLUME_FILE_GETLABEL;
    int set = op == 30 || op == FL_VOLUME_FILE_SETLABEL;
    if ((set || op == FL_VOLUME_DIRECTORY_INSPECT) && (len < 2 || strnlen(buf, len) != len - 1))
        return -EINVAL;
    char path[48];
    if (regular)
        file_path(path, sizeof path, id);
    else
        snprintf(path, sizeof path, "%s/d%016llx", directory_root(), (unsigned long long)id);
    if (op == FL_VOLUME_DIRECTORY_INSPECT && !private_mounted)
        return -EOPNOTSUPP;
    if (op == 31)
        return unlink_object(path, 1);
    // Only the initial directory publication creates an inode.
    if (op == 30) {
        int err = fs.init_mkdir(path, 0700);
        if (err)
            return err;
    }
    struct kernel_path object;
    long rc = fs.kern_path(path, 0, &object);
    if (!rc) {
        // Huawei 6.6 arm64 kstat starts with u32 result_mask, umode_t mode.
        // Check STATX_TYPE on the same no-follow dentry used for both calls.
        uint64_t stat[32] = {0};
        rc = fs.vfs_getattr(&object, stat, 1, 0);
        uint16_t mode;
        memcpy(&mode, (char *)stat + sizeof(uint32_t), sizeof mode);
        if (!rc && (mode & 0170000) != (regular ? 0100000 : 0040000))
            rc = -EINVAL;
        if (!rc && op == FL_VOLUME_APP_POLICY) {
            struct fl_app_policy request;
            memcpy(&request, buf, sizeof request);
            rc = app_policy(&object, id, &request);
        } else if (!rc && op == FL_VOLUME_DIRECTORY_INSPECT) {
            rc = inspect_directory(&object, buf, len);
        } else if (!rc && op == FL_VOLUME_DIRECTORY_RELABEL) {
            struct fl_directory_labels labels;
            memcpy(&labels, buf, sizeof labels);
            rc = replace_directory_label(&object, &labels, offset);
        } else if (!rc) {
            const char *key = "security.selinux";
            rc = set ? write_label(&object, key, buf, len, (int)offset) :
                       fs.vfs_getxattr(identity_map, object.dentry, key, buf, len);
        }
        fs.path_put(&object);
    }
    if (rc && op == 30)
        unlink_object(path, 1);
    return rc;
}

// Huawei 6.6 include/uapi/linux/fsverity.h. Only the supervisor constructs
// this structure. Pointers are valid for the synchronous ioctl only.
struct native_enable {
    uint32_t version, algorithm, block_size, salt_size;
    uint64_t salt_ptr;
    uint32_t sig_size, reserved1;
    uint64_t sig_ptr, reserved2[11];
};
_Static_assert(sizeof(struct native_enable) == 128 &&
               offsetof(struct native_enable, sig_ptr) == 32, "fsverity_enable_arg");

// proc_create_seq uses the proc read method, not a kernel_read iterator.
// Only the root-owned fs-verity keyring metadata may leave the supervisor.
static long verity_listing(void *buf) {
    if (!proc_ready)
        return -ENODEV;
    struct kernel_path root;
    int rc = fs.kern_path("/fl-proc", 1, &root);
    if (rc)
        return rc;
    void *file = fs.file_open_root(&root, "keys", 0, 0);
    fs.path_put(&root);
    long result = file_error(file);
    if (result)
        return result;
    int64_t pos = 0;
    char chunk[1024], line[FL_PROC_LINE];
    size_t used = 0;
    result = -EOVERFLOW;
    while (pos < 65536) {
        long n = fs.vfs_read(file, chunk, sizeof chunk, &pos);
        if (n <= 0) {
            result = n ? n : -ENOENT;
            break;
        }
        for (long i = 0; i < n; ++i) {
            if (used < sizeof line)
                line[used++] = chunk[i];
            if (chunk[i] != '\n')
                continue;
            if (used < sizeof line) {
                line[used] = 0;
                unsigned serial, refs, perm, uid, gid;
                char flags[8], expiry[16], type[10], name[32], count[16];
                int end = 0;
                if (sscanf(line, "%8x %7s %u %15s %8x %u %u %9s %31s %15s%n",
                           &serial, flags, &refs, expiry, &perm, &uid, &gid, type, name, count,
                           &end) == 10 && end + 1 == (int)used && !uid && !gid &&
                    !strcmp(type, "keyring") && !strcmp(name, ".fs-verity:") &&
                    (!strcmp(count, "empty") || strspn(count, "0123456789") == strlen(count))) {
                    memcpy(buf, line, used);
                    result = used;
                    goto done;
                }
            }
            used = 0;
        }
    }
done:
    fs.__fput_sync(file);
    return result;
}

// Only the boot supervisor can request the fixed post-fs-data transition.
// Verify the effective value through procfs, including on repeated writes.
static long verity_policy(int enable, char *value) {
    if (!proc_ready)
        return -ENODEV;
    struct kernel_path root;
    int rc = fs.kern_path("/fl-proc", 1, &root);
    if (rc)
        return rc;
    void *f = fs.file_open_root(&root, "sys/fs/verity/require_signatures", enable ? 2 : 0, 0);
    fs.path_put(&root);
    long err = file_error(f);
    if (err)
        return err;
    int64_t pos = 0;
    if (enable) {
        long written = fs.vfs_write(f, "1", 1, &pos);
        if (written != 1)
            err = written < 0 ? written : -EIO;
    }
    if (!err) {
        pos = 0;
        long n = fs.vfs_read(f, value, 2, &pos);
        if (n != 2 || value[1] != '\n' ||
            (value[0] != '1' && (enable || value[0] != '0')))
            err = n < 0 ? n : -EIO;
    }
    fs.__fput_sync(f);
    if (enable)
        report("policy-enforce", err);
    return err;
}

#include "verity-root.inc"
#include "sign-chain.inc"

// Allowlisted /fl-proc access indexed by pe_nodes slot + 1. Userspace never
// supplies a path to the supervisor; only table entries with vol_rel exist.
static long proc_vol_read(uint64_t id, uint64_t offset, void *buf, size_t len) {
    if (!proc_ready || !id || id > PE_N_COUNT || !buf || !len || len > FL_PROC_PAGE ||
        offset > 16u * 1024 * 1024)
        return -EINVAL;
    const struct proc_ext_node *nd = &pe_nodes[id - 1];
    if (!nd->vol_rel)
        return -ENODEV;
    struct kernel_path root;
    int rc = fs.kern_path("/fl-proc", 1, &root);
    if (rc)
        return rc;
    // O_NONBLOCK (0x800) keeps /fl-proc/kmsg from blocking the volume worker.
    void *file = fs.file_open_root(&root, nd->vol_rel, 0x800, 0);
    fs.path_put(&root);
    long err = file_error(file);
    if (err)
        return err;
    int64_t pos = (int64_t)offset;
    long n = fs.vfs_read(file, buf, len, &pos);
    fs.__fput_sync(file);
    if (n == -EAGAIN)
        return 0;
    return n < 0 ? n : (n <= (long)len ? n : -EIO);
}

static long proc_vol_write(uint64_t id, const void *buf, size_t len) {
    if (!proc_ready || !id || id > PE_N_COUNT || !buf || !len || len > FL_PROC_PAGE)
        return -EINVAL;
    const struct proc_ext_node *nd = &pe_nodes[id - 1];
    if (!nd->vol_rel || (nd->kind != PE_U32 && nd->kind != PE_I32 && nd->kind != PE_U64))
        return -EOPNOTSUPP;
    struct kernel_path root;
    int rc = fs.kern_path("/fl-proc", 1, &root);
    if (rc)
        return rc;
    void *file = fs.file_open_root(&root, nd->vol_rel, 1, 0); // O_WRONLY, fresh pos=0
    fs.path_put(&root);
    long err = file_error(file);
    if (err)
        return err;
    int64_t pos = 0;
    long n = fs.vfs_write(file, buf, len, &pos);
    fs.__fput_sync(file);
    return n < 0 ? n : (n == (long)len ? 0 : -EIO);
}

#include "volume-sync.inc"
#ifndef FL_EXT4_PROBE
static pthread_mutex_t sec_io_mu = PTHREAD_MUTEX_INITIALIZER;
#endif
static pthread_mutex_t vol_misc_mu;
static pthread_once_t vol_misc_once = PTHREAD_ONCE_INIT;
static void vol_misc_init(void) {
    pthread_mutexattr_t a;
    if (pthread_mutexattr_init(&a) == 0) {
        pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&vol_misc_mu, &a);
        pthread_mutexattr_destroy(&a);
    } else {
        pthread_mutex_init(&vol_misc_mu, NULL);
    }
}
static void vol_misc_unlock_direct(void *p) {
    pthread_mutex_t *m = *(pthread_mutex_t *const *)p;
    if (m)
        pthread_mutex_unlock(m);
}
#define VOL_MISC_LOCK_BLOCK() \
    pthread_once(&vol_misc_once, vol_misc_init); \
    pthread_mutex_lock(&vol_misc_mu); \
    pthread_mutex_t *vol_misc_lock __attribute__((cleanup(vol_misc_unlock_direct), unused)) = &vol_misc_mu

static uint64_t io_cache_hits, io_cache_misses;

static long io_cached_rw(unsigned op, uint64_t id, uint64_t offset, void *buf, size_t len) {
    if (!len)
        return 0;
#if defined(FL_CORE_LAUNCH) && defined(FL_VOLUME_SERVER)
    if (len >= (128u << 10) && offset >= (8u << 20))
        atomic_store(&last_bulk_io, zx_clock_get_monotonic());
#endif
    volume_io_phase = 1;
    if (op == 2)
        grow_file_pool(offset + len);
    else if (op == 3)
        grow_io_pool(op, len);
    volume_io_phase = 2;
    pthread_once(&io_cache_once, io_cache_init);
    size_t index = io_cache_index(id, op);
    int64_t pos = (int64_t)offset;
    // The per-worker writer belongs to an unpublished combined store.
    // Keep its errseq cursor across windows, even if cache slots collide.
    if (op == 2 && staged_writer.file && staged_writer.id == id) {
        volume_io_phase = 4;
        long rc = fs.kernel_write(staged_writer.file, buf, len, &pos);
        if (rc > 0)
            volume_note_hot_io(staged_writer.file, op, (size_t)rc);
        return rc;
    }
    pthread_mutex_lock(&io_cache[index].lock);
    if (io_cache[index].file && io_cache[index].id == id && io_cache[index].op == op) {
        void *file = io_cache[index].file;
        volume_io_phase = 4;
        long rc = op == 3 ? fs.kernel_read(file, buf, len, &pos) :
                            fs.kernel_write(file, buf, len, &pos);
        if (rc > 0)
            volume_note_hot_io(file, op, (size_t)rc);
        pthread_mutex_unlock(&io_cache[index].lock);
        unsigned long long n = __atomic_add_fetch(&io_cache_hits, 1, __ATOMIC_RELAXED);
        if (!(n & (n - 1))) {
            char text[112];
            int m = snprintf(text, sizeof text, "FL_VOLUME_IO_CACHE hits=%llu misses=%llu\n",
                             n, (unsigned long long)__atomic_load_n(&io_cache_misses, __ATOMIC_RELAXED));
            if (m > 0)
                zx_debug_write(text, (size_t)m < sizeof text ? (size_t)m : sizeof text - 1);
        }
        return rc;
    }
    pthread_mutex_unlock(&io_cache[index].lock);
    volume_io_phase = 3;
    __atomic_add_fetch(&io_cache_misses, 1, __ATOMIC_RELAXED);

    char path[40];
    file_path(path, sizeof path, id);
    struct kernel_path root;
    void *f = NULL;
    long err = fs.kern_path("/fl-volume", 1, &root);
    if (!err) {
        void *opened = fs.file_open_root(&root, path + sizeof("/fl-volume/") - 1,
                                         0100000 | (op == 3 ? 0 : 1), 0);
        fs.path_put(&root);
        err = file_error(opened);
        if (!err)
            f = opened;
    }
    if (err)
        return err;

    volume_io_phase = 2;
    pthread_mutex_lock(&io_cache[index].lock);
    void *old = io_cache[index].file;
    io_cache[index].file = f;
    io_cache[index].id = id;
    io_cache[index].op = op;
    pos = (int64_t)offset;
    volume_io_phase = 4;
    long rc = op == 3 ? fs.kernel_read(f, buf, len, &pos) :
                        fs.kernel_write(f, buf, len, &pos);
    if (rc > 0)
        volume_note_hot_io(f, op, (size_t)rc);
    pthread_mutex_unlock(&io_cache[index].lock);
    volume_io_phase = 5;
    if (old)
        fs.__fput_sync(old);
    return rc;
}

#define VOL_MISC_LOCK_UNUSED() ((void)0)

long fl_volume_io(unsigned op, uint64_t id, uint64_t offset, void *buf, size_t len) {
    if (!mounted)
        return -ENODEV;
    if (op == FL_VOLUME_QUOTACTL) {
        VOL_MISC_LOCK_BLOCK();
        return fl_volume_quotactl_op(buf, len);
    }
#ifndef FL_EXT4_PROBE
    if (fl_ext4_op_known(op)) {
        // secure-ext4 sec_slots table is single-owner mutable state without
        // internal locks; serialize all secure_ext4_io calls across workers.
        pthread_mutex_lock(&sec_io_mu);
        long rc = secure_ext4_io(op, id, offset, buf, len);
        pthread_mutex_unlock(&sec_io_mu);
        return rc;
    }
#endif
    if (op == FL_VOLUME_CRYPT && id <= UINT32_MAX && fl_app_command(id)) {
        if (!buf || len != sizeof(struct fl_crypt_packet) || offset)
            return -EINVAL;
        struct fl_crypt_packet packet;
        memcpy(&packet, buf, sizeof packet);
        fl_crypt_clear(buf, len);
        return app_register(id, &packet);
    }
    if (op == FL_VOLUME_CRYPT)
        return volume_crypt(id, offset, buf, len);
#ifdef FL_EXT4_PROBE
    if (op == 20 && id == 1 && !offset && !len)
        return ue_probe_device();
#endif
    if ((op >= 30 && op <= FL_VOLUME_FILE_GETLABEL) || op == FL_VOLUME_DIRECTORY_RELABEL ||
        op == FL_VOLUME_DIRECTORY_INSPECT || op == FL_VOLUME_APP_POLICY)
        return label_io(op, id, offset, buf, len);
    if (op == 27) {
        if (id != 1 || offset || !buf || len != sizeof(uint64_t))
            return -EINVAL;
        struct kernel_path root;
        int rc = fs.kern_path("/fl-volume", 1, &root);
        if (rc)
            return rc;
        // Linux 6.6 arm64 kstatfs shares the 120-byte statfs64 layout.
        struct guest_statfs st = {0};
        rc = fs.vfs_statfs(&root, &st);
        fs.path_put(&root);
        if (rc)
            return rc;
        if (!st.bsize || st.bavail > UINT64_MAX / st.bsize)
            return -EOVERFLOW;
        if (st.bsize != 4096 || st.bfree > st.blocks || st.blocks > FL_VOLUME_BLOCKS)
            return -EIO;
        used_pages = st.blocks - st.bfree;
        uint64_t available = st.bavail * st.bsize;
        memcpy(buf, &available, sizeof available);
        return 0;
    }
    // Infrequent global control tables (USB, uevent, keyring/code-sign tables,
    // BBox/hung/proc handlers) keep serialized semantics via recursive mutex;
    // Ordinary object I/O owns no entries in these control tables. Don't
    // queue behind a control operation just to fall through to file I/O.
    if ((op < 1 || op > 10) && op != FL_VOLUME_PIN_INFO) {
        VOL_MISC_LOCK_BLOCK();
    if (op == FL_VOLUME_BBOX) return bbox_volume_control(id, offset, buf, len);
    if (op == FL_VOLUME_HUNG) return hg_volume_control(id, offset, buf, len);
    if (op == FL_VOLUME_PROC_READ)
        return proc_vol_read(id, offset, buf, len);
    if (op == FL_VOLUME_PROC_WRITE)
        return proc_vol_write(id, buf, len);
    if (op == FL_VOLUME_PROC) {
        if (!proc_ready || !id || id >= FL_P_COUNT || !buf || len != FL_PROC_PAGE || offset > 1024 * 1024)
            return -EINVAL;
        if (id == FL_P_CMDLINE || id == FL_P_CID || id == FL_P_BOOTNAME) {
            int size = proc_boot_text(fl_proc_paths[id], buf, len);
            if (size < 0 || offset >= (unsigned)size)
                return size < 0 ? size : 0;
            memmove(buf, (char *)buf + offset, size - offset);
            return size - offset;
        }
#ifdef FL_CORE_LAUNCH
        extern int fl_proc_stats(unsigned, char *, size_t);
        if (id == FL_P_MEMINFO || id == FL_P_STAT || id == FL_P_UPTIME) {
            int n = fl_proc_stats(id, buf, len);
            if (n != -ENODEV) {
                if (n < 0 || n >= (int)len)
                    return n < 0 ? n : -EOVERFLOW;
                if (offset >= (unsigned)n)
                    return 0;
                memmove(buf, (char *)buf + offset, n - offset);
                return n - offset;
            }
        }
#endif
        int bytes = proc_platform(id, buf, len);
        if (bytes != -ENODEV) {
            if (bytes < 0 || bytes >= (int)len)
                return bytes < 0 ? bytes : -EOVERFLOW;
            if (offset >= (unsigned)bytes)
                return 0;
            memmove(buf, (char *)buf + offset, bytes - offset);
            return bytes - offset;
        }
        struct kernel_path proc;
        int rc = fs.kern_path("/fl-proc", 1, &proc);
        if (rc)
            return rc;
        void *file = fs.file_open_root(&proc, fl_proc_paths[id] + 6, 0, 0);
        fs.path_put(&proc);
        long n = file_error(file);
        if (n)
            return n;
        int64_t pos = offset;
        n = fs.vfs_read(file, buf, len, &pos);
        fs.__fput_sync(file);
        return n;
    }
    if (op == 21) {
        if (id != 1 || offset || !buf || len != sizeof uts)
            return -EINVAL;
        if (!uts.sysname[0])
            return -ENOSYS;
        memcpy(buf, &uts, sizeof uts);
        return 0;
    }
    if (op >= 17 && op <= 19)
        return ue_io(op, id, offset, buf, len);
    if (op == 16)
        return id == 1 && !offset && buf && len == sizeof(struct fl_usb_op) ? usb_native(buf) : -EINVAL;
    if ((op >= 22 && op <= 26) || op == 28 || op == 29) {
        if (!id || offset || !buf || !len || len > 4096)
            return -EINVAL;
        for (size_t i = 0; i < sizeof sign_files / sizeof *sign_files; ++i) {
            if (!sign_files[i].file || sign_files[i].ticket != id)
                continue;
            if (op == 28 || op == 29)
                return sign_files[i].mode ? toggle_local_leaf(buf, len, op == 29) : -EACCES;
            if (op >= 25)
                return sign_files[i].mode ? native_chain(sign_files[i].file, op, buf, len) : -EACCES;
            if (op != 22)
                return sign_files[i].mode ? change_verity_root(buf, len, op == 24) : -EACCES;
            if (!fs.x509_cert_parse || !fs.x509_free_certificate)
                return -EOPNOTSUPP;
            // This checks syntax and parser support only. No key object is
            // created and no credentials or trust settings are changed.
            void *cert = fs.x509_cert_parse(buf, len);
            long err = file_error(cert);
            if (!err)
                fs.x509_free_certificate(cert);
            return err;
        }
        return -EBADF;
    }
    if (op == 14 || op == 15)
        return len ? -EINVAL : sign_device(op, id, offset);
    if (op == 12 || op == 13)
        return id == 1 && !offset && buf && len == 2 ? verity_policy(op == 13, buf) : -EINVAL;
    if (op == 11)
        return id == 1 && !offset && buf && len == FL_PROC_LINE ? verity_listing(buf) : -EINVAL;
    return -EINVAL;
    }
    if (!id)
        return -EINVAL;
    if ((op == 2 || op == 3) && ((len && !buf) || offset > INT64_MAX || len > INT64_MAX - offset))
        return -EINVAL;
    if (op == 7 && (offset || !buf || len != sizeof(struct fl_volume_digest)))
        return -EINVAL;
    zx_time_t sign_start = op == 10 ? zx_clock_get_monotonic() : 0;
    struct fl_sign_arg sign = {0};
    if (op == 10) {
        if (offset || !buf || len != sizeof(struct fl_sign_request))
            return -EINVAL;
        if (!fs.fsverity_ioctl_enable_code_sign || !fs.fl_code_sign_ready)
            return -ENOTTY;
        if (!fs.fl_code_sign_ready())
            return -ENODEV;
        uint64_t stat[20];
        long rc = fl_volume_io(5, id, 0, stat, sizeof stat);
        if (rc)
            return rc;
        const struct fl_sign_request *s = buf;
        rc = fl_sign_validate(s, stat[7]);
        if (rc)
            return rc;
        sign = (struct fl_sign_arg){
            .version = s->version, .algorithm = s->algorithm, .block_size = s->block_size,
            .salt_size = s->salt_size, .salt_ptr = s->salt_size ? (uintptr_t)s->data : 0,
            .sig_size = s->sig_size, .sig_ptr = (uintptr_t)(s->data + s->salt_size),
            .page_bits = s->page_bits, .page_offset = s->page_offset,
            .tree_offset = s->tree_offset, .data_size = s->data_size,
            .root_ptr = fl_sign_root_size(s) ? (uintptr_t)(s->data + s->salt_size + s->sig_size) : 0,
            .flags = s->flags, .cs_version = s->cs_version,
        };
    }
    struct native_enable enable = {0};
    if (op == 8) {
        if (offset || !buf || len != sizeof(struct fl_volume_enable))
            return -EINVAL;
        uint32_t words[5];
        memcpy(words, buf, sizeof words);
        enable.version = words[0];
        enable.algorithm = words[1];
        enable.block_size = words[2];
        enable.salt_size = words[3];
        enable.sig_size = words[4];
        if (!fl_volume_enable_fits(enable.salt_size, enable.sig_size))
            return -EMSGSIZE;
        const unsigned char *data = (const unsigned char *)buf + sizeof words;
        if (enable.salt_size)
            enable.salt_ptr = (uintptr_t)data;
        if (enable.sig_size)
            enable.sig_ptr = (uintptr_t)(data + enable.salt_size);
    }
    if (op == 2 || op == 3) {
        long result = io_cached_rw(op, id, offset, buf, len);
        volume_io_phase = 0;
        return result;
    }
    // Only create, fsync, unlink and verity/code-sign enable touch lifecycle,
    // durability or write-access state of object id. Stat, getflags and label
    // ops leave cached handles alone.
    if (op == 1 || op == 4 || op == 6 || op == 8 || op == 10) {
        long result;
        if (io_cache_retire(id, op == 4, &result))
            return result;
    }
    char path[40];
    file_path(path, sizeof path, id);
    struct kernel_path root;
    if (op == 6)
        return unlink_object(path, 0);
    if (op == 5 || op == 9 || op == FL_VOLUME_PIN_INFO) {
        // Keep a single path reference across stat and GETFLAGS so both
        // observations refer to the same inode, even during replacement.
        if (!buf || (op == 5 && len < FL_VOLUME_KSTAT_SIZE) ||
            (op == 9 && (offset || len != sizeof(uint32_t))) ||
            (op == FL_VOLUME_PIN_INFO && (offset || len != sizeof(struct fl_volume_pin_info))))
            return -EINVAL;
        int rc = fs.kern_path(path, 0, &root);
        if (rc)
            return rc;
        uint64_t stat[32] = {0};
        // Huawei 6.6 fileattr.h uses the first selector for flags.
        struct { uint32_t flags, fsx[5]; uint8_t selectors; } attr = {.selectors = 1};
        if (op != 9)
            rc = fs.vfs_getattr(&root, stat, 0xfff, 0);
        if (!rc && op != 5)
            rc = fs.ext4_fileattr_get(root.dentry, &attr);
        fs.path_put(&root);
        if (rc)
            return rc;
        if (op == 5) {
            memcpy(buf, stat, FL_VOLUME_KSTAT_SIZE);
        } else if (op == 9) {
            memcpy(buf, &attr.flags, sizeof attr.flags);
        } else {
            struct fl_volume_pin_info info = {.flags = attr.flags};
            memcpy(info.stat, stat, sizeof info.stat);
            memcpy(buf, &info, sizeof info);
        }
        return 0;
    }
    long rc = fs.kern_path("/fl-volume", 1, &root);
    if (rc)
        return rc;
    // ARM64 Linux O_NOFOLLOW. Create also requests O_CREAT|O_EXCL.
    int flags = 0100000 | (op == 1 ? 0xc1 : (op == 3 || op == 7 || op == 8 || op == 10) ? 0 : 1);
    void *file = fs.file_open_root(&root, path + sizeof("/fl-volume/") - 1, flags, op == 1 ? 0600 : 0);
    fs.path_put(&root);
    rc = file_error(file);
    if (rc)
        return rc;
    int64_t pos = offset;
    if (op == 2 && len) {
        grow_file_pool(offset + len);
        rc = fs.kernel_write(file, buf, len, &pos);
    } else if (op == 3 && len)
        rc = fs.kernel_read(file, buf, len, &pos);
    else if (op == 4)
        rc = fs.vfs_fsync(file, 0);
    else if (op == 7) {
        struct fl_volume_digest digest = {.size = sizeof digest.bytes};
        rc = fs.fsverity_ioctl_measure(file, &digest);
        if (!rc)
            memcpy(buf, &digest, sizeof digest);
    } else if (op == 8) {
#if defined(FL_CORE_LAUNCH) && defined(FL_VOLUME_SERVER)
        uint64_t st[20];
        if (!fl_volume_io(5, id, 0, st, sizeof st))
            grow_io_pool(op, st[7]);
#endif
        rc = fs.fsverity_ioctl_enable(file, &enable);
    } else if (op == 10) {
#if defined(FL_CORE_LAUNCH) && defined(FL_VOLUME_SERVER)
        // A supplied tree need not read the entire payload.
        if (!sign.cs_version || !(sign.flags & 1))
            grow_io_pool(op, sign.data_size);
        struct sign_window before = sample_sign_window();
#endif
        zx_time_t begin = zx_clock_get_monotonic();
        rc = fs.fsverity_ioctl_enable_code_sign(file, &sign);
        zx_time_t end = zx_clock_get_monotonic();
#if defined(FL_CORE_LAUNCH) && defined(FL_VOLUME_SERVER)
        struct sign_window after = sample_sign_window();
        if (!rc)
            sign_stage(&sign, &before, &after, sign_start, begin, end);
#endif
        if (end - sign_start >= 100000000 || rc) {
#if defined(FL_CORE_LAUNCH) && defined(FL_VOLUME_SERVER)
            log_sign_window(id, &sign, &before, &after);
#endif
            char msg[176];
            int n = snprintf(msg, sizeof msg,
                "FL_SIGN_COST object=%llu data=%llu tree_offset=%llu prep_ms=%lld ioctl_ms=%lld rc=%ld\n",
                (unsigned long long)id, (unsigned long long)sign.data_size,
                (unsigned long long)sign.tree_offset, (long long)(begin - sign_start)/1000000,
                (long long)(end - begin)/1000000, rc);
            if (n > 0 && (size_t)n < sizeof msg)
                zx_debug_write(msg, n);
        }
        static _Atomic unsigned samples;
        if (atomic_fetch_add_explicit(&samples, 1, memory_order_relaxed) < 256) {
            char line[160];
            int n = snprintf(line, sizeof line,
                             "FL_SIGN_NATIVE version=%u flags=%u block=%u rc=%ld object=%llu\n",
                             sign.cs_version, sign.flags, sign.block_size, rc, (unsigned long long)id);
            if (n > 0 && (size_t)n < sizeof line)
                zx_debug_write(line, n);
        }
    }
    fs.__fput_sync(file);
    return rc;
}
