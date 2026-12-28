// SPDX-License-Identifier: GPL-2.0-only
// Supervisor storage for the izirconee process. The normal ram0 file service
// can name only f<id> and d<id>. This inode is outside both namespaces, never
// enters the guest file cache, and is not reachable via the ram2 block API.
// Call only from launcher main or fl_volume_kernel_thread, with a Linux current.
enum { IZ_DISK_BYTES = 16u << 20, IZ_DISK_MAX_IO = 64u << 10, IZ_SECTOR = 512 };
static pthread_mutex_t iz_volume_lock = PTHREAD_MUTEX_INITIALIZER;
static void *iz_file;

static int iz_open_volume(void) {
    const char leaf[] = ".izirconee";
    struct kernel_path root;
    int rc = fs.kern_path("/fl-volume", 1, &root);
    if (rc)
        return rc;

    const int flags = FL_EXT4_O_NOFOLLOW | FL_EXT4_O_LARGEFILE | 2; // Linux O_RDWR
    void *file = fs.file_open_root(&root, leaf, flags | FL_EXT4_O_CREAT | FL_EXT4_O_EXCL, 0600);
    rc = (int)file_error(file);
    if (rc == -EEXIST) {
        // Reopen only the original regular file, without resizing it, even if
        // authentication later fails. No guest RPC can rename this leaf.
        struct kernel_path saved;
        rc = fs.kern_path("/fl-volume/.izirconee", 0, &saved);
        if (!rc) {
            struct fl_ext4_stat stat;
            rc = (int)sec_fill_stat_kp(&saved, &stat);
            if (!rc && (saved.mount != root.mount || stat.mode != 0100600 ||
                        stat.nlink != 1 || stat.uid || stat.size != IZ_DISK_BYTES))
                rc = -EACCES;
            fs.path_put(&saved);
        }
        if (!rc) {
            file = fs.file_open_root(&root, leaf, flags, 0);
            rc = (int)file_error(file);
        }
    } else if (!rc) {
        // Set i_size once. ext4 supplies real zeroes for holes and allocates
        // blocks on demand; subsequent short reads indicate an I/O error.
        static const uint8_t zero[IZ_SECTOR];
        int64_t pos = IZ_DISK_BYTES - IZ_SECTOR;
        grow_file_pool(IZ_SECTOR);
        long n = fs.kernel_write(file, zero, sizeof zero, &pos);
        rc = n < 0 ? (int)n : n != IZ_SECTOR ? -EIO : fs.vfs_fsync(file, 0);
        if (rc)
            fs.__fput_sync(file);
    }
    fs.path_put(&root);
    if (!rc)
        iz_file = file;
    return rc;
}

int fl_iz_volume_init(void) {
    pthread_mutex_lock(&iz_volume_lock);
    int rc = !mounted ? -ENODEV : iz_file ? -EBUSY : iz_open_volume();
    pthread_mutex_unlock(&iz_volume_lock);
    return rc;
}

// The only supported operations are aligned read, aligned write, and flush.
// The caller owns buf for the entire request. No name or guest pointer crosses
// the interface. The service serializes snapshot transactions above this layer.
int fl_iz_volume_io(unsigned op, uint64_t offset, void *buf, size_t size) {
    if (op > 2 || (op == 2 && (size || offset)) ||
        (op != 2 && (!buf || !size || size > IZ_DISK_MAX_IO ||
                     (offset | size) % IZ_SECTOR || offset > IZ_DISK_BYTES - size)))
        return -EINVAL;
    pthread_mutex_lock(&iz_volume_lock);
    int rc;
    if (!iz_file)
        rc = -ENODEV;
    else if (op == 2)
        rc = fs.vfs_fsync(iz_file, 0);
    else {
        if (op)
            grow_file_pool(offset + size);
        int64_t pos = (int64_t)offset;
        long n = op ? fs.kernel_write(iz_file, buf, size, &pos) :
                      fs.kernel_read(iz_file, buf, size, &pos);
        rc = n < 0 ? (int)n : (size_t)n == size ? 0 : -EIO;
    }
    pthread_mutex_unlock(&iz_volume_lock);
    return rc;
}

int fl_iz_volume_close(void) {
    pthread_mutex_lock(&iz_volume_lock);
    int rc = 0;
    if (iz_file) {
        rc = fs.vfs_fsync(iz_file, 0);
        fs.__fput_sync(iz_file);
        iz_file = NULL;
    }
    pthread_mutex_unlock(&iz_volume_lock);
    return rc;
}
