// SPDX-License-Identifier: GPL-2.0-only
// Snapshot state under the descriptor gate, run slow bundle RPCs and full-VMO
// comparisons without it, then revalidate the VMO generation before committing.
#include "volume.h"
#include "code-sign.h"
#include <errno.h>
#define FL_VERITY_BIT 0x100000ULL
#define FL_GETFLAGS 0x80086601U
#define FL_ENABLE_VERITY 0x40806685U
#define FL_MEASURE_VERITY 0xc0046686U
_Thread_local uint64_t fl_install_attrs[2];

// Weak references keep standalone probes (volume-hub) linkable without init.c;
// in runner-core both resolve to init.c's gate-wrapped helpers.
#pragma weak lock_guest
#pragma weak unlock_guest

static int install_gate_drop(void) {
    if (!lock_guest || !unlock_guest)
        return 0;
    unlock_guest();
    return 1;
}
static void install_gate_restore(int dropped) {
    if (dropped)
        lock_guest();
}

static int installer_file(const struct file *file) {
    return file && file->mode >> 12 == 8 && (file->mode & 4) &&
           hub_bundle_path(file->path) && !strcmp(guest_domain(), "u:r:installs:s0");
}

static void drop_pin(int i) {
    if (params[i].pin.vmo)
        zx_handle_close(params[i].pin.vmo);
    params[i].pin = (struct hub_pin){0};
}
// The source VMO identifies the publication by KOID. After native sealing,
// keep that identity but retire its writable handle. Never share an unverified
// tail, a mapped object or a handle another process could still modify.
static int exclusive_source(zx_handle_t source) {
    zx_info_handle_count_t count;
    zx_info_vmo_t info;
    return !zx_object_get_info(source, ZX_INFO_HANDLE_COUNT, &count, sizeof count, NULL, NULL) &&
           count.handle_count == 1 &&
           !zx_object_get_info(source, ZX_INFO_VMO, &info, sizeof info, NULL, NULL) &&
           !info.num_mappings && !info.num_children && !info.parent_koid;
}
static void share_sealed_source(int i, struct hub_pin *pin) {
    zx_handle_t source = params[i].vmo;
    uint64_t capacity;
    if (!exclusive_source(source) || zx_vmo_get_size(source, &capacity) ||
        capacity < pin->size || capacity - pin->size >= 4096)
        return;
    if (capacity > pin->size) {
        unsigned char tail[4096];
        if (zx_vmo_read(source, tail, pin->size, capacity - pin->size))
            return;
        for (size_t j = 0; j < capacity - pin->size; ++j)
            if (tail[j])
                return;
    }
    zx_handle_t readonly, view;
    zx_rights_t rights = ZX_RIGHT_MAP | ZX_RIGHT_READ | ZX_RIGHT_TRANSFER |
                         ZX_RIGHT_GET_PROPERTY | ZX_RIGHT_INSPECT;
    if (zx_handle_duplicate(source, rights | ZX_RIGHT_DUPLICATE, &readonly))
        return;
    if (zx_handle_duplicate(source, rights, &view)) {
        zx_handle_close(readonly);
        return;
    }
    zx_handle_close(source);
    zx_handle_close(pin->vmo);
    params[i].vmo = readonly;
    pin->vmo = view;
    static unsigned count;
    static uint64_t bytes;
    bytes += capacity;
    ++count;
    if (!(count & (count - 1))) {
        char line[100];
        snprintf(line, sizeof line, "FL_SEALED_SHARED count=%u span=%llu\n", count, (unsigned long long)bytes);
        zx_debug_write(line, strlen(line));
    }
}
#include "install-compare.inc"
static int install_snapshot_ready(int i, const struct file *file) {
    FOR_OPEN_FD(int, fd, 0)
        if (handles[fd].file == file && (handles[description(fd)].flags & 3))
            return -ETXTBSY;
    zx_info_vmo_t info;
    if (zx_object_get_info(params[i].vmo, ZX_INFO_VMO, &info, sizeof info, NULL, NULL))
        return -EIO;
    if (info.num_mappings || info.num_children) {
        static unsigned busy;
        unsigned n = ++busy;
        if (!(n & (n - 1))) {
            char msg[160];
            snprintf(msg, sizeof msg, "FL_PIN_BUSY koid=%llu maps=%llu children=%llu n=%u\n",
                     (unsigned long long)info.koid, (unsigned long long)info.num_mappings,
                     (unsigned long long)info.num_children, n);
            zx_debug_write(msg, strlen(msg));
        }
        return -EBUSY;
    }
    return 0;
}

// Borrow only while holding the descriptor gate. Every unlocked RPC needs
// its own duplicate so a concurrent close/unlink cannot invalidate the handle.
static zx_handle_t install_source_locked(int i, zx_koid_t *koid, uint64_t *size, char path[512]) {
    zx_handle_t source = params[i].vmo;
    zx_info_handle_basic_t basic;
    if (!source || zx_object_get_info(source, ZX_INFO_HANDLE_BASIC, &basic, sizeof basic, NULL, NULL) ||
        basic.type != ZX_OBJ_TYPE_VMO)
        return 0;
    strcpy(path, params[i].file.path);
    *koid = basic.koid;
    *size = params[i].file.size;
    return source;
}

static zx_koid_t install_vmo_koid(zx_handle_t source) {
    zx_info_handle_basic_t basic;
    if (!source || zx_object_get_info(source, ZX_INFO_HANDLE_BASIC, &basic, sizeof basic, NULL, NULL))
        return 0;
    return basic.koid;
}

// Only share_sealed_source leaves two handles to the same immutable VMO.
// The source retains DUPLICATE for internal RPCs. Keep the restricted view
// while a descriptor exists, and reconstruct exactly its rights on reopen.
static void park_shared_pin(int i) {
    struct hub_pin *pin = &params[i].pin;
    if (!params[i].sealed || !pin->vmo || !pin->verified_source ||
        !(pin->attributes & pin->mask & FL_VERITY_BIT) || !(pin->flags & FL_VERITY_BIT) ||
        pin->size != params[i].file.size ||
        install_vmo_koid(params[i].vmo) != pin->verified_source ||
        install_vmo_koid(pin->vmo) != pin->verified_source)
        return;
    FOR_OPEN_FD(int, fd, 0)
        if (handles[fd].file == &params[i].file)
            return;
    zx_handle_close(pin->vmo);
    pin->vmo = 0;
}

static int restore_shared_pin(int i) {
    struct hub_pin *pin = &params[i].pin;
    if (!pin->object || pin->vmo)
        return 0;
    if (!params[i].sealed || !pin->verified_source || pin->size != params[i].file.size ||
        install_vmo_koid(params[i].vmo) != pin->verified_source)
        return -ESTALE;
    zx_rights_t rights = ZX_RIGHT_MAP | ZX_RIGHT_READ | ZX_RIGHT_TRANSFER |
                         ZX_RIGHT_GET_PROPERTY | ZX_RIGHT_INSPECT;
    return zx_handle_duplicate(params[i].vmo, rights, &pin->vmo) ? -ENOMEM : 0;
}

// Must be called with the descriptor gate held. KOID plus size and pathname
// distinguish both slot reuse after unlink/close and replacement at the name.
static int install_source_valid(const struct file *file, int i, zx_koid_t koid,
                                uint64_t size, const char *path) {
    if (param_index(file) != i || file != &params[i].file || !params[i].vmo || !file->path ||
        file->size != size || params[i].file.size != size || strcmp(file->path, path))
        return 0;
    return install_vmo_koid(params[i].vmo) == koid;
}

// Small unpinned kstat metadata is a pure value cache. Accesses happen only
// with the descriptor gate held, including after an unlocked RPC returns.
struct install_kstat_entry {
    zx_koid_t koid;
    uint64_t size, path_hash;
    unsigned slot;
    struct hub_pin metadata;
};
static struct install_kstat_entry install_kstat_cache[256];

static uint64_t install_path_hash(const char *path) {
    uint64_t h = 1469598103934665603ULL;
    for (const unsigned char *p = (const unsigned char *)path; *p; ++p) {
        h ^= *p;
        h *= 1099511628211ULL;
    }
    return h;
}

static int install_pin_snapshot(const struct file *file, int refresh, int *fresh,
                                const struct hub_pin *committed) {
    if (fresh)
        *fresh = 0;
    int i = param_index(file);
    if (i < 0 || !installer_file(file))
        return -ENOENT;
    struct hub_pin *old = &params[i].pin;
    int restored = restore_shared_pin(i);
    if (restored)
        return restored;
    if (old->vmo && !refresh) {
        // Never serve a cached pin across replacement of the inode's VMO or
        // size even if a slot was reused without going through write open.
        if (old->verified_source && old->size == (uint64_t)file->size &&
            install_vmo_koid(params[i].vmo) == old->verified_source)
            return 0;
    }
    int ready = install_snapshot_ready(i, file);
    if (ready)
        return ready;
    zx_koid_t koid = 0;
    uint64_t size = 0, old_object = old->object;
    uint64_t old_ino = old->ino;
    char path[512];
    zx_handle_t borrowed = install_source_locked(i, &koid, &size, path);
    zx_handle_t source = 0;
    if (!borrowed)
        return -EIO;
    // Only a successful native seal can refresh a verified immutable pin.
    // The restricted pin has no DUPLICATE right. Retain ownership in the
    // descriptor table until the RPC returns and recheck its koid there.
    zx_koid_t reuse = refresh && params[i].sealed && old->vmo && old_object && old_ino &&
                      old->size == size && old->verified_source == koid ?
                      install_vmo_koid(old->vmo) : 0;
    struct hub_pin next = {0};
    int rc = 0, dropped = 0;
    if (reuse && committed && committed->object) {
        // The same seal RPC sampled this inode after the native ioctl.
        // Reuse only the already byte-compared data handle, never a new one.
        next = *committed;
    } else {
        if (zx_handle_duplicate(borrowed, ZX_RIGHT_SAME_RIGHTS, &source))
            return -EIO;
        dropped = install_gate_drop();
        rc = reuse ? hub_bundle_refresh(path, source, old_object, &next) :
                     hub_bundle_pin(path, source, &next);
    }
    if (!rc && (!next.object || next.size != size || (old_object && old_object != next.object)))
        rc = -ESTALE;
    if (!rc && reuse && (next.vmo || next.ino != old_ino))
        rc = -ESTALE;
    // First pins and any unverified source must still compare every byte.
    if (!rc && !reuse)
        rc = install_compare_bytes(source, next.vmo, size);
    if (!rc && refresh && (!(next.attributes & next.mask & FL_VERITY_BIT) ||
                           !(next.flags & FL_VERITY_BIT)))
        rc = -EIO;
    if (source)
        zx_handle_close(source);
    install_gate_restore(dropped);

    if (!rc && (!install_source_valid(file, i, koid, size, path) || !installer_file(file)))
        rc = -ESTALE;
    if (!rc && reuse && (!params[i].sealed || !params[i].pin.vmo ||
                        params[i].pin.verified_source != koid || params[i].pin.size != size ||
                        params[i].pin.object != old_object || params[i].pin.ino != old_ino ||
                        install_vmo_koid(params[i].pin.vmo) != reuse))
        rc = -ESTALE;
    int already = !rc && params[i].pin.vmo && !refresh &&
                  params[i].pin.verified_source == koid && params[i].pin.size == size &&
                  params[i].pin.object == next.object;
    if (!rc && !already && params[i].pin.object && params[i].pin.object != next.object)
        rc = -ESTALE;
    if (!rc && !already)
        rc = install_snapshot_ready(i, file);
    if (rc || already) {
        if (next.vmo)
            zx_handle_close(next.vmo);
        return rc;
    }
    if (reuse) {
        next.vmo = params[i].pin.vmo;
        params[i].pin.vmo = 0;
        static unsigned hits;
        static uint64_t bytes;
        bytes += size;
        ++hits;
        if (!(hits & (hits - 1)) || size >= (8u << 20)) {
            char msg[144];
            snprintf(msg, sizeof msg, "FL_PIN_REFRESH object=%llu size=%llu count=%u bytes=%llu\n",
                     (unsigned long long)old_object, (unsigned long long)size, hits,
                     (unsigned long long)bytes);
            zx_debug_write(msg, strlen(msg));
        }
    }
    // Recompute sealed sharing under the gate after closing the temporary
    // source duplicate: exclusive_source requires handle_count == 1.
    if (refresh && params[i].sealed && (next.attributes & next.mask & FL_VERITY_BIT) &&
        (next.flags & FL_VERITY_BIT))
        share_sealed_source(i, &next);
    drop_pin(i);
    next.verified_source = koid;
    params[i].pin = next;
    if (fresh && !old_object && !refresh)
        *fresh = 1;
    return 0;
}

static int pin_install_file(const struct file *file, int refresh) {
    return install_pin_snapshot(file, refresh, NULL, NULL);
}

// As in Linux vfs_getattr, a metadata query does not install a data
// mapping. Never transfer a verity assertion from an inode to an unchecked
// workspace VMO. A sealed inode must still pass the full pin and comparison.
// Callers treat an error here as diagnostic only and still serve ordinary statx.
static int install_stat_snapshot(const struct file *file, struct hub_pin *st) {
    int i = param_index(file);
    if (i < 0 || !installer_file(file))
        return -ENOENT;
    const struct hub_pin *pin = &params[i].pin;
    if (pin->object && !pin->vmo && params[i].sealed && pin->size == file->size &&
        pin->verified_source && install_vmo_koid(params[i].vmo) == pin->verified_source) {
        *st = *pin;
        return 0;
    }
    if (params[i].pin.vmo || params[i].sealed || file->size > 512 * 1024)
        return pin_install_file(file, 0);
    int ready = install_snapshot_ready(i, file);
    if (ready)
        return ready;
    zx_koid_t koid = install_vmo_koid(params[i].vmo);
    uint64_t size = file->size;
    char path[512];
    strcpy(path, file->path);
    uint64_t path_hash = install_path_hash(path);
    if (koid) {
        struct install_kstat_entry *entry = &install_kstat_cache[i & 255];
        if (entry->koid == koid && entry->size == size && entry->path_hash == path_hash &&
            entry->slot == (unsigned)i && entry->metadata.object &&
            !strcmp(file->path, path)) {
            *st = entry->metadata;
            return 0;
        }
    }
    zx_handle_t borrowed = install_source_locked(i, &koid, &size, path);
    zx_handle_t source = 0;
    if (!borrowed || zx_handle_duplicate(borrowed, ZX_RIGHT_SAME_RIGHTS, &source))
        return -EIO;
    // Like a revalidated stat lookup, repeat a stale metadata read once.
    // Hold the same source reference across both RPCs. Never retry a seal,
    // byte mismatch, changed pathname or replaced workspace inode.
    struct hub_pin metadata = {0};
    int rc;
    for (unsigned attempt = 0;; ++attempt) {
        int dropped = install_gate_drop();
        metadata = (struct hub_pin){0};
        rc = hub_bundle_kstat(path, source, &metadata);
        install_gate_restore(dropped);
        int same = install_source_valid(file, i, koid, size, path);
        int shape = metadata.object && metadata.size == size;
        if (!same || (!rc && !shape) || rc == -ESTALE || attempt) {
            static unsigned reports;
            if (++reports <= 24) {
                char line[160];
                snprintf(line, sizeof line, "FL_KSTAT_CHECK slot=%d rpc=%d same=%d shape=%d try=%u bytes=%llu hub_bytes=%llu object=%d\n",
                         i, rc, same, !!shape, attempt + 1, (unsigned long long)size,
                         (unsigned long long)metadata.size, !!metadata.object);
                zx_debug_write(line, strlen(line));
            }
        }
        // Another publication can finish after the final writer's close.
        // Repair only a proven stale length of this very same, unsealed
        // source. No pin or verity assertion may survive the replacement.
        if (!attempt && same && !rc && metadata.object && metadata.size != size &&
            !(metadata.attributes & FL_VERITY_BIT) && !params[i].sealed &&
            !params[i].private_file && !params[i].pin.object && !params[i].pin.vmo &&
            installer_file(file) && workspace_find(path, strlen(path)) == i) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            rc = uid == 3060 && params[i].uid == uid && (file->mode & 0200)
                ? install_snapshot_ready(i, file) : -EACCES;
            if (!rc) {
                char label[sizeof params[i].label];
                strcpy(label, params[i].label);
                unsigned mode = file->mode;
                dropped = install_gate_drop();
                rc = hub_bundle_resize_snapshot(path, source, size, mode, label,
                                                metadata.object, metadata.size);
                install_gate_restore(dropped);
                if (!rc && (!install_source_valid(file, i, koid, size, path) ||
                            workspace_find(path, strlen(path)) != i || !installer_file(file) ||
                            file->mode != mode || strcmp(params[i].label, label) ||
                            params[i].sealed || params[i].private_file || params[i].uid != uid ||
                            params[i].pin.object || params[i].pin.vmo))
                    rc = -ESTALE;
                if (!rc)
                    rc = install_snapshot_ready(i, file);
            }
            char line[96];
            snprintf(line, sizeof line, "FL_KSTAT_RESIZE slot=%d rc=%d\n", i, rc);
            zx_debug_write(line, strlen(line));
            if (rc)
                break;
            install_kstat_cache[i & 255] = (struct install_kstat_entry){0};
            continue;
        }
        if (!same || (!rc && !shape)) {
            rc = -ESTALE;
            break;
        }
        if (rc != -ESTALE || attempt)
            break;
        rc = install_snapshot_ready(i, file);
        if (rc)
            break;
    }
    zx_handle_close(source);
    if (rc)
        return rc;
    if (metadata.attributes & FL_VERITY_BIT)
        return pin_install_file(file, 0);
    metadata.vmo = 0;
    install_kstat_cache[i & 255] = (struct install_kstat_entry){
        koid, size, install_path_hash(path), (unsigned)i, metadata};
    *st = metadata;
    static unsigned count;
    static uint64_t bytes;
    bytes += metadata.size;
    unsigned n = ++count;
    if (!(n & (n - 1))) {
        char msg[104];
        snprintf(msg, sizeof msg, "FL_INSTALL_KSTAT count=%u bytes=%llu\n", n,
                 (unsigned long long)bytes);
        zx_debug_write(msg, strlen(msg));
    }
    return 0;
}
static int install_write_open(const struct file *file) {
    int i = param_index(file);
    if (i < 0)
        return 0;
    if (params[i].pin.attributes & FL_VERITY_BIT || params[i].sealed)
        return -EPERM;
    drop_pin(i);
    // Truncate/write can retain both size and VMO koid, including in-place
    // updates. Discard the cached unsealed inode identity before mutation.
    install_kstat_cache[i & 255] = (struct install_kstat_entry){0};
    return 0;
}
struct fl_enable_arg {
    uint32_t version, algorithm, block_size, salt_size;
    uint64_t salt_ptr;
    uint32_t sig_size, reserved;
    uint64_t sig_ptr, reserved2[11];
};
_Static_assert(sizeof(struct fl_enable_arg) == 128, "Huawei 6.6 fsverity_enable_arg");

// Copy and validate user input while the gate is still held; the caller then
// performs the BUNDLE_SIGN RPC outside the gate.
static int install_sign_prepare(const struct file *file, struct fl_sign_request *s, uintptr_t arg) {
    struct fl_sign_arg a;
    if (__arch_copy_from_user(&a, (void *)arg, sizeof a))
        return -EFAULT;
    static unsigned samples;
    if (samples++ < 4) {
        char line[176];
        int n = snprintf(line, sizeof line,
                         "FL_SIGN_INPUT version=%u cs=%u flags=%u alg=%u block=%u salt=%u sig=%u\n",
                         a.version, a.cs_version, a.flags, a.algorithm, a.block_size,
                         a.salt_size, a.sig_size);
        if (n > 0 && (size_t)n < sizeof line)
            zx_debug_write(line, n);
    }
    if (a.reserved1 || a.reserved3 || memcmp(a.reserved2, (uint64_t[5]){0}, sizeof a.reserved2))
        return -EINVAL;
    *s = (struct fl_sign_request){a.version, a.algorithm, a.block_size, a.salt_size, a.sig_size,
                                  a.page_bits, a.page_offset, a.tree_offset, a.data_size,
                                  a.flags, a.cs_version, {0}};
    int rc = fl_sign_validate(s, file->size);
    if (rc)
        return rc;
    unsigned root = fl_sign_root_size(s);
    if ((a.salt_size && __arch_copy_from_user(s->data, (void *)a.salt_ptr, a.salt_size)) ||
        __arch_copy_from_user(s->data + a.salt_size, (void *)a.sig_ptr, a.sig_size) ||
        (root && __arch_copy_from_user(s->data + a.salt_size + a.sig_size, (void *)a.root_ptr, root)))
        return -EFAULT;
    return 0;
}

static long install_ioctl(const struct file *file, unsigned fd, unsigned cmd, uintptr_t arg) {
    int i = param_index(file);
    if (i < 0 || !installer_file(file))
        return -ENOTTY;
    if (handles[description(fd)].flags & 3)
        return -EBADF;
    int fresh;
    int rc = install_pin_snapshot(file, 0, &fresh, NULL);
    if (rc)
        return rc;
    // Both cached and new pins returned by install_pin_snapshot just proved
    // the source KOID under this gate. Until the next unlock, no other
    // thread can replace the slot, change its path or rewrite the source.
    uint64_t object = params[i].pin.object, size = file->size;
    zx_koid_t koid = params[i].pin.verified_source;
    if (file != &params[i].file || !params[i].pin.vmo || !object || !koid ||
        params[i].pin.size != size)
        return -ESTALE;

    if (cmd == FL_GETFLAGS) {
        // FS_VERITY_FL is monotonic for this sealed native ext4 object.
        if (params[i].pin.flags & FL_VERITY_BIT) {
            uint32_t flags = params[i].pin.flags;
            params[i].sealed = 1;
            params[i].pin.attributes |= FL_VERITY_BIT;
            return __arch_copy_to_user((void *)arg, &flags, sizeof flags) ? -EFAULT : 0;
        }
        // BUNDLE_PIN sampled native flags inside THIS ioctl and compared
        // the full content. The unsealed result is valid at that instant
        // only. Reused pins and concurrently won publications still need
        // a fresh query, as does a generation mismatch.
        if (fresh && !params[i].sealed) {
            static unsigned avoided;
            ++avoided;
            if (!(avoided & (avoided - 1))) {
                char msg[80];
                snprintf(msg, sizeof msg, "FL_INSTALL_FRESH_FLAGS saved=%u\n", avoided);
                zx_debug_write(msg, strlen(msg));
            }
            uint32_t flags = params[i].pin.flags;
            return __arch_copy_to_user((void *)arg, &flags, sizeof flags) ? -EFAULT : 0;
        }
    }
    // Only an RPC needs a saved pathname. Recheck generation and name
    // on every return from outside the descriptor gate.
    char path[512];
    strcpy(path, file->path);
    if (cmd == FL_GETFLAGS) {
        // A pin is a snapshot. The live generation may have been sealed
        // since statx, or replaced at the same name by another publisher.
        uint32_t flags = 0;
        int dropped = install_gate_drop();
        rc = hub_bundle_verity(path, object, 9, &flags, sizeof flags);
        install_gate_restore(dropped);
        if (rc)
            return rc;
        if (!install_source_valid(file, i, koid, size, path) || !params[i].pin.vmo ||
            params[i].pin.object != object)
            return -ESTALE;
        params[i].pin.flags = flags;
        if (flags & FL_VERITY_BIT) {
            params[i].sealed = 1;
            params[i].pin.attributes |= FL_VERITY_BIT;
        }
        return __arch_copy_to_user((void *)arg, &flags, sizeof flags) ? -EFAULT : 0;
    }
    if (cmd == FL_MEASURE_VERITY) {
        struct fl_volume_digest digest = {0};
        uint16_t header[2];
        if (__arch_copy_from_user(header, (void *)arg, sizeof header))
            return -EFAULT;
        int dropped = install_gate_drop();
        rc = hub_bundle_verity(path, object, 7, &digest, sizeof digest);
        install_gate_restore(dropped);
        if (rc)
            return rc;
        if (!install_source_valid(file, i, koid, size, path) || !params[i].pin.vmo ||
            params[i].pin.object != object)
            return -ESTALE;
        if (digest.size > sizeof digest.bytes)
            return -EIO;
        if (digest.size > header[1])
            return -EOVERFLOW;
        return __arch_copy_to_user((void *)arg, &digest, 4 + digest.size) ? -EFAULT : 0;
    }
    if (cmd != FL_ENABLE_VERITY && cmd != FL_ENABLE_CODE_SIGN)
        return -ENOTTY;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (uid != params[i].uid || !(file->mode & 0200))
        return -EACCES;
    struct hub_pin committed = {0};
    if (cmd == FL_ENABLE_CODE_SIGN) {
        struct fl_sign_request sign;
        rc = install_sign_prepare(file, &sign, arg);
        if (rc)
            return rc;
        int dropped = install_gate_drop();
        rc = hub_bundle_seal(path, object, koid, 10, &sign, sizeof sign, &committed);
        install_gate_restore(dropped);
    } else {
        struct fl_enable_arg input;
        struct fl_volume_enable req;
        if (__arch_copy_from_user(&input, (void *)arg, sizeof input))
            return -EFAULT;
        if (input.reserved || memcmp(input.reserved2, (uint64_t[11]){0}, sizeof input.reserved2))
            return -EINVAL;
        if (!fl_volume_enable_fits(input.salt_size, input.sig_size))
            return -EMSGSIZE;
        req = (struct fl_volume_enable){input.version, input.algorithm, input.block_size,
                                         input.salt_size, input.sig_size, {0}};
        if ((input.salt_size && __arch_copy_from_user(req.data, (void *)input.salt_ptr, input.salt_size)) ||
            (input.sig_size && __arch_copy_from_user(req.data + input.salt_size,
                                                     (void *)input.sig_ptr, input.sig_size)))
            return -EFAULT;
        int dropped = install_gate_drop();
        rc = hub_bundle_seal(path, object, koid, 8, &req, sizeof req, &committed);
        install_gate_restore(dropped);
    }
    if (rc)
        return rc;
    if (!install_source_valid(file, i, koid, size, path) || !params[i].pin.vmo ||
        params[i].pin.object != object)
        return -ESTALE;
    params[i].sealed = 1;
    rc = install_pin_snapshot(file, 1, NULL, &committed);
    if (rc)
        return rc;
    return (params[i].pin.attributes & FL_VERITY_BIT) ? 0 : -EIO;
}
