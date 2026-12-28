// SPDX-License-Identifier: GPL-2.0-only
// Like Starnix FsNode::stat and liblinux dentry lookup, resolve a name
// without obtaining file data. The publication's source koid survives
// ext4 promotion and cache eviction. Never expose a handle on a stat.
static int bundle_metadata(const struct bundle_entry *entry, struct bundle_reply *reply) {
    if (!entry)
        return -ENOENT;
#ifdef FL_CORE_IMAGES
    reply->inode = entry->source;
#else
    zx_info_handle_basic_t info;
    if (zx_object_get_info(entry->vmo, ZX_INFO_HANDLE_BASIC, &info, sizeof info, NULL, NULL))
        return -EIO;
    reply->inode = info.koid;
#endif
    reply->mode = entry->mode;
    reply->size = entry->size;
    return reply->inode ? 0 : -EIO;
}

// Called with only gate held. Always return with it held.
// Do not let metadata scans change admission or LRU order.
static int bundle_lookup_entry(struct bundle_entry *entry, struct bundle_reply *reply, zx_handle_t *out) {
    int rc = bundle_metadata(entry, reply);
    if (rc)
        return rc;
    if (!out) {
#ifdef FL_CORE_IMAGES
        static unsigned hits[2];
        static uint64_t skipped_bytes;
        unsigned cold = !entry->vmo;
        if (cold)
            skipped_bytes += entry->size;
        unsigned n = ++hits[cold];
        if (!(n & (n - 1))) {
            char text[128];
            snprintf(text, sizeof text,
                     "FL_BUNDLE_STAT resident=%u avoided=%u avoided_bytes=%llu\n",
                     hits[0], hits[1], (unsigned long long)skipped_bytes);
            zx_debug_write(text, strlen(text));
        }
#endif
        return 0;
    }
#ifdef FL_CORE_IMAGES
    if (entry->object && !entry->vmo) {
        // The slot array may grow while we wait and subtree renames keep
        // the generation. Bind the lookup to the exact name and identity.
        unsigned slot = (unsigned)(entry - bundles) + 1;
        uint64_t gen = entry->gen, object = entry->object, size = entry->size;
        char key[sizeof entry->path];
        strcpy(key, entry->path);
        int64_t deadline = zx_clock_get_monotonic() + FL_VOLUME_TRANSACTION_NS - FL_VOLUME_FILE_TIMEOUT_NS;
        for (;;) {
            zx_handle_t warm = 0;
            if (entry->busy & BUNDLE_BUSY_STORE) {
                rc = bundle_wait_busy_locked(NULL, deadline);
            } else {
                entry->busy |= BUNDLE_BUSY_STORE;
                mtx_unlock(&gate);
                rc = volume_readback(object, size, 0, &warm);
                mtx_lock(&gate);
                bundle_clear_busy_locked(slot, gen, BUNDLE_BUSY_STORE);
            }
            entry = &bundles[slot - 1]; // capacity never shrinks
            if (entry->gen != gen || entry->object != object || strcmp(entry->path, key))
                rc = -ESTALE;
            if (rc || entry->vmo) {
                if (warm)
                    zx_handle_close(warm);
                if (rc)
                    return rc;
                break;
            }
            if (warm) {
                entry->vmo = warm;
                break;
            }
        }
        rc = bundle_metadata(entry, reply);
        if (rc)
            return rc;
    }
#endif
    if (!entry->vmo || zx_handle_duplicate(entry->vmo, bundle_rights, out))
        rc = -EIO;
#ifdef FL_CORE_IMAGES
    if (!rc)
        cache_touch(entry);
#endif
    return rc;
}
