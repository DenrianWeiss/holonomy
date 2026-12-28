// SPDX-License-Identifier: GPL-2.0-only
// Validate the native label outside gate. A stable slot address alone is
// insufficient: rename, relabel or slot reuse can win while the RPC sleeps.
static int directory_read_checked(const char *path, struct hub_dir *out) {
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
        mtx_lock(&gate);
        struct boot_dir *entry = directory_slot(path, 0);
        if (!entry) {
            mtx_unlock(&gate);
            return -ENOENT;
        }
        struct hub_dir snapshot = entry->dir;
#ifdef FL_CORE_IMAGES
        uint64_t revision = entry->revision, object = entry->object;
        uint64_t epoch = entry->label_epoch;
        if (entry->relabeling) {
            mtx_unlock(&gate);
            return -EAGAIN;
        }
#ifdef FL_EXCLUSIVE_DIRECTORY_LABELS
        // Only the private volume worker can write d<id>. The first read
        // after each change checks the actual xattr. Never use this for a
        // board with external writers, an EL5 policy check or a mutation.
        if (object && revision && entry->verified_revision == revision) {
            *out = snapshot;
            mtx_unlock(&gate);
            return 0;
        }
#endif
#endif
        mtx_unlock(&gate);
#ifdef FL_CORE_IMAGES
        if (object) {
            char actual[sizeof snapshot.label];
            long n = volume_op(32, object, 0, actual, sizeof actual);
            int matches = n == (long)strlen(snapshot.label) + 1 &&
                          !memcmp(actual, snapshot.label, (size_t)n);
            mtx_lock(&gate);
            int changed = entry->revision != revision || entry->object != object ||
                          entry->label_epoch != epoch || entry->relabeling || strcmp(entry->name, path);
#ifdef FL_EXCLUSIVE_DIRECTORY_LABELS
            if (!changed)
                entry->verified_revision = matches ? revision : 0;
#endif
            mtx_unlock(&gate);
            if (n < 0 && n != -ENOENT)
                return (int)n;
            if (changed)
                continue;
            if (!matches)
                return -ESTALE;
        }
#endif
        *out = snapshot;
        return 0;
    }
    return -EAGAIN;
}
