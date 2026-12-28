// SPDX-License-Identifier: GPL-2.0-only
// Only the first transition allocates an ext4 directory. Pin the registry
// slot through any compensation, without holding gate during volume RPCs.
static int directory_commit_label(zx_koid_t publisher, const char *path, unsigned owner,
                                  const char *old, const char *target) {
    mtx_lock(&gate);
    struct boot_dir *entry = directory_slot(path, 0);
    int rc = !entry ? -ENOENT : entry->publisher != publisher ? -EACCES :
             entry->relabeling ? -EBUSY :
             entry->dir.uid != owner || strcmp(entry->dir.label, old) ? -ESTALE : 0;
    if (rc) {
        mtx_unlock(&gate);
        return rc;
    }
    uint64_t revision = entry->revision, object = entry->object;
    uint64_t token = entry->relabeling = ++dir_serial;
    entry->label_epoch = token;
#ifdef FL_EXCLUSIVE_DIRECTORY_LABELS
    entry->verified_revision = 0;
#endif
    mtx_unlock(&gate);

    struct fl_directory_labels labels = {0};
    strcpy(labels.old, old);
    strcpy(labels.target, target);
    if (object) {
        // Establish an independent baseline before sending a mutation. If
        // the reply is lost, an already divergent target must never be
        // mistaken for a successful write by this transaction.
        char actual[FL_VOLUME_LABEL_MAX];
        long n = volume_op(32, object, 0, actual, sizeof actual);
        if (n < 0 || (size_t)n != strlen(old) + 1 || memcmp(actual, old, n)) {
            mtx_lock(&gate);
            if (entry->relabeling == token)
                entry->relabeling = 0;
            mtx_unlock(&gate);
            return n < 0 ? (int)n : -ESTALE;
        }
        rc = volume_op(FL_VOLUME_DIRECTORY_RELABEL, object, 0, &labels, sizeof labels);
    } else {
        rc = volume_op(30, token, 0, labels.target, strlen(target) + 1);
    }

    mtx_lock(&gate);
    int reserved = entry->relabeling == token;
    int stale = !reserved || entry->revision != revision || entry->publisher != publisher ||
                entry->object != object || entry->dir.uid != owner || strcmp(entry->name, path) ||
                strcmp(entry->dir.label, old);
    if (!rc && !stale) {
        entry->object = object ? object : token;
        entry->revision = token;
        strcpy(entry->dir.label, target);
        entry->relabeling = 0;
        mtx_unlock(&gate);
        return 0;
    }
    mtx_unlock(&gate);

    // A timeout may have lost a successful response. The same serialized
    // channel observes the original mutation before the conditional undo.
    // Never delete a pre-existing inode or undo a rejected comparison.
    int ambiguous = rc == -EIO || rc == -ETIMEDOUT;
    if (!object && (!rc || ambiguous))
        retire_directory(token);
    if (object && reserved && (!rc || ambiguous)) {
        int undo = volume_op(FL_VOLUME_DIRECTORY_RELABEL, object, 1, &labels, sizeof labels);
        if (undo)
            rc = -EIO;
    }
    mtx_lock(&gate);
    if (entry->relabeling == token)
        entry->relabeling = 0;
    mtx_unlock(&gate);
    return rc ? rc : -ESTALE;
}
