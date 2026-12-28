// SPDX-License-Identifier: GPL-2.0-only
// The private escrow channel carries references before FD batches. Only
// the wire IDs appear in guest memory. Zircon owns all in-flight handles.
#define REF_BATCH 32
static int export_pair(unsigned local_id, zx_handle_t peers[2]);

static int add_parcel_ref(struct fd_list *list, unsigned slots, uint32_t id) {
    if (list->ref_count >= slots)
        return -EINVAL;
    if (!list->ref_count) {
        list->refs = slots <= FD_BATCH ? list->ref_local : calloc(slots, sizeof *list->refs);
        if (!list->refs)
            return -ENOMEM;
    }
    list->refs[list->ref_count++] = id;
    return 0;
}

static int transfer_pair(unsigned owner, uint32_t id, zx_handle_t peers[2]) {
    if ((id >> 16) == owner)
        return export_pair(id & 65535, peers);
    unsigned i = import_position(id);
    if (i == imported_count || imports[i].id != id ||
        !imports[i].peers[0] || !imports[i].peers[1])
        return -EINVAL;
    for (unsigned j = 0; j < 2; ++j) {
        if (zx_handle_duplicate(imports[i].peers[j], ZX_RIGHT_SAME_RIGHTS, &peers[j])) {
            if (j)
                zx_handle_close(peers[0]);
            return -ENOMEM;
        }
    }
    return 0;
}

static int send_ref_batches(const struct fd_list *list, zx_handle_t tx) {
    for (unsigned i = 0; i < list->ref_count; i += REF_BATCH) {
        unsigned n = list->ref_count - i;
        if (n > REF_BATCH)
            n = REF_BATCH;
        zx_handle_t peers[2 * REF_BATCH];
        for (unsigned j = 0; j < n; ++j) {
            int rc = transfer_pair(list->owner, list->refs[i + j], peers + 2 * j);
            if (rc) {
                zx_handle_close_many(peers, 2 * j);
                return rc;
            }
        }
        if (zx_channel_write(tx, 0, list->refs + i, n * sizeof *list->refs, peers, 2 * n))
            return -EIO;
    }
    return 0;
}

static int receive_ref_batches(const struct fd_list *list, struct received *r) {
    if (!r->channel)
        return -EINVAL;
    unsigned local = 0;
    for (unsigned i = 0; i < list->ref_count; ++i)
        local += (list->refs[i] >> 16) == list->owner;
    if (local) {
        if (!r->lease)
            r->lease = calloc(1, sizeof *r->lease);
        if (!r->lease)
            return -ENOMEM;
        r->lease->returned = calloc(2 * local, sizeof(zx_handle_t));
        if (!r->lease->returned)
            return -ENOMEM;
    }
    for (unsigned i = 0; i < list->ref_count; i += REF_BATCH) {
        unsigned n = list->ref_count - i;
        if (n > REF_BATCH)
            n = REF_BATCH;
        uint32_t ids[REF_BATCH], bytes, count;
        zx_handle_t peers[2 * REF_BATCH];
        if (zx_channel_read(r->channel, 0, ids, peers, sizeof ids, 2 * REF_BATCH, &bytes, &count))
            return -EINVAL;
        if (bytes != n * sizeof *ids || count != 2 * n ||
            memcmp(ids, list->refs + i, bytes)) {
            zx_handle_close_many(peers, count);
            return -EINVAL;
        }
        for (unsigned j = 0; j < n; ++j) {
            if ((ids[j] >> 16) == list->owner) {
                struct import_lease *lease = r->lease;
                memcpy(lease->returned + lease->returned_count, peers + 2 * j,
                       2 * sizeof *peers);
                lease->returned_count += 2;
                continue;
            }
            unsigned k = import_position(ids[j]);
            if (k == imported_count || imports[k].id != ids[j] || !imports[k].buffers) {
                zx_handle_close_many(peers + 2 * j, count - 2 * j);
                return -EINVAL;
            }
            // One pair per importing process, even with overlapping buffers.
            // A weak-only import may need a fresh strong peer.
            for (unsigned h = 0; h < 2; ++h) {
                if (imports[k].peers[h])
                    zx_handle_close(peers[2 * j + h]);
                else
                    imports[k].peers[h] = peers[2 * j + h];
            }
        }
    }
    return 0;
}
