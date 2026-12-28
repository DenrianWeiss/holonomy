// SPDX-License-Identifier: GPL-2.0-only
// Queue only stable, read-only publication snapshots. The registry owns
// the snapshot; a queued slot is not a reference to a reallocatable entry.
// All ring operations and entry state changes are serialized by gate.
enum { WB_LIMIT = 2048, WB_BYTES = 64 * 1024 * 1024 };
struct bundle_job { unsigned slot, charge; uint64_t gen; };
static struct bundle_job wb_ring[WB_LIMIT];
static unsigned wb_head, wb_count, wb_bytes, wb_online;
static cnd_t wb_ready;

static zx_handle_t bundle_freeze(zx_handle_t src, uint64_t size) {
    if (!wb_online || size > 512 * 1024 || size > FL_VOLUME_VMO_CHUNK)
        return 0;
    zx_handle_t snap = 0, ro = 0;
    if (zx_vmo_create_child(src, ZX_VMO_CHILD_SNAPSHOT | ZX_VMO_CHILD_NO_WRITE,
                            0, size, &snap))
        return 0;
    // A queued COW child keeps num_children set on the installer inode.
    // Pin and sealing must reject live children, so use COW only to take
    // a coherent copy and never publish or enqueue the child itself.
    zx_handle_t independent = 0;
    if (zx_vmo_create(size, 0, &independent)) {
        zx_handle_close(snap);
        return 0;
    }
    unsigned char block[8192];
    for (uint64_t at = 0; at < size; at += sizeof block) {
        size_t n = size - at < sizeof block ? size - at : sizeof block;
        if (zx_vmo_read(snap, block, at, n) || zx_vmo_write(independent, block, at, n)) {
            zx_handle_close(snap);
            zx_handle_close(independent);
            return 0;
        }
    }
    zx_handle_close(snap);
    if (zx_handle_replace(independent, bundle_rights | ZX_RIGHT_DUPLICATE, &ro))
        return 0;
    return ro;
}
static int bundle_admit(uint64_t size) {
    unsigned charge = (unsigned)((size + 4095) & ~4095ULL);
    return wb_count < WB_LIMIT && charge <= WB_BYTES - wb_bytes;
}
static void bundle_queue(struct bundle_entry *entry) {
    unsigned charge = (unsigned)((entry->size + 4095) & ~4095ULL);
    wb_ring[(wb_head + wb_count) % WB_LIMIT] = (struct bundle_job){
        (unsigned)(entry - bundles) + 1, charge, entry->gen};
    wb_bytes += charge;
    ++wb_count;
    cnd_signal(&wb_ready);
}
static int bundle_drain(void *unused) {
    (void)unused;
    unsigned done = 0, stale = 0, failed = 0;
    for (;;) {
        mtx_lock(&gate);
        while (!wb_count)
            cnd_wait(&wb_ready, &gate);
        struct bundle_job job = wb_ring[wb_head];
        wb_head = (wb_head + 1) % WB_LIMIT;
        --wb_count;
        wb_bytes -= job.charge;
        struct bundle_entry *e = &bundles[job.slot - 1];
        if (e->gen != job.gen || !e->vmo || e->object || e->busy) {
            ++stale;
            mtx_unlock(&gate);
            continue;
        }
        zx_handle_t src;
        if (zx_handle_duplicate(e->vmo, ZX_RIGHT_SAME_RIGHTS, &src)) {
            ++failed;
            mtx_unlock(&gate);
            continue;
        }
        e->busy |= BUNDLE_BUSY_STORE;
        uint64_t size = e->size;
        char label[256];
        memcpy(label, e->label, sizeof label);
        mtx_unlock(&gate);
        zx_handle_t readback = 0;
        struct fl_volume_pin_info birth = {0};
        uint64_t id = volume_publish(src, size, *label ? label : NULL, &readback, &birth);
        zx_handle_close(src);
        mtx_lock(&gate);
        e = &bundles[job.slot - 1];
        if (!id)
            ++failed; // leave the snapshot available for synchronous retry on pin
        else if (e->gen == job.gen && !e->object && e->vmo) {
            e->object = id;
            e->birth = bundle_birth_info(birth.stat, birth.flags, birth.reserved, size);
            id = 0;
            zx_handle_close(e->vmo);
            // Publish only the verified native readback of this generation.
            e->vmo = readback;
            readback = 0;
            if (e->vmo)
                cache_touch(e);
        } else
            ++stale;
        bundle_clear_busy_locked(job.slot, job.gen, BUNDLE_BUSY_STORE);
        unsigned pending = wb_count;
        mtx_unlock(&gate);
        if (readback)
            zx_handle_close(readback);
        if (id)
            volume_drop(id);
        ++done;
        if (!(done & (done - 1)) || !(done % 1024)) {
            char msg[120];
            snprintf(msg, sizeof msg, "FL_BUNDLE_WB done=%u pending=%u stale=%u failed=%u\n",
                     done, pending, stale, failed);
            zx_debug_write(msg, strlen(msg));
        }
    }
}
