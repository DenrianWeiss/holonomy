// A handle is meaningful only after import through a checked offset table.
// Exported addresses and cookies stay local to the originating process.
struct flat {
    uint32_t type, flags;
    uint64_t object, cookie;
};
#include "exports.inc"
#include "imports.inc"
#include "leases.inc"
static zx_handle_t inbox;
static size_t payload(const struct tx *t) { return ((t->size + 7) & ~7UL) + t->offset_size; }
#include "fds.inc"
static int translate(struct packet *p, unsigned pid, int sending, struct fd_list *fds,
                     struct import_lease **lease) {
    if (p->tx.size > sizeof p->body || p->tx.offset_size > sizeof p->body ||
        p->tx.offset_size % 8 || payload(&p->tx) > sizeof p->body)
        return -22;
#ifdef FL_BINDER_REMOTE_REFS
    // The sender can drop its last reference immediately after a oneway
    // call. Include its target even if the offset table is empty.
    unsigned slots = p->tx.offset_size / 8 + 1;
    fds->owner = pid;
    if ((p->tx.flags & 1) && p->tx.target) {
        int rc = add_parcel_ref(fds, slots, p->tx.target);
        if (rc)
            return rc;
    }
#endif
    uint64_t end = 0;
    for (unsigned i = 0; i < p->tx.offset_size; i += 8) {
        uint64_t off;
        memcpy(&off, p->body + ((p->tx.size + 7) & ~7UL) + i, 8);
        if (off < end || off > p->tx.size || p->tx.size - off < sizeof(struct flat) || off % 4)
            return -22;
        struct flat obj;
        memcpy(&obj, p->body + off, sizeof obj);
        end = off + sizeof obj;
        if (obj.type == BINDER_FD) {
            int rc = add_parcel_fd(fds, p->tx.offset_size / 8, off);
            if (rc)
                return rc;
            continue;
        }
#ifdef FL_BINDER_REMOTE_REFS
        // Save wire IDs before resolving handles returned to their owner.
        uint32_t id_on_wire = obj.type == 0x73682a85 ? obj.object : 0;
#endif
        if (sending && obj.type == 0x73622a85) {
            if (!obj.object && !obj.cookie)
                continue;
            unsigned j;
            int rc = export_node_id(&obj, &j);
            if (rc)
                return rc;
            obj.type = 0x73682a85;
            obj.object = (pid << 16) | j;
            obj.cookie = 0;
        } else if (obj.type == 0x73682a85) {
            unsigned id = (unsigned)obj.object;
            if (sending && !strong_import(id))
                return -22;
            if (!sending && (id >> 16) == pid) {
                if (!(id & 65535) || (id & 65535) > local_count)
                    return -22;
                obj = exports[id & 65535].object;
            } else if (!sending) {
                unsigned before = imported_capacity;
                int rc = retain_parcel_handle(lease, p->tx.offset_size / 8, id, obj.flags);
                if (rc || before != imported_capacity)
                    TRACE("FL_BINDER_IMPORT owner=%u count=%u capacity=%u rc=%d\n",
                          pid, imported_count, imported_capacity, rc);
                if (rc)
                    return rc;
            }
        } else if (obj.type != 0x73622a85 || obj.object || obj.cookie) {
            // The referenced word may be application data if offsets are
            // malformed. Report only transport metadata and sample repeats.
            static unsigned rejected[2];
            unsigned n = ++rejected[!!sending];
            if (n <= 8 || !(n & (n - 1)))
                TRACE("FL_BINDER_BAD_OBJECT pid=%u send=%d code=%x bytes=%lu index=%u objects=%lu samples=%u\n",
                      pid, sending, p->tx.code, p->tx.size, i / 8, p->tx.offset_size / 8, n);
            return -95;
        }
#ifdef FL_BINDER_REMOTE_REFS
        if (sending && obj.type == 0x73682a85)
            id_on_wire = obj.object;
        if (id_on_wire) {
            int rc = add_parcel_ref(fds, slots, id_on_wire);
            if (rc)
                return rc;
        }
#endif
        memcpy(p->body + off, &obj, sizeof obj);
    }
    return 0;
}
