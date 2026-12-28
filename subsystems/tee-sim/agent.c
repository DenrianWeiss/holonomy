// SPDX-License-Identifier: GPL-2.0-only
#include "agent.h"
#include "commercial_ta.h"
#include <liblinux/fl_port.h>
#include <string.h>
#ifdef __Fuchsia__
#include <zircon/syscalls.h>
#else
#define ZX_USER_SIGNAL_0 ((zx_signals_t)1u << 24)
#define ZX_USER_SIGNAL_1 ((zx_signals_t)1u << 25)
#define ZX_VM_PERM_READ 1u
#define ZX_VM_PERM_WRITE 2u
#define ZX_VM_CAN_MAP_READ (1u << 7)
#define ZX_VM_CAN_MAP_WRITE (1u << 8)
#define ZX_RIGHT_WAIT ((zx_rights_t)1u << 14)
#define ZX_TIME_INFINITE INT64_MAX
#define ZX_ERR_TIMED_OUT (-21)
zx_status_t zx_object_signal(zx_handle_t, zx_signals_t, zx_signals_t);
zx_status_t zx_handle_close(zx_handle_t);
zx_status_t zx_vmar_destroy(zx_handle_t);
zx_status_t zx_vmo_create(uint64_t, uint32_t, zx_handle_t *);
zx_status_t zx_event_create(uint32_t, zx_handle_t *);
zx_status_t zx_vmar_allocate(zx_handle_t, uint32_t, uint64_t, size_t, zx_handle_t *, uintptr_t *);
zx_status_t zx_vmar_map(zx_handle_t, uint32_t, uint64_t, zx_handle_t, uint64_t, size_t, uintptr_t *);
zx_status_t zx_vmo_write(zx_handle_t, const void *, uint64_t, size_t);
zx_status_t zx_vmo_read(zx_handle_t, void *, uint64_t, size_t);
zx_status_t zx_handle_duplicate(zx_handle_t, zx_rights_t, zx_handle_t *);
zx_status_t zx_object_wait_one(zx_handle_t, zx_signals_t, zx_time_t, zx_signals_t *);
#endif

enum phase { IDLE, POSTED, DELIVERED, REPLIED };
struct agent {
    struct fl_tc_file *owner;
    uint32_t id, size;
    zx_handle_t region, vmo, event;
    enum phase phase;
    bool waiting;
};
static struct agent agents[8];
static struct agent *find(uint32_t id) {
    for (unsigned i = 0; i < 8; ++i)
        if (agents[i].owner && agents[i].id == id)
            return &agents[i];
    return NULL;
}
static void drop(struct agent *a) {
    if (a->event) {
        zx_object_signal(a->event, 0, ZX_USER_SIGNAL_1);
        zx_handle_close(a->event);
    }
    if (a->region) {
        zx_vmar_destroy(a->region);
        zx_handle_close(a->region);
    }
    if (a->vmo)
        zx_handle_close(a->vmo);
    *a = (struct agent){0};
}
void fl_agent_cleanup(struct fl_tc_file *file) {
    for (unsigned i = 0; i < 8; ++i)
        if (agents[i].owner == file)
            drop(&agents[i]);
}
static long attach(struct fl_tc_file *file, uintptr_t arg, zx_handle_t arena) {
    struct fl_tc_registration reg;
    if (__arch_copy_from_user(&reg, (void *)arg, sizeof reg))
        return -14;
    if (!reg.id || !reg.size || reg.size > 8192)
        return -22;
    if (find(reg.id))
        return -16;
    for (unsigned i = 0; i < 8; ++i) {
        struct agent *a = &agents[i];
        if (a->owner)
            continue;
        size_t n = (reg.size + 4095u) & ~4095u;
        uintptr_t base;
        if (zx_event_create(0, &a->event) || zx_vmo_create(n, 0, &a->vmo) ||
            zx_vmar_allocate(arena, ZX_VM_CAN_MAP_READ | ZX_VM_CAN_MAP_WRITE, 0, n,
                             &a->region, &base) ||
            zx_vmar_map(a->region, ZX_VM_PERM_READ | ZX_VM_PERM_WRITE, 0, a->vmo,
                        0, n, &reg.buffer)) {
            drop(a);
            return -12;
        }
        if (__arch_copy_to_user((void *)arg, &reg, sizeof reg)) {
            drop(a);
            return -14;
        }
        a->owner = file;
        a->id = reg.id;
        a->size = reg.size;
        return 0;
    }
    return -28;
}
int fl_agent_post(uint32_t id, const void *request, size_t n) {
    struct agent *a = find(id);
    if (!a)
        return -2;
    if (a->phase != IDLE)
        return -16;
    if (!request || !n || n > a->size)
        return -22;
    if (zx_vmo_write(a->vmo, request, 0, n) || zx_object_signal(a->event, 0, ZX_USER_SIGNAL_0))
        return -5;
    a->phase = POSTED;
    return 0;
}
int fl_agent_collect(uint32_t id, void *reply, size_t n) {
    struct agent *a = find(id);
    if (!a)
        return -2;
    if (a->phase != REPLIED)
        return -11;
    if (!reply || !n || n > a->size)
        return -22;
    if (zx_vmo_read(a->vmo, reply, 0, n))
        return -5;
    a->phase = IDLE;
    return 0;
}
// A guest-supplied, resettable clock. Never use for authentication or expiry.
int fl_agent_wall_ms(const struct fl_tc_file *file, uint64_t *ms) {
    if (!file || !ms)
        return -22;
    if (!file->privileged || !file->ctx.dev)
        return -13;
    if (!file->clock_set)
        return -61;
    int64_t now;
    if (fl_monotonic_ns(&now) || now < file->sampled_ns)
        return -5;
    *ms = file->wall_ms + (uint64_t)(now - file->sampled_ns) / 1000000;
    return 0;
}
static int register_app(struct fl_tc_file *file, const uint8_t id[16]) {
#ifdef FL_IZIRCONEE
    extern bool fl_iz_active(void);
    extern int iz_register_uuid(TEEC_Context *, const uint8_t[16]);
    if (fl_iz_active())
        return iz_register_uuid(&file->ctx, id);
#else
    (void)file;
#endif
    fl_sim_register_loaded_uuid(id);
    return 0;
}

long fl_agent_control(struct fl_tc_file *file, unsigned cmd, uintptr_t arg, zx_handle_t arena,
                      void (*release)(void), void (*acquire)(void)) {
    if (!file->privileged || !file->ctx.dev)
        return -13;
    if (cmd == FL_TC_SET_NATIVE_ID) {
        // Binary native_packages.xml buffer, not a 4-byte integer. Unrecognized
        // headers still succeed so TcuAuthentication completes.
        uint8_t hdr[0x34];
        if (!arg || __arch_copy_from_user(hdr, (void *)arg, sizeof hdr))
            return -14;
        uint32_t size, magic, count;
        memcpy(&size, hdr, 4);
        memcpy(&magic, hdr + 8, 4);
        memcpy(&count, hdr + 0x20, 4);
        if (magic != 0xdadadada || size < sizeof hdr || size > (1u << 20) ||
            count > 4096 || (uint64_t)count * 24 + sizeof hdr > size)
            return 0;
        for (uint32_t i = 0; i < count; ++i) {
            uint8_t entry[24];
            uintptr_t addr = arg + sizeof hdr + (uintptr_t)i * sizeof entry;
            if (__arch_copy_from_user(entry, (void *)addr, sizeof entry))
                return -14;
            int rc = register_app(file, entry + 8);
            if (rc)
                return rc;
        }
        return 0;
    }
    if (cmd == FL_TC_LOAD_APP) {
        // Match the tzdriver header only. Encrypted payloads are never parsed.
        struct fl_tc_secfile header;
        if (!arg || __arch_copy_from_user(&header, (void *)arg, sizeof header))
            return -14;
        if (header.type >= 4)
            return -22;
        int rc = register_app(file, header.uuid);
        if (rc)
            return rc;
        header.error = (int32_t)TEEC_SUCCESS;
        return __arch_copy_to_user((void *)arg, &header, sizeof header) ? -14 : 0;
    }
    if (cmd == 0xc0047414u)
        return 0;
    if (cmd == 0xc0047415u) {
        const uint32_t version = 3;
        return !arg || __arch_copy_to_user((void *)arg, &version, sizeof version) ? -14 : 0;
    }
    if (cmd == 0xc0207421u)
        return 0;
    if (cmd == FL_TC_SYNC_TIME) {
        struct fl_tc_time t;
        int64_t now;
        if (!arg || __arch_copy_from_user(&t, (void *)arg, sizeof t))
            return -14;
        if (t.millis >= 1000)
            return -22;
        if (fl_monotonic_ns(&now))
            return -5;
        file->wall_ms = (uint64_t)t.seconds * 1000 + t.millis;
        file->sampled_ns = now;
        file->clock_set = true;
        return 0;
    }
    if (cmd == FL_TC_FS_SIZE) {
        const uint32_t size = 4096;
        return __arch_copy_to_user((void *)arg, &size, sizeof size) ? -14 : 0;
    }
    if (cmd == FL_TC_REGISTER)
        return attach(file, arg, arena);
    if (cmd != FL_TC_UNREGISTER && cmd != FL_TC_WAIT && cmd != FL_TC_RESPOND)
        return -25;
    struct agent *a = find((uint32_t)arg);
    if (!a || a->owner != file)
        return -2;
    if (cmd == FL_TC_UNREGISTER) {
        drop(a);
        return 0;
    }
    if (cmd == FL_TC_RESPOND) {
        if (a->phase != DELIVERED)
            return -22;
        a->phase = REPLIED;
        return 0;
    }
    if (a->waiting || a->phase == DELIVERED || a->phase == REPLIED)
        return -16;
    zx_handle_t ref;
    if (zx_handle_duplicate(a->event, ZX_RIGHT_WAIT, &ref))
        return -5;
    a->waiting = true;
    release();
    zx_signals_t signals = 0;
    zx_status_t status = zx_object_wait_one(ref, ZX_USER_SIGNAL_0 | ZX_USER_SIGNAL_1,
                                            ZX_TIME_INFINITE, &signals);
    acquire();
    // A closed slot may already belong to another registration. Check the
    // retained event again after acquiring the gate, before touching the slot.
    zx_status_t closed = zx_object_wait_one(ref, ZX_USER_SIGNAL_1, 0, NULL);
    zx_handle_close(ref);
    if (closed != ZX_ERR_TIMED_OUT)
        return -125;
    a->waiting = false;
    if (status || a->phase != POSTED || zx_object_signal(a->event, ZX_USER_SIGNAL_0, 0))
        return -5;
    a->phase = DELIVERED;
    return 0;
}
