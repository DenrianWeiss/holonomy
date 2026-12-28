// SPDX-License-Identifier: GPL-2.0-only
// printk uses text. HiSysEvent carries binary data with embedded zeroes.
#include <liblinux/events.h>
#include <liblinux/kmsg-ring.h>
#include <pthread.h>
#include <stdio.h>
#include <stdatomic.h>
#include <string.h>
#include <zircon/syscalls.h>
#include <zircon/process.h>
#include <zircon/syscalls/object.h>

static pthread_mutex_t event_lock = PTHREAD_MUTEX_INITIALIZER;
static zx_handle_t writer;

// A DevHost consumer owns the returned reader. Close the sink explicitly
// before attaching a different consumer, even if the old peer has died.
int fl_sysevent_open(zx_handle_t *reader) {
    if (!reader)
        return -22;
    pthread_mutex_lock(&event_lock);
    int rc = -16;
    if (!writer)
        rc = zx_socket_create(ZX_SOCKET_DATAGRAM, &writer, reader) ? -12 : 0;
    pthread_mutex_unlock(&event_lock);
    return rc;
}

void fl_sysevent_close(void) {
    pthread_mutex_lock(&event_lock);
    if (writer)
        zx_handle_close(writer);
    writer = ZX_HANDLE_INVALID;
    pthread_mutex_unlock(&event_lock);
}

int liblinux_pal_sysevent_write(const char *data, size_t size) {
    if (!data || !size)
        return -22;
    if (size > 2048 - 6)
        return -90;
    // Match drivers/staging/hisysevent/hiview_hisysevent.c's /dev/bbox
    // scatter write. Append a zero locally without reading past raw_data.
    unsigned char packet[2048];
    uint32_t check = 0x7bcdabcd;
    memcpy(packet, &check, sizeof check);
    memcpy(packet + sizeof check, data, size);
    size += sizeof check;
    packet[size++] = 0;
    size_t sent = 0;
    pthread_mutex_lock(&event_lock);
    int status = writer ? zx_socket_write(writer, 0, packet, size, &sent) : ZX_ERR_BAD_STATE;
    pthread_mutex_unlock(&event_lock);
    switch (status) {
    case ZX_OK:
        return sent == size ? (int)sent : -5;
    case ZX_ERR_BAD_STATE:
        return -19;
    case ZX_ERR_SHOULD_WAIT:
        return -11;
    case ZX_ERR_PEER_CLOSED:
        return -32;
    default:
        return -5;
    }
}

// Per-runner printk history. Dump paths may run inside a panic or interrupt
// the original writer. Drop a contended record instead of blocking there.
static atomic_flag history_busy = ATOMIC_FLAG_INIT;
static struct fl_rdr_log early_record;
static struct fl_rdr_log *record = &early_record;
static zx_handle_t record_vmo;
static _Atomic(zx_handle_t) restart_event;
static struct fl_kmsg_ring *kmsg_ring;
static zx_handle_t kmsg_vmo;
static zx_handle_t kmsg_event;
static _Atomic unsigned kmsg_last_prio = FL_KMSG_DEFAULT_PRIO;

// Huawei registers the printk ring for AP crash capture in init/main.c.
// Keep the writer private and transfer only read/inspect and wait rights.
// Both objects have runner lifetime. Registration preserves pre-init logs.
int rdr_ap_early_init(void) {
    if (!__atomic_load_n(&kmsg_ring, __ATOMIC_ACQUIRE)) {
        zx_handle_t kvmo = 0, kev = 0;
        uintptr_t kaddr = 0;
        if (!zx_vmo_create(sizeof(struct fl_kmsg_ring), 0, &kvmo)) {
            static const char kname[] = "liblinux.kmsg";
            zx_object_set_property(kvmo, ZX_PROP_NAME, kname, sizeof kname - 1);
            if (!zx_event_create(0, &kev) &&
                !zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                             0, kvmo, 0, sizeof(struct fl_kmsg_ring), &kaddr)) {
                struct fl_kmsg_ring *mapped = (struct fl_kmsg_ring *)kaddr;
                fl_kmsg_ring_init(mapped);
                atomic_store_explicit(&kmsg_last_prio, FL_KMSG_DEFAULT_PRIO, memory_order_relaxed);
                kmsg_vmo = kvmo;
                kmsg_event = kev;
                __atomic_store_n(&kmsg_ring, mapped, __ATOMIC_RELEASE);
                kvmo = 0;
                kev = 0;
            }
        }
        if (kvmo)
            zx_handle_close(kvmo);
        if (kev)
            zx_handle_close(kev);
    }
    if (atomic_load_explicit(&restart_event, memory_order_acquire))
        return 0;
    zx_handle_t vmo = 0, event = 0;
    uintptr_t addr;
    int rc = -12;
    if (zx_vmo_create(sizeof *record, 0, &vmo) || zx_event_create(0, &event) ||
        zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                    0, vmo, 0, sizeof *record, &addr))
        goto fail;
    static const char name[] = "liblinux.printk";
    zx_object_set_property(vmo, ZX_PROP_NAME, name, sizeof name - 1);
    rc = -16;
    if (!atomic_flag_test_and_set_explicit(&history_busy, memory_order_acquire)) {
        if (!record_vmo) {
            memcpy((void *)addr, record, sizeof *record);
            record = (void *)addr;
            record_vmo = vmo;
            atomic_store_explicit(&restart_event, event, memory_order_release);
            atomic_flag_clear_explicit(&history_busy, memory_order_release);
            return 0;
        }
        atomic_flag_clear_explicit(&history_busy, memory_order_release);
        rc = 0;
    }
    zx_vmar_unmap(zx_vmar_root_self(), addr, sizeof *record);
fail:
    if (vmo)
        zx_handle_close(vmo);
    if (event)
        zx_handle_close(event);
    return rc;
}

int fl_rdr_open(zx_handle_t *log, zx_handle_t *request) {
    if (!log || !request || request == log)
        return -22;
    zx_handle_t event = atomic_load_explicit(&restart_event, memory_order_acquire);
    if (!event)
        return -19;
    zx_handle_t reader;
    if (zx_handle_duplicate(record_vmo, ZX_RIGHT_READ | ZX_RIGHT_MAP | ZX_RIGHT_GET_PROPERTY |
                            ZX_RIGHT_TRANSFER | ZX_RIGHT_INSPECT, &reader))
        return -12;
    if (zx_handle_duplicate(event, ZX_RIGHT_WAIT | ZX_RIGHT_TRANSFER, request)) {
        zx_handle_close(reader);
        return -12;
    }
    *log = reader;
    return 0;
}

int fl_kmsg_ring_export(zx_handle_t *vmo_out, zx_handle_t *event_out) {
    if (!vmo_out || !event_out)
        return -22;
    *vmo_out = 0;
    *event_out = 0;
    struct fl_kmsg_ring *ring = __atomic_load_n(&kmsg_ring, __ATOMIC_ACQUIRE);
    if (!ring || !kmsg_vmo || !kmsg_event)
        return -19;
    zx_handle_t vmo = 0, event = 0;
    if (zx_handle_duplicate(kmsg_vmo, ZX_RIGHT_READ | ZX_RIGHT_WRITE | ZX_RIGHT_MAP |
                            ZX_RIGHT_DUPLICATE | ZX_RIGHT_TRANSFER | ZX_RIGHT_GET_PROPERTY, &vmo))
        return -12;
    if (zx_handle_duplicate(kmsg_event, ZX_RIGHT_WAIT | ZX_RIGHT_SIGNAL |
                            ZX_RIGHT_DUPLICATE | ZX_RIGHT_TRANSFER, &event)) {
        zx_handle_close(vmo);
        return -12;
    }
    *vmo_out = vmo;
    *event_out = event;
    return 0;
}

// blackbox_common.c requests a guest reset. Only the external supervisor
// can restart the guest job. Never reboot the physical host from a runner.
void emergency_restart(void) {
    zx_handle_t event = atomic_load_explicit(&restart_event, memory_order_acquire);
    if (!event || zx_object_signal(event, 0, ZX_USER_SIGNAL_0)) {
        static const char msg[] = "FL_RDR restart request unavailable\n";
        zx_debug_write(msg, sizeof msg - 1);
    }
}

static void remember(const char *text, size_t len) {
    if (!len || atomic_flag_test_and_set_explicit(&history_busy, memory_order_acquire))
        return;
    __atomic_add_fetch(&record->sequence, 1, __ATOMIC_ACQ_REL);
    size_t first = sizeof record->history - record->cursor;
    if (first > len)
        first = len;
    memcpy(record->history + record->cursor, text, first);
    memcpy(record->history, text + first, len - first);
    record->cursor = (record->cursor + len) % sizeof record->history;
    record->used = record->used + len < sizeof record->history ? record->used + len : sizeof record->history;
    __atomic_add_fetch(&record->sequence, 1, __ATOMIC_RELEASE);
    atomic_flag_clear_explicit(&history_busy, memory_order_release);
}
bool liblinux_get_hm_log_buffer(char *dst, unsigned capacity, size_t *copied) {
    if (copied)
        *copied = 0;
    if (!dst || !capacity || atomic_flag_test_and_set_explicit(&history_busy, memory_order_acquire))
        return false;
    size_t n = capacity < record->used ? capacity : record->used;
    size_t start = (record->cursor + sizeof record->history - n) % sizeof record->history;
    size_t first = sizeof record->history - start;
    if (first > n)
        first = n;
    memcpy(dst, record->history + start, first);
    memcpy(dst + first, record->history, n - first);
    atomic_flag_clear_explicit(&history_busy, memory_order_release);
    if (copied)
        *copied = n;
    return n != 0;
}

// Huawei vprintk_emit counts the terminating zero in len. Keep each
// debuglog write short enough for a single Zircon debug record.
void liblinux_pal_log_store(int level, const char *text, int len) {
    if (!text || len <= 0 || len > 1024)
        return;
    if (!text[len - 1])
        --len;
    remember(text, len);
    struct fl_kmsg_ring *ring = __atomic_load_n(&kmsg_ring, __ATOMIC_ACQUIRE);
    if (ring) {
        int cont = 0;
        unsigned prev = atomic_load_explicit(&kmsg_last_prio, memory_order_relaxed);
        unsigned prio = fl_kmsg_kernel_prio(level, prev, &cont);
        if (!cont)
            atomic_store_explicit(&kmsg_last_prio, prio, memory_order_relaxed);
        if (!fl_kmsg_ring_append(ring, prio, cont, (uint64_t)zx_clock_get_monotonic(),
                                 text, (size_t)len, 1) && kmsg_event)
            zx_object_signal(kmsg_event, 0, ZX_USER_SIGNAL_0);
    }
    // Keep the kernel ring complete. Rate-limit only two known repetitive
    // warnings on the serial console. Preserve the first examples and counts.
    if (level == 4) {
        static const char range[] = "liblinux: memmap_init_zone_range: start_pfn=";
        static const char umask[] = "get kthread umask!";
        static atomic_uint counts[2];
        int kind = len >= (int)sizeof range - 1 && !memcmp(text, range, sizeof range - 1) ? 0 :
                   len >= (int)sizeof umask - 1 && !memcmp(text, umask, sizeof umask - 1) ? 1 : -1;
        if (kind >= 0) {
            unsigned n = atomic_fetch_add_explicit(&counts[kind], 1, memory_order_relaxed) + 1;
            if (n > 8 && (n & (n - 1)))
                return;
            if (n > 8) {
                char line[80];
                int size = snprintf(line, sizeof line, "FL_PRINTK_COUNT kind=%s count=%u\n",
                                    kind ? "umask" : "zone", n);
                zx_debug_write(line, size);
            }
        }
    }
    while (len) {
        char record[196];
        int n = snprintf(record, sizeof record, "FL_PRINTK <%d> ", level);
        if (n <= 0 || n >= (int)sizeof record - 1)
            return;
        int part = (int)sizeof record - n - 1;
        if (len < part)
            part = len;
        memcpy(record + n, text, part);
        n += part;
        if (record[n - 1] != '\n')
            record[n++] = '\n';
        if (zx_debug_write(record, n))
            return;
        text += part;
        len -= part;
    }
}
