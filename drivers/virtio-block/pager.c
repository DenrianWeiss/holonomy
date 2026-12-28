// All runners share read-only pager VMOs. Disk N starts at N * 4 GiB. The last disk can extend beyond its slot.
// Only the launcher receives the DMA handles and supply rights.
#include "device.h"
#include <stdio.h>
#include <string.h>
#include <threads.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/port.h>
static zx_handle_t pager, port, volume, supply;
#ifdef FL_CORE_LAUNCH
#include "cold-pages.h"
// Keep HAP/HSP evictions independent of the large reverse-map set of
// process code and library slices. All keys use the same immutable
// disk coordinates. Only a read-only duplicate is inherited by supervisors.
#include "stream-cache.h"
extern zx_handle_t guest_packages[FL_PACKAGE_HANDLES];
static zx_handle_t packages[FL_PACKAGE_VMOS];
static struct cold_pages cold;
static struct stream_cache streams;
static uint64_t package_stream_span;
static unsigned package_count;
// Publish successful hints to the launcher's independent audit thread.
static zx_handle_t audit_event;
zx_handle_t pager_audit_event(void) { return audit_event; }
static unsigned hinted_slots;
unsigned pager_hinted_slots(void) {
    return __atomic_load_n(&hinted_slots, __ATOMIC_ACQUIRE);
}
static int retire_stream(unsigned slot) {
    // Ordinary cache accounting only advises the kernel. Actual reclamation
    // is separate, requires an exclusive lease, and measures physical bytes.
    int rc = zx_vmo_op_range(packages[FL_PACKAGE_SHARDS + slot],
                           ZX_VMO_OP_DONT_NEED, package_base(package_window(slot)),
                           package_stream_span, NULL, 0);
    if (!rc)
        __atomic_fetch_or(&hinted_slots, 1u << slot, __ATOMIC_RELEASE);
    return rc;
}
static void stream_supply(unsigned slot, size_t n) {
    unsigned before = streams.drops;
    int status = streams.error;
    stream_account(&streams, slot, n, retire_stream);
    if (status != streams.error || (before != streams.drops &&
        !(streams.drops & (streams.drops - 1)))) {
        char msg[144];
        snprintf(msg, sizeof msg, "FL_STREAM_CACHE drops=%u supplied_mib=%lu retired_mib=%lu rc=%d\n",
                 streams.drops, streams.supplied >> 20, streams.retired >> 20, streams.error);
        zx_debug_write(msg, strlen(msg));
    }
}
static int hint_status;
// The cold scanner coalesces neighbouring bands even across files.
// Record ownership during index validation, before starting the first runner.
static uint32_t owners[sizeof cold.age / sizeof cold.age[0]];
void pager_package_range(unsigned shard, uint64_t start, uint64_t length) {
    uint64_t cap = (uint64_t)(sizeof owners / sizeof owners[0]) << COLD_SHIFT;
    if (shard >= FL_ARCHIVE_SHARDS || start > cap || length > cap - start)
        return;
    for (unsigned i = (start + COLD_UNIT - 1) >> COLD_SHIFT;
         i < (start + length) >> COLD_SHIFT; ++i)
        owners[i] |= 1u << shard;
    cold_include(&cold, start, length);
}
static int hint_range(uint64_t offset, uint64_t length) {
    // Like Starnix kernel_manager's pager: keep the backing intact.
    // Zircon decides whether to evict. Never zero/decommit guest data.
    unsigned i = offset >> COLD_SHIFT, end = (offset + length) >> COLD_SHIFT;
    while (i < end) {
        unsigned first = i;
        uint32_t mask = owners[i++];
        while (i < end && owners[i] == mask)
            ++i;
        while (mask) {
            unsigned shard = __builtin_ctz(mask);
            mask &= mask - 1;
            hint_status = zx_vmo_op_range(packages[shard], ZX_VMO_OP_DONT_NEED,
                                          (uint64_t)first << COLD_SHIFT,
                                          (uint64_t)(i - first) << COLD_SHIFT, NULL, 0);
            if (hint_status)
                return hint_status;
        }
    }
    return 0;
}
static unsigned reclaimed_slots;
unsigned pager_reclaimed_slots(void) {
    return __atomic_load_n(&reclaimed_slots, __ATOMIC_ACQUIRE);
}

// Only the pager worker can resize or supply these cache VMOs. No mapping,
// user handle or child can initiate faults independently of package_copy.
// DONT_NEED can leave GiBs committed. Under pressure select by *resident*
// size and last supply, even if accounting has already retired this stripe.
static void reclaim_streams(unsigned budget) {
    unsigned skip = 0;
    while (budget && skip != (1u << FL_STREAMS) - 1) {
        unsigned victim = FL_STREAMS;
        for (unsigned i = 0; i < FL_STREAMS; ++i) {
            if (!(skip & (1u << i)) && streams.used[i] &&
                (victim == FL_STREAMS || streams.used[i] < streams.used[victim]))
                victim = i;
        }
        if (victim == FL_STREAMS)
            break;
        skip |= 1u << victim;
        if (!package_exclusive(victim))
            continue;
        zx_handle_t vmo = packages[FL_PACKAGE_SHARDS + victim];
        zx_info_vmo_t info;
        if (zx_object_get_info(vmo, ZX_INFO_VMO, &info, sizeof info, NULL, NULL) ||
            info.committed_bytes < (32ULL << 20)) {
            package_release(victim);
            continue;
        }
        --budget;
        uint64_t before = info.committed_bytes;
        unsigned window = package_window(victim);
        uint64_t size = window ? package_base(window - 1) + package_stream_span : 0;
        zx_time_t begin = zx_clock_get_monotonic();
        int rc = zx_vmo_set_size(vmo, size);
        zx_time_t end = zx_clock_get_monotonic();
        if (!rc) {
            streams.total -= streams.bytes[victim];
            streams.bytes[victim] = 0;
            streams.used[victim] = 0;
            // Only the last window goes permanently to the stable shard.
            if (window)
                package_window_set(victim, window - 1);
            __atomic_fetch_or(&hinted_slots, 1u << victim, __ATOMIC_RELEASE);
        }
        long after = zx_object_get_info(vmo, ZX_INFO_VMO, &info, sizeof info, NULL, NULL)
                         ? -1L : (long)(info.committed_bytes >> 20);
        if (rc || window)
            package_release(victim);
        else
            __atomic_fetch_or(&reclaimed_slots, 1u << victim, __ATOMIC_RELEASE);
        char msg[192];
        if (window)
            snprintf(msg, sizeof msg, "FL_STREAM_ROTATE slot=%u before_mib=%lu after_mib=%ld left=%u rc=%d start_ms=%ld resize_us=%ld\n",
                     victim, before >> 20, after, window, rc,
                     (long)(begin / 1000000), (long)((end - begin) / 1000));
        else
            snprintf(msg, sizeof msg, "FL_STREAM_RECLAIM slot=%u before_mib=%lu after_mib=%ld rc=%d start_ms=%ld resize_us=%ld\n",
                     victim, before >> 20, after, rc, (long)(begin / 1000000), (long)((end - begin) / 1000));
        zx_debug_write(msg, strlen(msg));
    }
}
static uint64_t package_resident(uint64_t *shards) {
    uint64_t bytes = 0;
    for (unsigned i = 0; i < package_count; ++i) {
        zx_info_vmo_t info;
        if (zx_object_get_info(packages[i], ZX_INFO_VMO, &info, sizeof info, NULL, NULL))
            return UINT64_MAX;
        bytes += info.committed_bytes;
        if (shards && i + 1 == FL_PACKAGE_SHARDS)
            *shards = bytes;
    }
    return bytes;
}
static inline uint64_t package_bytes(void) {
    return package_resident(NULL);
}
extern uint64_t fl_core_free_bytes(void);
// Called by the single volume pressure monitor between six-second scans.
// Coalesce bursts and keep all VMO mutation on the disk worker. Never
// block an application or the pressure monitor on a pager request.
static unsigned pressure_queued;
void pager_pressure(uint64_t free_bytes) {
    if (free_bytes >= (1024ULL << 20) || package_count != FL_PACKAGE_VMOS ||
        __atomic_exchange_n(&pressure_queued, 1, __ATOMIC_ACQ_REL))
        return;
    zx_port_packet_t trim = {.type = ZX_PKT_TYPE_USER, .key = UINT64_MAX};
    trim.user.u64[0] = 512ULL << 20;
    trim.user.u64[1] = free_bytes < (384ULL << 20) ? 2 : 1;
    trim.user.u64[2] = 1;
    if (zx_port_queue(port, &trim))
        __atomic_store_n(&pressure_queued, 0, __ATOMIC_RELEASE);
}

void pager_age(unsigned tick) {
    static unsigned hinted;
    // One 256 MiB batch per six seconds cannot keep pace with the initial
    // package scan. Under pressure, advance only if the last batch was full.
    // This caller also serves volume requests, so cap extra work by time.
    zx_time_t start = zx_clock_get_monotonic();
    uint64_t free_bytes = fl_core_free_bytes();
    unsigned budget = free_bytes < (2048ULL << 20) ? 3 : 1;
    // Below the kernel critical watermark reduce retained stream charge
    // further. DONT_NEED is advisory, not a measurement of released pages.
    // Do not shrink on this thread: it also services the volume channel.
    if (package_count == FL_PACKAGE_VMOS && free_bytes < (3072ULL << 20)) {
        zx_port_packet_t trim = {.type = ZX_PKT_TYPE_USER, .key = UINT64_MAX};
        trim.user.u64[0] = free_bytes < (768ULL << 20) ? (512ULL << 20) :
                           free_bytes < (1536ULL << 20) ? (1280ULL << 20) : (1536ULL << 20);
        trim.user.u64[1] = free_bytes < (768ULL << 20) ? 2 : free_bytes < (2048ULL << 20);
        int rc = zx_port_queue(port, &trim);
        if (rc && tick % 30 == 0) {
            char msg[80];
            snprintf(msg, sizeof msg, "FL_STREAM_QUEUE rc=%d\n", rc);
            zx_debug_write(msg, strlen(msg));
        }
    }
    for (unsigned i = 0; !hint_status && i < budget; ++i) {
        unsigned n = cold_scan(&cold, tick / 6, hint_range);
        hinted += n;
        if (n < COLD_BATCH || zx_clock_get_monotonic() - start >= 4000000)
            break;
    }
    if (tick % 30 == 0 || budget > 1) {
        uint64_t shards = 0, bytes = package_resident(&shards);
        long package_mib = bytes == UINT64_MAX ? -1L : (long)(bytes >> 20);
        char msg[200];
        snprintf(msg, sizeof msg, "FL_PAGER_COLD t=%u hinted_mib=%u refault_bands=%u rc=%d package_mib=%ld shard_mib=%lu stream_mib=%ld\n",
                 tick, hinted, atomic_load_explicit(&cold.refaults, memory_order_relaxed), hint_status,
                 package_mib, shards >> 20, bytes == UINT64_MAX ? -1L : (long)((bytes - shards) >> 20));
        zx_debug_write(msg, strlen(msg));
    }
}
#endif
static thrd_t thread;
// Boards with a copying block API retain their existing read path.
#ifndef FL_VIRTGPU
static int disk_read_view(unsigned disk, uint64_t offset, const void **data, size_t count) {
    static char buffer[CHUNK];
    int rc = disk_read(disk, offset, buffer, count);
    if (!rc)
        *data = buffer;
    return rc;
}
#endif
// Batch only bytes already requested by this fault. Each DMA transfer
// remains bounded by CHUNK. Never hold a second packet or cross disks.
enum { SUPPLY_SIZE = 2 * CHUNK };
#ifdef FL_CORE_LAUNCH
// Only the pager worker touches the tail of supply. Keep committed pages
// outside the transfer range so a fault can make progress while LMK runs.
enum { RESERVE_STEP = 2 << 20, RESERVE_SIZE = 16 * RESERVE_STEP };
static size_t spare;
static void refill_supply(void) {
    if (spare < RESERVE_SIZE && fl_core_free_bytes() >= (1536ULL << 20) &&
        !zx_vmo_op_range(supply, ZX_VMO_OP_COMMIT, SUPPLY_SIZE + spare, RESERVE_STEP, NULL, 0))
        spare += RESERVE_STEP;
}
static int release_supply(void) {
    if (!spare || zx_vmo_op_range(supply, ZX_VMO_OP_DECOMMIT,
                                   SUPPLY_SIZE + spare - RESERVE_STEP, RESERVE_STEP, NULL, 0))
        return 0;
    spare -= RESERVE_STEP;
    return 1;
}
#else
enum { RESERVE_SIZE = 0 };
#endif
// Concurrent ELF and package faults interleave even on a single disk.
// Keep bounded histories, matching both the pager key and the VMO offset
// (a package can have multiple independent windows at the same disk offset).
struct read_run { uint64_t key, next; unsigned shift; };
enum { READ_RUN_SLOTS = 128 };
struct read_runs { struct read_run slots[READ_RUN_SLOTS]; unsigned cursor; };
static size_t read_window(struct read_runs *runs, uint64_t key, uint64_t at,
                          size_t demand, uint64_t available) {
    if (demand != 4096)
        return demand;
    struct read_run *run = NULL;
    for (unsigned i = 0; i < READ_RUN_SLOTS; ++i) {
        if (runs->slots[i].key == key && runs->slots[i].next == at && at) {
            run = &runs->slots[i];
            break;
        }
    }
    if (!run) {
        run = &runs->slots[runs->cursor++ % READ_RUN_SLOTS];
        // Concurrent ELF faults often evict a run before its second page.
        // For the immutable ROM VMO only, start with eight pages. Package
        // windows keep their one-page cold read and independent accounting.
        unsigned rom = key == 1;
#ifdef FL_CORE_LAUNCH
        rom |= key >= 2 + FL_ARCHIVE_SHARDS && key < 2 + FL_PACKAGE_SHARDS;
#endif
        *run = (struct read_run){.key = key, .shift = rom ? 3 : 0};
    } else if (run->shift < 4) {
        ++run->shift;
    }
    size_t n = demand << run->shift;
    if (n > available || n > CHUNK)
        n = demand;
    run->next = at + n;
    return n;
}
static int serve(void *unused) {
    (void)unused;
    zx_port_packet_t packet;
    struct read_runs runs[DISKS] = {0};
#ifdef FL_VIRTGPU
    uint64_t reads = 0, bytes = 0, requested = 0;
    zx_time_t next = zx_deadline_after(6000000000L);
    zx_time_t disk_ns = 0, supply_ns = 0, peak_ns = 0, write_ns = 0;
    uint64_t batches = 0;
#endif
#ifdef FL_CORE_LAUNCH
    for (unsigned i = 0; i < RESERVE_SIZE / RESERVE_STEP; ++i)
        refill_supply();
    unsigned refill_tick = 0;
#endif
    unsigned attached = 1;
#ifdef FL_CORE_LAUNCH
    attached += package_count;
#endif
    while (!zx_port_wait(port, ZX_TIME_INFINITE, &packet)) {
#ifdef FL_CORE_LAUNCH
        if (spare < RESERVE_SIZE && !(++refill_tick % 256))
            refill_supply();
        if (packet.type == ZX_PKT_TYPE_USER && packet.key == UINT64_MAX) {
            // Recheck delayed pressure work. The regular age scan has
            // its own budget and may have restored headroom already.
            if (!packet.user.u64[2] || fl_core_free_bytes() < (1024ULL << 20))
                reclaim_streams((unsigned)packet.user.u64[1]);
            if (packet.user.u64[2])
                __atomic_store_n(&pressure_queued, 0, __ATOMIC_RELEASE);
            unsigned before = streams.drops;
            int error = streams.error;
            stream_trim(&streams, FL_STREAMS, packet.user.u64[0], retire_stream);
            // Under acute pressure hint one more cold stripe per sample.
            if (packet.user.u64[0] == (512ULL << 20) && before != streams.drops)
                stream_trim(&streams, FL_STREAMS, packet.user.u64[0], retire_stream);
            if (before != streams.drops || error != streams.error) {
                char msg[160];
                snprintf(msg, sizeof msg, "FL_STREAM_TRIM drops=%u retained_mib=%lu retired_mib=%lu rc=%d\n",
                         streams.drops, streams.total >> 20, streams.retired >> 20, streams.error);
                zx_debug_write(msg, strlen(msg));
            }
            if (audit_event)
                zx_object_signal(audit_event, 0, ZX_USER_SIGNAL_0);
            continue;
        }
#endif
        if (packet.type != ZX_PKT_TYPE_PAGE_REQUEST)
            continue;
        if (packet.page_request.command == ZX_PAGER_VMO_COMPLETE) {
            if (!--attached)
                break;
            continue;
        }
        if (packet.page_request.command != ZX_PAGER_VMO_READ)
            continue;
        zx_handle_t target = volume;
#ifdef FL_CORE_LAUNCH
        if (packet.key >= 2 && packet.key - 2 < package_count) {
            unsigned index = packet.key - 2;
            target = packages[index];
        } else if (packet.key != 1)
            continue;
#endif
        uint64_t at = packet.page_request.offset, left = packet.page_request.length;
        while (left) {
            uint64_t logical = at;
#ifdef FL_CORE_LAUNCH
            // Supply at the actual VMO offset but read at disk coordinates.
            if (packet.key >= 2 + FL_PACKAGE_SHARDS)
                logical &= package_base(1) - 1;
#endif
            unsigned disk = logical >> 32;
            if (disk >= DISKS)
                disk = DISKS - 1;
            uint64_t offset = logical - ((uint64_t)disk << 32);
            uint64_t limit = disk_size(disk);
            if (disk < DISKS - 1 && limit > (1ULL << 32))
                limit = 1ULL << 32;
            size_t demand = left < SUPPLY_SIZE ? left : SUPPLY_SIZE;
            if (offset < limit && demand > limit - offset)
                demand = limit - offset;
            size_t goal = offset < limit ?
                read_window(&runs[disk], packet.key, at, demand, limit - offset) : demand;
#ifdef FL_VIRTGPU
            requested += demand;
            zx_time_t begin = zx_clock_get_monotonic(), part = begin;
#endif
#ifdef FL_CORE_LAUNCH
            unsigned retries = 0;
            const char *stage;
retry_fault:
            stage = "disk";
#endif
            size_t n = 0;
            int rc = 0;
            while (n < goal) {
                size_t chunk = goal - n > CHUNK ? CHUNK : goal - n;
                const void *data;
                rc = disk_read_view(disk, offset + n, &data, chunk);
                // Only a one-page demand can generate a speculative read.
                if (rc && goal > demand) {
                    chunk = goal = demand;
                    rc = disk_read_view(disk, offset, &data, chunk);
                }
#ifdef FL_VIRTGPU
                zx_time_t disk_done = zx_clock_get_monotonic();
                disk_ns += disk_done - part;
                part = disk_done;
#endif
                if (rc)
                    break;
                // Copy into the transferable VMO before reusing the queue.
                rc = zx_vmo_write(supply, data, n, chunk);
#ifdef FL_CORE_LAUNCH
                if (rc)
                    stage = "write";
#endif
#ifdef FL_VIRTGPU
                ++reads;
                part = zx_clock_get_monotonic();
                write_ns += part - disk_done;
#endif
                if (rc)
                    break;
                n += chunk;
            }
            // On partial failure preserve completed chunks and fail only
            // the unread suffix, just as for individual page supplies.
            if (n) {
                int status = zx_pager_supply_pages(pager, target, at, n, supply, 0);
                if (status) {
                    rc = status;
#ifdef FL_CORE_LAUNCH
                    stage = "supply";
#endif
                    n = 0;
                }
            }
#ifdef FL_CORE_LAUNCH
            // A failed supply may have consumed pages. Re-read immutable
            // data, drop speculation and never re-submit a completed prefix.
            if (rc == ZX_ERR_NO_MEMORY && retries < 2 && release_supply()) {
                char line[128];
                snprintf(line, sizeof line, "FL_PAGER_RETRY stage=%s offset=%lu spare_mib=%zu\n",
                         stage, at + n, spare >> 20);
                zx_debug_write(line, strlen(line));
                if (!n) {
                    ++retries;
                    goal = demand = 4096;
                    goto retry_fault;
                }
                rc = 0; // account the prefix below, then serve the suffix
            }
#endif
            if (rc) {
                char msg[128];
                snprintf(msg, sizeof msg, "FL_PAGER read error=%d offset=%lu\n", rc, at + n);
                zx_debug_write(msg, strlen(msg));
                zx_pager_op_range(pager, ZX_PAGER_OP_FAIL, target, at + n, left - n, ZX_ERR_IO);
                if (!n)
                    break;
            }
#ifdef FL_CORE_LAUNCH
            if (target != volume && packet.key - 2 < FL_ARCHIVE_SHARDS)
                cold_supply(&cold, at, n);
            if (packet.key >= 2 + FL_PACKAGE_SHARDS)
                stream_supply(packet.key - 2 - FL_PACKAGE_SHARDS, n);
#endif
#ifdef FL_VIRTGPU
            batches += n > CHUNK;
            bytes += n;
            zx_time_t done = zx_clock_get_monotonic();
            supply_ns += done - part;
            if (done - begin > peak_ns)
                peak_ns = done - begin;
            if (done >= next) {
                char msg[224];
                snprintf(msg, sizeof msg, "FL_PAGE_IO reads=%lu bytes=%lu disk=%u requested=%lu\n",
                         reads, bytes, disk, requested);
                zx_debug_write(msg, strlen(msg));
                snprintf(msg, sizeof msg, "FL_PAGE_COST ms=%ld disk_us=%ld supply_us=%ld peak_us=%ld write_us=%ld batches=%lu\n",
                         (long)(done / 1000000), (long)(disk_ns / 1000), (long)((write_ns + supply_ns) / 1000),
                         (long)(peak_ns / 1000), (long)(write_ns / 1000), batches);
                zx_debug_write(msg, strlen(msg));
                disk_ns = supply_ns = peak_ns = write_ns = batches = 0;
                next = zx_deadline_after(6000000000L);
            }
#endif
            if (rc || n >= left)
                break;
            left -= n;
            at += n;
        }
    }
    return 0;
}
int pager_start(zx_handle_t *client) {
    if (disks_start())
        return -1;
    for (unsigned i = 0; i < DISKS; i++) {
        uint64_t n = disk_size(i);
        if (!n || (n & 4095) || n > disk_limit(i))
            return -1;
    }
    uint64_t span = ((uint64_t)(DISKS - 1) << 32) + disk_size(DISKS - 1);
    if (zx_vmo_create(SUPPLY_SIZE + RESERVE_SIZE, 0, &supply) || zx_pager_create(0, &pager) || zx_port_create(0, &port) ||
        zx_pager_create_vmo(pager, 0, port, 1, span, &volume))
        return -1;
#ifdef FL_CORE_LAUNCH
    // Optional. The launcher also performs its periodic audit without this event.
    zx_event_create(0, &audit_event);
    package_stream_span = span;
#endif
    const zx_rights_t reader = ZX_RIGHT_READ | ZX_RIGHT_MAP | ZX_RIGHT_DUPLICATE |
                               ZX_RIGHT_TRANSFER | ZX_RIGHT_GET_PROPERTY;
#ifdef FL_CORE_LAUNCH
    _Static_assert(FL_PACKAGE_HANDLES <= ZX_CHANNEL_MAX_MSG_HANDLES, "package channel capacity");
    for (unsigned i = 0; i < FL_PACKAGE_VMOS; ++i) {
        int cache = i >= FL_PACKAGE_SHARDS;
        int rc = zx_pager_create_vmo(pager, cache ? ZX_VMO_RESIZABLE : 0, port, i + 2,
                                     span + (cache ? package_base(FL_WINDOW_TOP) : 0), &packages[i]);
        if (cache && i == FL_PACKAGE_SHARDS && (rc == ZX_ERR_NOT_SUPPORTED || rc == ZX_ERR_INVALID_ARGS)) {
            // Older kernels without resizable pager VMOs keep ordinary reads.
            for (; i < FL_PACKAGE_VMOS; ++i)
                if (zx_handle_duplicate(volume, reader & ~ZX_RIGHT_MAP, &guest_packages[i]))
                    return -1;
            break;
        }
        if (rc || zx_handle_duplicate(packages[i], cache ? reader & ~ZX_RIGHT_MAP : reader,
                                      &guest_packages[i]))
            return -1;
        ++package_count;
    }
    if (zx_vmo_create(4096, 0, &guest_packages[FL_PACKAGE_VMOS]) || package_map_leases())
        return -1;
    if (package_count == FL_PACKAGE_VMOS)
        for (unsigned i = 0; i < FL_STREAMS; ++i)
            package_window_set(i, FL_WINDOW_TOP);
    char status[96];
    snprintf(status, sizeof status, "FL_STREAM_START maps=%u streams=%u budget_mib=%u\n",
             FL_PACKAGE_SHARDS, package_count - FL_PACKAGE_SHARDS, STREAM_BUDGET >> 20);
    zx_debug_write(status, strlen(status));
#endif
    if (thrd_create(&thread, serve, NULL) != thrd_success)
        return -1;
#ifndef FL_VIRTGPU
    thrd_detach(thread);
#endif
    return zx_handle_duplicate(volume, reader, client);
}

#ifdef FL_VIRTGPU
uint64_t pager_committed_bytes(void) {
    zx_info_vmo_t info;
    if (zx_object_get_info(volume, ZX_INFO_VMO, &info, sizeof info, NULL, NULL))
        return UINT64_MAX;
    uint64_t bytes = info.committed_bytes;
#ifdef FL_CORE_LAUNCH
    uint64_t extra = package_bytes();
    if (extra == UINT64_MAX)
        return UINT64_MAX;
    bytes += extra;
#endif
    return bytes;
}
int pager_stop(void) {
    // Detach enqueues ZX_PAGER_VMO_COMPLETE after outstanding page requests.
    int rc = zx_pager_detach_vmo(pager, volume);
    if (rc)
        return rc;
    int first = 0;
#ifdef FL_CORE_LAUNCH
    for (unsigned i = 0; i < package_count; ++i) {
        rc = zx_pager_detach_vmo(pager, packages[i]);
        if (rc && !first)
            first = rc;
    }
#endif
    // If any VMO failed to detach, serve() still waits for VMO_COMPLETE and
    // may still read disks. Do not block in join or reset/unpin behind it.
    if (first)
        return first;
    int thread_rc = 0;
    if (thrd_join(thread, &thread_rc) != thrd_success)
        return -1;
    // Thread exited: it can no longer submit disk requests.
    int disk_rc = disks_stop();
    if (thread_rc)
        return -1;
    return disk_rc;
}
#endif
