// SPDX-License-Identifier: GPL-2.0-only
#include <liblinux/ram.h>
#include <liblinux/vmemmap.h>
#include <pthread.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <zircon/process.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/object.h>

// Guest linear RAM only. Its addresses cannot be submitted to a physical
// device. That path needs a BTI pin and the addresses returned by Zircon.
enum { SHIFT = 12, PAGE = 1 << SHIFT, POOL = 1, VECTOR, RETURNING, CMA_IDLE, CMA_LIVE };
#define DMA_END (1ULL << 32)
typedef unsigned long long gpa;
typedef struct liblinux_page_allocator allocator;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static allocator common, dma;
static struct {
    gpa base;
    size_t bytes, split, used, reserved, cma_pages, cma_live;
    uintptr_t va;
    zx_handle_t vmo;
    unsigned char *owners;
} ram;

static struct fl_ldk_stat *stats;
static size_t free_pages_locked(void) {
    return ram.bytes / PAGE - ram.used - ram.reserved;
}

// The virtual platform has no separate reclaimable host cache. Report the
// uncommitted, allocatable capacity in this guest, never host free memory.
// Keep the original Linux watermarks and subsystem-specific counters intact.
static void publish_free(void) {
    if (!stats)
        return;
    long pages = (long)free_pages_locked();
    __atomic_store_n(&stats->system_free_pages, pages, __ATOMIC_RELEASE);
    __atomic_store_n(&stats->available_bytes, pages * PAGE, __ATOMIC_RELEASE);
    __atomic_store_n(&stats->reclaim_available_bytes, pages * PAGE, __ATOMIC_RELEASE);
}

int fl_ldk_stat_bind(void *block, unsigned long bytes) {
    if (!block || (uintptr_t)block % PAGE || bytes != sizeof *stats)
        return -22;
    pthread_mutex_lock(&lock);
    int rc = -16;
    if (!stats && ram.bytes) {
        stats = block;
        publish_free();
        rc = 0;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}


size_t fl_ram_used_pages(void) {
    return __atomic_load_n(&ram.used, __ATOMIC_RELAXED);
}

int fl_guest_ram_configure(gpa base, unsigned long bytes) {
    if (zx_system_get_page_size() != PAGE || !base || base % PAGE || !bytes ||
        bytes % PAGE || base > UINT64_MAX - bytes)
        return -22;
    pthread_mutex_lock(&lock);
    int rc = -16;
    if (!ram.bytes) {
        ram.base = base;
        ram.bytes = bytes;
        ram.split = base >= DMA_END ? 0 :
                    base + bytes <= DMA_END ? bytes / PAGE : (DMA_END - base) / PAGE;
        rc = 0;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

static void pool_error(const char *stage, zx_status_t status) {
    char line[96];
    int n = snprintf(line, sizeof line, "FL_RAM_INIT stage=%s bytes=%zu status=%d\n",
                     stage, ram.bytes, status);
    if (n > 0 && (size_t)n < sizeof line)
        zx_debug_write(line, n);
}

int liblinux_pal_page_alloc_init(struct liblinux_pool_base *pool, struct liblinux_ram_info *info) {
    if (!pool || !info || pool->page_sizeorder != SHIFT)
        return -22;
    uintptr_t start = pool->kmap_virt_start, end = pool->kmap_virt_end;
    pthread_mutex_lock(&lock);
    int rc = -19;
    if (!ram.bytes)
        goto done;
    rc = -16;
    if (ram.vmo)
        goto done;
    zx_info_vmar_t root;
    zx_handle_t space = zx_vmar_root_self();
    rc = -22;
    if (start % PAGE || start >= end || ram.bytes > end - start ||
        (pool->phys_offset && pool->phys_offset != ram.base) ||
        zx_object_get_info(space, ZX_INFO_VMAR, &root, sizeof root, NULL, NULL) ||
        start < root.base || ram.bytes > root.len || start - root.base > root.len - ram.bytes)
        goto done;
    rc = -12;
    unsigned char *owners = calloc(ram.bytes / PAGE, 1);
    if (!owners) {
        pool_error("owners", ZX_ERR_NO_MEMORY);
        goto done;
    }
    zx_handle_t vmo = ZX_HANDLE_INVALID;
    uintptr_t mapped;
    zx_status_t status = zx_vmo_create(ram.bytes, 0, &vmo);
    if (!status)
        status = zx_vmar_map(space, ZX_VM_SPECIFIC | ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                             start - root.base, vmo, 0, ram.bytes, &mapped);
    if (status) {
        pool_error(vmo ? "fixed" : "vmo", status);
        if (vmo && status == ZX_ERR_ALREADY_EXISTS)
            rc = -17;
        if (vmo)
            zx_handle_close(vmo);
        free(owners);
        goto done;
    }
    ram.owners = owners;
    ram.vmo = vmo;
    ram.va = mapped;
    *info = (struct liblinux_ram_info){ram.base, ram.base + ram.bytes, ram.bytes};
    rc = 0;
done:
    pthread_mutex_unlock(&lock);
    return rc;
}

// Under lock each aligned order skips only previously rejected runs.
// A free can make the block containing its first page usable again.
// DMA and common allocations share the same cursor on all-low RAM.
static size_t first_candidate[2][32];
static void ram_revisit(size_t pos) {
    unsigned zone = ram.split < ram.bytes / PAGE && pos >= ram.split;
    for (unsigned order = 0; order < 32; ++order) {
        size_t delta = (ram.base / PAGE + pos) & ((1UL << order) - 1);
        size_t start = pos < delta ? 0 : pos - delta;
        if (first_candidate[zone][order] > start)
            first_candidate[zone][order] = start;
    }
}

// Caller holds lock. Align the guest physical address, not the VMO offset.
static void *take(int low, size_t n, size_t align, unsigned tag, gpa *pa) {
    if (!ram.vmo || !n || n > ram.bytes / PAGE - ram.used - ram.reserved)
        return NULL;
    size_t total = ram.bytes / PAGE;
    size_t first = low || ram.split == total ? 0 : ram.split;
    size_t end = low ? ram.split : total;
    size_t *hint = NULL;
    if (n == align && !(n & (n - 1)) && n <= (1UL << 31)) {
        hint = &first_candidate[!low && ram.split < total][__builtin_ctzl(n)];
        if (*hint > first)
            first = *hint;
    }
    for (size_t pos = first; pos < end;) {
        pos += (-(ram.base / PAGE + pos)) & (align - 1);
        if (pos >= end || n > end - pos)
            break;
        size_t j = 0;
        while (j < n && !ram.owners[pos + j])
            ++j;
        if (j != n) {
            pos += j + 1;
            continue;
        }
        if (zx_vmo_op_range(ram.vmo, ZX_VMO_OP_COMMIT, pos * PAGE, n * PAGE, NULL, 0))
            break;
        if (tag == POOL && fl_vmemmap_pool_range(pos, n, 1)) {
            zx_vmo_op_range(ram.vmo, ZX_VMO_OP_DECOMMIT, pos * PAGE, n * PAGE, NULL, 0);
            break;
        }
        memset(ram.owners + pos, tag, n);
        if (hint)
            *hint = pos + n;
        ram.used += n;
        publish_free();
        if (pa)
            *pa = ram.base + pos * PAGE;
        return (void *)(ram.va + pos * PAGE);
    }
    return NULL;
}

static void *allocate(const allocator *a, size_t n, size_t align, gpa *pa) {
    if (a != &dma && a != &common)
        return NULL;
    pthread_mutex_lock(&lock);
    void *ptr = take(a == &dma, n, align, POOL, pa);
    pthread_mutex_unlock(&lock);
    return ptr;
}

static void *alloc_order(const allocator *a, unsigned order, gpa *pa) {
    return order < 32 ? allocate(a, 1UL << order, 1UL << order, pa) : NULL;
}
static void *alloc_exact(const allocator *a, unsigned long size, gpa *pa) {
    return size % PAGE ? NULL : allocate(a, size / PAGE, 1, pa);
}
static int owned(size_t pos, size_t n, unsigned tag) {
    if (!ram.vmo || pos >= ram.bytes / PAGE || !n || n > ram.bytes / PAGE - pos)
        return 0;
    for (size_t j = 0; j < n; j++)
        if (ram.owners[pos + j] != tag)
            return 0;
    return 1;
}
static void free_exact(const allocator *a, unsigned long addr, unsigned long size) {
    if ((a != &common && a != &dma) || size % PAGE || addr % PAGE)
        return;
    pthread_mutex_lock(&lock);
    size_t pos = (addr - ram.va) / PAGE, n = size / PAGE;
    if (addr >= ram.va && owned(pos, n, POOL) &&
        (ram.split == ram.bytes / PAGE || (a == &dma ? pos + n <= ram.split : pos >= ram.split)) &&
        !zx_vmo_op_range(ram.vmo, ZX_VMO_OP_DECOMMIT, addr - ram.va, size, NULL, 0) &&
        !fl_vmemmap_pool_range(pos, n, 0)) {
        memset(ram.owners + pos, 0, n);
        ram_revisit(pos);
        ram.used -= n;
    }
    publish_free();
    pthread_mutex_unlock(&lock);
}
static void free_order(const allocator *a, unsigned long va, unsigned order) {
    if (order < 32)
        free_exact(a, va, (unsigned long)PAGE << order);
}
#define RAM_OPS {.alloc = alloc_order, .alloc_exact = alloc_exact, .free = free_order, .free_exact = free_exact}
static allocator common = RAM_OPS, dma = RAM_OPS;
allocator *liblinux_pal_page_allocator_get(char *name) {
    if (!name)
        return NULL;
    pthread_mutex_lock(&lock);
    allocator *result = NULL;
    if (ram.vmo && !strcmp(name, "common"))
        result = &common;
    if (ram.vmo && ram.split && !strcmp(name, "dma"))
        result = &dma;
    pthread_mutex_unlock(&lock);
    return result;
}

int liblinux_va_to_pa(const void *ptr, gpa *out) {
    if (!out)
        return -22;
    pthread_mutex_lock(&lock);
    uintptr_t offset = (uintptr_t)ptr - ram.va;
    int rc = -14;
    if (ram.vmo && offset < ram.bytes && ram.owners[offset / PAGE] &&
        ram.owners[offset / PAGE] != CMA_IDLE) {
        *out = ram.base + offset;
        rc = 0;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

// IOFAST vectors carry the order in the low twelve bits. Native buddy
// registers the metadata itself via __populate_vmemmap after taking a block.
int lnxbase_iofast_alloc_pfn_v(unsigned order, gpa *array, unsigned long count,
                                 unsigned flags, unsigned *out) {
    if (!array || !out || !count || count > UINT32_MAX || order >= 32)
        return -22;
    *out = 0;
    // DMA, ZERO, NORETRY, NO_RESVMEM, NO_SLOW, NO_COMPACT, MAYSLOW,
    // NODOWNGRADE and NOEXTRA. No protected or reserved allocation fallback.
    if (flags & ~(0x11u | 0x1f0000u | 0xc000000u))
        return -95;
    size_t n = 1UL << order;
    // MAYSLOW permits one scan. NORETRY and NO_SLOW override it. Never
    // invoke the native buddy while holding the outer RAM mutex.
    bool retry = (flags & 0x100000u) && !(flags & 0x50000u);
    pthread_mutex_lock(&lock);
    while (*out < count) {
        gpa pa;
        if (!take(flags & 1, n, n, VECTOR, &pa)) {
            if (!retry)
                break;
            retry = false;
            pthread_mutex_unlock(&lock);
            fl_reclaim_pages((flags & 1) ? &dma : &common, n * (count - *out));
            pthread_mutex_lock(&lock);
            continue;
        }
        array[(*out)++] = pa | order;
    }
    pthread_mutex_unlock(&lock);
    return *out ? 0 : -12;
}

int lnxbase_iofast_free_pfn_v(gpa *array, unsigned count) {
    if (!array || !count)
        return -22;
    pthread_mutex_lock(&lock);
    // Mark before decommit so duplicate or intersecting blocks fail without
    // losing the first block. Buddy may split an original allocation.
    unsigned marked = 0;
    for (; marked < count; ++marked) {
        unsigned order = array[marked] & (PAGE - 1);
        gpa pa = array[marked] & ~(gpa)(PAGE - 1);
        size_t pos = (pa - ram.base) / PAGE;
        if (order >= 32 || pa < ram.base || (pa & (((gpa)PAGE << order) - 1)) ||
            !owned(pos, 1UL << order, VECTOR))
            break;
        memset(ram.owners + pos, RETURNING, 1UL << order);
    }
    int rc = marked == count ? 0 : -22;
    for (unsigned i = 0; i < marked; ++i) {
        size_t n = 1UL << (array[i] & (PAGE - 1));
        size_t pos = (array[i] - ram.base) / PAGE;
        if (!rc && zx_vmo_op_range(ram.vmo, ZX_VMO_OP_DECOMMIT, pos * PAGE, n * PAGE, NULL, 0))
            rc = -5;
        memset(ram.owners + pos, rc ? VECTOR : 0, n);
        if (!rc) {
            ram_revisit(pos);
            ram.used -= n;
        }
    }
    publish_free();
    pthread_mutex_unlock(&lock);
    return rc;
}

// OF reports only a size here. Account for the capacity, without treating
// this notification as a grant of any device or host physical address.
int lnxbase_iofast_update_dev_reserve(gpa bytes) {
    if (!bytes || bytes > UINT64_MAX - (PAGE - 1))
        return -22;
    size_t n = (bytes + PAGE - 1) / PAGE;
    pthread_mutex_lock(&lock);
    int rc = -12;
    if (n <= ram.bytes / PAGE - ram.used - ram.reserved) {
        ram.reserved += n;
        publish_free();
        rc = 0;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

int lnxbase_iofast_compound_alloc(unsigned flags, unsigned long total,
                                   struct lnxbase_iofast_compound_slot *slots, unsigned count) {
    if (!slots || !count || count > 5 || !total)
        return -22;
    for (unsigned i = 0; i < count; ++i) {
        if (slots[i].order > 11 || (slots[i].max_blocks && !slots[i].pa_array))
            return -22;
        slots[i].alloc_blocks = 0;
    }
    // The LDK consumes each returned count independently, including
    // partial batches. Fill in caller-specified order, never exceeding total.
    size_t remaining = total;
    int rc = -12;
    for (unsigned i = 0; i < count && remaining; ++i) {
        struct lnxbase_iofast_compound_slot *s = &slots[i];
        size_t blocks = remaining >> s->order;
        if (blocks > s->max_blocks)
            blocks = s->max_blocks;
        if (!blocks)
            continue;
        rc = lnxbase_iofast_alloc_pfn_v(s->order, s->pa_array, blocks, flags, &s->alloc_blocks);
        if (rc && rc != -12)
            return rc;
        remaining -= (size_t)s->alloc_blocks << s->order;
    }
    return remaining < total ? 0 : rc;
}

// CMA areas are registered during early boot and never removed. Only guest
// PFNs are contiguous. Device addresses still come from the board's BTI.
struct area {
    size_t first, end;
};
static struct area areas[256];

int liblinux_pal_cma_area_init(unsigned long pa, unsigned long va, unsigned long bytes,
                               unsigned id, const char *name, bool reuse) {
    (void)name; // mm/cma.c assigns a default name when it passes NULL.
    if (id >= 256 || !bytes || bytes % PAGE || pa % PAGE)
        return -22;
    if (reuse)
        return -95;
    pthread_mutex_lock(&lock);
    int rc = -22;
    size_t first = (pa - ram.base) / PAGE, count = bytes / PAGE;
    if (!ram.vmo || pa < ram.base || first >= ram.bytes / PAGE ||
        count > ram.bytes / PAGE - first || va != ram.va + first * PAGE)
        goto done;
    rc = -16;
    if (areas[id].end || !owned(first, count, 0))
        goto done;
    rc = -12;
    if (count > ram.bytes / PAGE - ram.used - ram.reserved)
        goto done;
    areas[id] = (struct area){first, first + count};
    memset(ram.owners + first, CMA_IDLE, count);
    ram.cma_pages += count;
    ram.used += count;
    publish_free();
    rc = 0;
done:
    pthread_mutex_unlock(&lock);
    return rc;
}

int liblinux_pal_cma_alloc(unsigned id, unsigned long bytes, unsigned order, bool fast,
                           unsigned long *out) {
    if (!out || id >= 256 || !bytes || bytes % PAGE || order >= 32)
        return -22;
    if (fast) {
        if (pthread_mutex_trylock(&lock))
            return -11;
    } else {
        pthread_mutex_lock(&lock);
    }
    const struct area a = areas[id];
    int rc = a.end ? -12 : -19;
    const size_t count = bytes / PAGE, align = 1UL << order;
    for (size_t i = a.first; i < a.end;) {
        i += (-(ram.base / PAGE + i)) & (align - 1);
        if (i >= a.end || count > a.end - i)
            break;
        size_t j = 0;
        while (j < count && ram.owners[i + j] == CMA_IDLE)
            ++j;
        if (j != count) {
            i += j + 1;
            continue;
        }
        if (zx_vmo_op_range(ram.vmo, ZX_VMO_OP_COMMIT, i * PAGE, bytes, NULL, 0))
            break;
        memset(ram.owners + i, CMA_LIVE, count);
        ram.cma_live += count;
        *out = ram.base + i * PAGE;
        rc = 0;
        break;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

int liblinux_pal_cma_release(unsigned id, unsigned long va, unsigned long pa, unsigned long bytes) {
    if (id >= 256 || !bytes || bytes % PAGE || pa % PAGE)
        return -22;
    pthread_mutex_lock(&lock);
    const struct area a = areas[id];
    size_t i = (pa - ram.base) / PAGE, count = bytes / PAGE;
    int rc = -22;
    if (pa >= ram.base && i >= a.first && i < a.end && count <= a.end - i &&
        va == ram.va + i * PAGE && owned(i, count, CMA_LIVE)) {
        rc = -5;
        if (!zx_vmo_op_range(ram.vmo, ZX_VMO_OP_DECOMMIT, i * PAGE, bytes, NULL, 0)) {
            memset(ram.owners + i, CMA_IDLE, count);
            ram.cma_live -= count;
            rc = 0;
        }
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

// collect_sys_meminfo() supplies an initialized, size-tagged buffer. Keep
// slots outside the guest RAM allocator's accounting untouched. CMA idle
// pages belong to their dedicated areas and are unavailable to the pool.
int liblinux_pal_query_process_detail_info(int pid, uint32_t type, char *msg, size_t size) {
    if (type != FL_SYSLOAD_MEM_SYSTEM)
        return -95;
    struct fl_system_meminfo info;
    if (pid || !msg || size != sizeof info)
        return -22;
    memcpy(&info, msg, sizeof info);
    if (info.magic_size != (int)sizeof info)
        return -22;
    pthread_mutex_lock(&lock);
    if (!ram.vmo) {
        pthread_mutex_unlock(&lock);
        return -19;
    }
    size_t free_bytes = free_pages_locked() * PAGE;
    info.item_val[FL_SYS_MEM_TOTAL] = ram.bytes;
    info.item_val[FL_SYS_MEM_FREE] = free_bytes;
    info.item_val[FL_SYS_MEM_AVAILABLE] = free_bytes;
    info.item_val[FL_SYS_RECLAIM_AVAIL_BUFFER] = free_bytes;
    info.item_val[FL_SYS_CMA_TOTAL] = ram.cma_pages * PAGE;
    info.item_val[FL_SYS_CMA_USED] = ram.cma_live * PAGE;
    pthread_mutex_unlock(&lock);
    memcpy(msg, &info, sizeof info);
    return 0;
}

// hwmemcheck/memcheck_detail.c compares the current reclaimable buffer in
// whole MiB. The stability metric and per-app enforcement have no provider.
static uint32_t reclaim_watermark_mib = 800;
int liblinux_pal_set_memleak_ctrl_threshold(uint32_t type, uint32_t limit, uint32_t hard) {
    if (type != FL_PSI_SET_RAB_THRESHOLD || hard)
        return -95;
    pthread_mutex_lock(&lock);
    reclaim_watermark_mib = limit;
    pthread_mutex_unlock(&lock);
    return 0;
}

int fl_mem_reclaim_pressure(void) {
    pthread_mutex_lock(&lock);
    int rc = ram.vmo ? (free_pages_locked() * PAGE >> 20) < reclaim_watermark_mib : -19;
    pthread_mutex_unlock(&lock);
    return rc;
}

int liblinux_pal_query_kill_report_detail_info(int pid, uint32_t type, char *msg, size_t size) {
    // ASHMEM/DMA kill logs and MEMMGR snapshot streams need a producer.
    // RSS has a distinct offset-based interface in rss.c.
    (void)pid;
    (void)type;
    (void)msg;
    (void)size;
    return -95;
}

// Huawei dmabuf_swap.h uses space 0 for GPU and 1 for DMA-BUF. Space 2
// requires a distinct compressed API. No host storage or raw device I/O.
// Use the RAM ownership lock across validation and transfer so a guest
// page cannot be freed and reassigned during an I/O operation.
enum { SWAP_SPACES = 2, SWAP_FREE = 0, SWAP_EMPTY, SWAP_WRITTEN };
struct swap_space {
    zx_handle_t vmo;
    unsigned char *state;
    unsigned count, used, cursor;
};
static struct swap_space spaces[SWAP_SPACES];

int liblinux_pal_mem_swap_space_deinit(int id) {
    if ((unsigned)id >= SWAP_SPACES)
        return -22;
    pthread_mutex_lock(&lock);
    struct swap_space *s = spaces + id;
    int rc = 0;
    if (s->used) {
        rc = -16;
    } else if (s->vmo) {
        zx_handle_close(s->vmo);
        free(s->state);
        *s = (struct swap_space){0};
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

int liblinux_pal_mem_swap_space_init(int id, unsigned long size, unsigned extent) {
    if (!size)
        return liblinux_pal_mem_swap_space_deinit(id);
    if ((unsigned)id >= SWAP_SPACES || extent != PAGE || size % PAGE || size / PAGE > INT32_MAX)
        return -22;
    pthread_mutex_lock(&lock);
    struct swap_space *s = spaces + id;
    int rc = -16;
    if (!s->vmo) {
        rc = -12;
        unsigned char *state = calloc(size / PAGE, 1);
        zx_handle_t vmo;
        if (state && !zx_vmo_create(size, 0, &vmo)) {
            *s = (struct swap_space){.vmo = vmo, .state = state, .count = size / PAGE};
            rc = 0;
        } else {
            free(state);
        }
    }
    pthread_mutex_unlock(&lock);
    return rc;
}

int liblinux_pal_mem_swap_alloc_extentid_all(int id, int *ids, int n) {
    if ((unsigned)id >= SWAP_SPACES || !ids || n <= 0)
        return -22;
    pthread_mutex_lock(&lock);
    struct swap_space *s = spaces + id;
    int rc = !s->vmo ? -19 : (unsigned)n > s->count - s->used ? -28 : 0;
    if (!rc) {
        for (int i = 0; i < n; i++) {
            while (s->state[s->cursor] != SWAP_FREE)
                s->cursor = (s->cursor + 1) % s->count;
            ids[i] = s->cursor;
            s->state[s->cursor] = SWAP_EMPTY;
            s->cursor = (s->cursor + 1) % s->count;
        }
        s->used += n;
    }
    pthread_mutex_unlock(&lock);
    return rc;
}
int liblinux_pal_mem_swap_alloc_extentid(int id, int *ext) {
    return liblinux_pal_mem_swap_alloc_extentid_all(id, ext, 1);
}

void liblinux_pal_mem_swap_free_extentid_all(int id, int *ids, int n) {
    if ((unsigned)id >= SWAP_SPACES || !ids || n <= 0)
        return;
    pthread_mutex_lock(&lock);
    struct swap_space *s = spaces + id;
    for (int i = 0; i < n; i++) {
        unsigned slot = ids[i];
        if (slot >= s->count || s->state[slot] == SWAP_FREE)
            continue;
        // Empty slots cannot be read until an entire page has been written.
        zx_vmo_op_range(s->vmo, ZX_VMO_OP_DECOMMIT, (uint64_t)slot * PAGE, PAGE, NULL, 0);
        s->state[slot] = SWAP_FREE;
        s->used--;
    }
    pthread_mutex_unlock(&lock);
}
void liblinux_pal_mem_swap_free_extentid(int id, int ext) {
    liblinux_pal_mem_swap_free_extentid_all(id, &ext, 1);
}

static int swap_transfer(int id, unsigned long *pa, int *ids, int n, bool out) {
    if ((unsigned)id >= SWAP_SPACES || !pa || !ids || n <= 0)
        return -22;
    pthread_mutex_lock(&lock);
    struct swap_space *s = spaces + id;
    int rc = -19;
    if (!s->vmo || !ram.vmo)
        goto done;
    for (int i = 0; i < n; i++) {
        unsigned slot = ids[i];
        rc = -22;
        if (slot >= s->count || s->state[slot] == SWAP_FREE)
            goto done;
        rc = -61;
        if (!out && s->state[slot] != SWAP_WRITTEN)
            goto done;
        gpa offset = pa[i] - ram.base;
        rc = -14;
        if (offset >= ram.bytes || offset % PAGE)
            goto done;
        unsigned owner = ram.owners[offset / PAGE];
        if (owner != POOL && owner != VECTOR && owner != CMA_LIVE)
            goto done;
    }
    rc = -5;
    for (int i = 0; i < n; i++) {
        unsigned slot = ids[i];
        void *page = (void *)(ram.va + (pa[i] - ram.base));
        uint64_t offset = (uint64_t)slot * PAGE;
        if (out) {
            s->state[slot] = SWAP_EMPTY;
            if (zx_vmo_write(s->vmo, page, offset, PAGE))
                goto done;
            s->state[slot] = SWAP_WRITTEN;
        } else if (zx_vmo_read(s->vmo, page, offset, PAGE)) {
            goto done;
        }
    }
    rc = 0;
done:
    pthread_mutex_unlock(&lock);
    return rc;
}

// The caller consumes the pages immediately on return even for batched
// io_uring reads. Complete the VMO copies synchronously in either mode.
int liblinux_pal_mem_swap_in_range(int id, unsigned long *pa, int *ids, int n, bool async_io) {
    (void)async_io;
    return swap_transfer(id, pa, ids, n, false);
}
int liblinux_pal_mem_swap_out_range(int id, unsigned long *pa, int *ids, int n, bool async_io) {
    (void)async_io;
    return swap_transfer(id, pa, ids, n, true);
}
