// SPDX-License-Identifier: GPL-2.0-only
// Open and pin share a single in-flight materialization per generation.
#define BUNDLE_BUSY_STORE 1u
#include "bundle-birth.h"
static struct bundle_entry {
#ifdef FL_CORE_IMAGES
    uint64_t object;
    struct bundle_birth birth;
    zx_koid_t source;
    char label[256];
    unsigned older, newer;
    unsigned char cached, discarded, sealed;
    // Guarded by gate: generation (bumped on every slot reset/reuse/unlink)
    // and single-flight in-flight bitmask (BUNDLE_BUSY_*). Never wait on busy
    // while holding any other lock; cnd_wait on bundle_cv releases gate.
    uint64_t gen;
    unsigned busy;
#endif
    unsigned next;
    char path[512];
    zx_handle_t vmo;
    unsigned mode;
    uint64_t size;
} *bundles;
static unsigned bundle_capacity;
// One-based links survive realloc and preserve directory iteration cookies.
// Empty slots use the same link field as the path collision chains.
static unsigned bundle_heads[16384], bundle_free;
static unsigned *bundle_link(const char *path) {
    uint32_t hash = 2166136261u;
    for (const unsigned char *s = (const unsigned char *)path; *s; ++s)
        hash = (hash ^ *s) * 16777619u;
    unsigned *link = &bundle_heads[hash % (sizeof bundle_heads / sizeof *bundle_heads)];
    while (*link && strcmp(bundles[*link - 1].path, path))
        link = &bundles[*link - 1].next;
    return link;
}

#ifdef FL_CORE_IMAGES
// With gate held, retain the slot, generation, pinned object and pending
// writeback. A same-bucket rename must recompute the link after detaching.
static inline int bundle_move_locked(const char *path, const char *dest, zx_koid_t source,
                                     uint64_t size, unsigned mode, const char *label) {
    if (!source || !dest || !*dest || strlen(dest) >= sizeof bundles[0].path)
        return -EINVAL;
    unsigned *link = bundle_link(path), slot = *link;
    if (!slot)
        return -ESTALE;
    struct bundle_entry *e = &bundles[slot - 1];
    if (e->source != source || e->size != size || e->mode != mode || strcmp(e->label, label))
        return -ESTALE;
    if (*bundle_link(dest))
        return -EEXIST;
    *link = e->next;
    link = bundle_link(dest);
    strcpy(e->path, dest);
    e->next = 0;
    *link = slot;
    return 0;
}

// Mode changes are conditional on the current publication and never
// transfer new contents or a different security label to a sealed inode.
static inline int bundle_set_mode_locked(struct bundle_entry *entry, zx_koid_t source,
                                         uint64_t size, unsigned mode, const char *label) {
    if (!entry || !source || entry->source != source || entry->size != size ||
        strcmp(entry->label, label))
        return -ESTALE;
    if (mode >> 12 != 8 || !(mode & 4))
        return -EACCES;
    entry->mode = mode;
    return 0;
}

// Object IDs are unique to one staged generation. Never resurrect an
// unlinked name or retire a different (or already sealed) publication.
static inline int bundle_resize_matches(const struct bundle_entry *e, zx_koid_t source,
                                         uint64_t object, uint64_t old_size, uint64_t size,
                                         const char *label) {
    return e && object && source && e->source == source && e->object == object &&
           e->size == old_size && old_size != size && !e->busy && !e->sealed &&
           (e->mode & 4) && !strcmp(e->label, label);
}

// Only committed, read-only materializations are reclaimable. Neither a
// deferred publication's source nor any reader's own handle is on this list.
// gate alone serializes cache LRU, promotion, eviction and publication metadata.
// One linked list in size order, oldest to newest *within* each group.
// The outer endpoints are for walking the whole cache, not global recency.
// Slot numbers survive grow_bundles. No extra per-inode storage or scan of
// the thousands of tiny modules on the front of the list is needed.
enum cache_group { CACHE_TINY, CACHE_WARM, CACHE_ORDINARY, CACHE_LARGE, CACHE_GROUP_COUNT };
static struct {
    unsigned first, last, evicted, reloads;
} cache_groups[CACHE_GROUP_COUNT];
static unsigned cache_oldest, cache_newest;
static uint64_t cache_bytes, cache_small_bytes, cache_large_bytes;
static unsigned cache_large_count;
// Charge classification is stable across pressure transitions. Only the
// retention caps change, never the charge assigned to a linked object.
static int cache_pressure;

static uint64_t cache_charge(const struct bundle_entry *entry) {
    uint64_t page = zx_system_get_page_size();
    return entry->size ? (entry->size + page - 1) / page * page : page;
}

// Ordinary pool budget is physmem/32 (512 MiB on 16 GiB). Objects at least 1/8
// of that budget (64 MiB on 16 GiB) live in a separate large lane capped at the
// full budget and at most 8 resident objects; the small lane cap drops to
// budget/2 under memory pressure while the large lane keeps budget. Freshly
// admitted large objects above the byte budget are still linked at MRU (evicting
// older idle large peers) unless they exceed the 2*budget hard ceiling, so a
// large HAP is never closed immediately after materializing it.
static uint64_t cache_budget_get(void) {
    static uint64_t budget;
    if (!budget)
        budget = zx_system_get_physmem() / 32;
    return budget;
}

static int cache_large_entry(const struct bundle_entry *entry, uint64_t budget) {
    return cache_charge(entry) >= budget / 8;
}

static enum cache_group cache_class(const struct bundle_entry *entry) {
    if (cache_large_entry(entry, cache_budget_get()))
        return CACHE_LARGE;
    // A 64 KiB module fits in 16 pages. 512 KiB is the upper limit for
    // retaining a verified readback during sync publish and queued writeback.
    uint64_t charge = cache_charge(entry);
    return charge <= 64 * 1024 ? CACHE_TINY : charge <= 512 * 1024 ? CACHE_WARM : CACHE_ORDINARY;
}

static void cache_link(struct bundle_entry *entry) {
    unsigned slot = (unsigned)(entry - bundles) + 1;
    unsigned group = cache_class(entry);
    unsigned prev = cache_groups[group].last;
    for (unsigned i = group; !prev && i; --i)
        prev = cache_groups[i - 1].last;
    unsigned next = prev ? bundles[prev - 1].newer : cache_oldest;
    if (prev)
        bundles[prev - 1].newer = slot;
    else
        cache_oldest = slot;
    if (next)
        bundles[next - 1].older = slot;
    else
        cache_newest = slot;
    entry->older = prev;
    entry->newer = next;
    if (!cache_groups[group].first)
        cache_groups[group].first = slot;
    cache_groups[group].last = slot;
}

static void cache_unlink(struct bundle_entry *entry) {
    if (!entry->cached)
        return;
    uint64_t charge = cache_charge(entry);
    if (cache_large_entry(entry, cache_budget_get())) {
        cache_large_bytes -= charge;
        cache_large_count--;
    } else {
        cache_small_bytes -= charge;
    }
    unsigned slot = (unsigned)(entry - bundles) + 1;
    unsigned group = cache_class(entry);
    if (cache_groups[group].first == slot && cache_groups[group].last == slot)
        cache_groups[group].first = cache_groups[group].last = 0;
    else if (cache_groups[group].first == slot)
        cache_groups[group].first = entry->newer;
    else if (cache_groups[group].last == slot)
        cache_groups[group].last = entry->older;
    if (entry->older)
        bundles[entry->older - 1].newer = entry->newer;
    else
        cache_oldest = entry->newer;
    if (entry->newer)
        bundles[entry->newer - 1].older = entry->older;
    else
        cache_newest = entry->older;
    entry->cached = entry->newer = entry->older = 0;
    cache_bytes -= charge;
}

// Each publication generation remembers a dropped VMO without retaining a
// handle. Distinguish one-pass scans from reloads of the same object. Neither
// an unlink nor invalidation after failed verity is a budget eviction.
static struct {
    uint64_t reload_bytes;
    unsigned touches, hits, reloads, evicted, oversize, unused;
} cache_stats;

static void cache_discard(struct bundle_entry *entry) {
    if (entry->cached) {
        cache_stats.evicted++;
        cache_groups[cache_class(entry)].evicted++;
        if (entry->cached == 1)
            cache_stats.unused++;
    } else {
        cache_stats.oversize++;
    }
    cache_unlink(entry);
    zx_handle_close(entry->vmo);
    entry->vmo = 0;
    entry->discarded = 1;
}

static void cache_report(uint64_t budget, unsigned prior) {
    unsigned n = ++cache_stats.touches;
    unsigned trims = cache_stats.evicted + cache_stats.oversize;
    // A single large insertion may evict hundreds of small entries. Emit
    // one aggregate after admission, never one line per victim.
    int crossed = prior != trims && (!prior || (trims ^ prior) > prior);
    if (!crossed && (n & (n - 1)) && (n % 128))
        return;
    char line[288];
    snprintf(line, sizeof line, "FL_BUNDLE_CACHE retained=%llu budget=%llu trims=%u\n",
             (unsigned long long)cache_bytes, (unsigned long long)budget, trims);
    zx_debug_write(line, strlen(line));
    snprintf(line, sizeof line, "FL_BUNDLE_USE touches=%u hits=%u reloads=%u reload_bytes=%llu evicted=%u single=%u oversize=%u tiny_drop=%u tiny_reload=%u warm_drop=%u warm_reload=%u\n",
             n, cache_stats.hits, cache_stats.reloads, (unsigned long long)cache_stats.reload_bytes,
             cache_stats.evicted, cache_stats.unused, cache_stats.oversize,
             cache_groups[CACHE_TINY].evicted, cache_groups[CACHE_TINY].reloads,
             cache_groups[CACHE_WARM].evicted, cache_groups[CACHE_WARM].reloads);
    zx_debug_write(line, strlen(line));
}

// Preserve independent large/small limits. In the small lane, reclaim
// larger files first to avoid dropping thousands of verified readbacks for
// a single incoming module. All groups remain reclaimable, even on pressure.
static struct bundle_entry *cache_oldest_lane(int large) {
    unsigned group = large ? CACHE_LARGE : CACHE_ORDINARY;
    while (!large && group && !cache_groups[group].first)
        --group;
    unsigned slot = cache_groups[group].first;
    return slot ? &bundles[slot - 1] : NULL;
}

static uint64_t cache_limit(int large) {
    return cache_pressure && !large ? cache_budget_get() / 2 : cache_budget_get();
}

// Called under gate. Keep lock holds bounded during bulk eviction. An
// outstanding reader already owns its own handle, and a deferred source
// with no durable object cannot be present on this LRU.
static inline int cache_trim_batch(void) {
    for (unsigned i = 0; i < 32; ++i) {
        int large = cache_large_bytes > cache_limit(1);
        if (!large && cache_small_bytes <= cache_limit(0))
            return 0;
        struct bundle_entry *e = cache_oldest_lane(large);
        if (!e)
            return 0;
        cache_discard(e);
    }
    // Report remaining excess, not merely that a full batch ran, so callers
    // stop as soon as both lanes satisfy their pressure limits.
    return cache_large_bytes > cache_limit(1) || cache_small_bytes > cache_limit(0);
}

static void cache_touch(struct bundle_entry *entry) {
    if (!entry->object || !entry->vmo)
        return;
    // Retention budgets, never maximum file or transaction sizes. Call after
    // duplication: active readers/pins hold their own duplicated VMO handle,
    // so dropping entry->vmo here never invalidates an outstanding reader.
    const uint64_t budget = cache_budget_get();
    const uint64_t large_budget = cache_limit(1), small_budget = cache_limit(0);
    const uint64_t charge = cache_charge(entry);
    unsigned prior = cache_stats.evicted + cache_stats.oversize;
    unsigned hit = entry->cached != 0;
    if (hit)
        cache_stats.hits++;
    if (entry->discarded) {
        cache_stats.reloads++;
        cache_groups[cache_class(entry)].reloads++;
        cache_stats.reload_bytes += entry->size;
        entry->discarded = 0;
    }
    int large = cache_large_entry(entry, budget);
    if (charge > budget * 2 || (!large && charge > small_budget)) {
        cache_discard(entry);
        cache_report(small_budget + large_budget, prior);
        return;
    }
    cache_unlink(entry);
    // Only reclaim idle cached peers in the same lane. VMO handles already
    // duplicated to open/pin callers live on independently of these victims.
    struct bundle_entry *victim;
    if (large) {
        while ((cache_large_count >= 8 || cache_large_bytes + charge > large_budget) &&
               (victim = cache_oldest_lane(1)) != NULL)
            cache_discard(victim);
    } else {
        while (cache_small_bytes + charge > small_budget &&
               (victim = cache_oldest_lane(0)) != NULL)
            cache_discard(victim);
    }
    cache_link(entry);
    entry->cached = hit ? 2 : 1;
    cache_bytes += charge;
    if (large) {
        cache_large_bytes += charge;
        cache_large_count++;
    } else {
        cache_small_bytes += charge;
    }
    cache_report(small_budget + large_budget, prior);
}
#endif

_Static_assert(HUB_BUNDLE_INITIAL > 0 && HUB_BUNDLE_INITIAL <= HUB_BUNDLE_LIMIT,
               "invalid initial publication capacity");

// Called under gate. Directory cookies are indices, never pointers. No reader
// retains a raw bundle_entry pointer after dropping gate (realloc can move it).
static int grow_bundles(void) {
    if (bundle_capacity >= HUB_BUNDLE_LIMIT)
        return -ENOSPC;
    unsigned next = bundle_capacity ? 2 * bundle_capacity : HUB_BUNDLE_INITIAL;
    if (next > HUB_BUNDLE_LIMIT)
        next = HUB_BUNDLE_LIMIT;
    struct bundle_entry *larger = realloc(bundles, next * sizeof *larger);
    if (!larger)
        return -ENOMEM;
    bundles = larger;
    memset(bundles + bundle_capacity, 0, (next - bundle_capacity) * sizeof *larger);
    for (unsigned i = next; i > bundle_capacity; --i) {
        bundles[i - 1].next = bundle_free;
        bundle_free = i;
    }
    char log[88];
    snprintf(log, sizeof log, "FL_BUNDLE_GROW old=%u capacity=%u\n", bundle_capacity, next);
    zx_debug_write(log, strlen(log));
    bundle_capacity = next;
    return 0;
}


// Replace in place so cookies remain stable. Recompute links after growth.
static int bundle_update(const char *path, int publish, struct bundle_entry **result) {
    unsigned *link = bundle_link(path);
    if (!*link) {
        if (!publish)
            return 0;
        if (!bundle_free) {
            int rc = grow_bundles();
            if (rc)
                return rc;
            link = bundle_link(path);
        }
        *link = bundle_free;
        bundle_free = bundles[*link - 1].next;
        bundles[*link - 1].next = 0;
    }
    struct bundle_entry *entry = &bundles[*link - 1];
#ifdef FL_CORE_IMAGES
    cache_unlink(entry);
#endif
    if (entry->vmo)
        zx_handle_close(entry->vmo);
    unsigned next = entry->next;
    if (!publish) {
        unsigned released = *link;
        *link = next;
        next = bundle_free;
        bundle_free = released;
    }
    struct bundle_entry fresh = {.next = next};
#ifdef FL_CORE_IMAGES
    fresh.gen = entry->gen + 1 ? entry->gen + 1 : 1;
#endif
    *entry = fresh;
    if (publish)
        strcpy(entry->path, path);
    *result = publish ? entry : NULL;
    return 0;
}
