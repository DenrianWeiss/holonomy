// SPDX-License-Identifier: GPL-2.0-only
#pragma once

// Sparse, read-only views of the same aligned disks. Each package stays
// wholly on one VMO including fragmented ranges and child slices.
enum { FL_ARCHIVE_SHARDS = 32, FL_ROM_SHARDS = 8,
       FL_PACKAGE_SHARDS = FL_ARCHIVE_SHARDS + FL_ROM_SHARDS, FL_PACKAGE_SLOT = 54, FL_STREAMS = 16,
       FL_PACKAGE_VMOS = FL_PACKAGE_SHARDS + FL_STREAMS,
       FL_PACKAGE_HANDLES = FL_PACKAGE_VMOS + 1 };

// Immutable disk offsets survive exec and SNAP_DISK. Select once per
// mapping, even across a band boundary. All views cover the entire disk.
static inline unsigned rom_stripe(unsigned long long disk) {
    return (disk >> 24) % FL_ROM_SHARDS;
}

// The final handle is an anonymous control page shared by all supervisors.
// Stream handles are read-only, not mappable, and never exposed to userspace.
// Take a read lease before touching one, including for the launcher audit.
// A killed reader can strand a count but cannot delay the fault server.
extern unsigned *package_leases;
int package_map_leases(void);

// A stream has 32 disjoint windows, each large enough for the full 28 GiB
// disk namespace. No virtual address space is mapped. The pager only supplies
// the highest remaining window. Truncating the active window leaves
// the untouched lower offsets backed by the pager, never regrown zero pages.
// Second row in the shared control page is published under the reader lease.
enum { FL_WINDOW_SHIFT = 35, FL_WINDOW_TOP = 31 };
_Static_assert(2 * FL_STREAMS * sizeof(unsigned) <= 4096, "stream control");
static inline unsigned package_window(unsigned slot) {
    return package_leases ?
        __atomic_load_n(package_leases + FL_STREAMS + slot, __ATOMIC_ACQUIRE) : 0;
}
static inline void package_window_set(unsigned slot, unsigned index) {
    __atomic_store_n(package_leases + FL_STREAMS + slot, index, __ATOMIC_RELEASE);
}
static inline unsigned long long package_base(unsigned window) {
    return (unsigned long long)window << FL_WINDOW_SHIFT;
}
static inline int package_get(unsigned slot) {
    if (!package_leases)
        return 0;
    unsigned *word = package_leases + slot;
    unsigned count = __atomic_load_n(word, __ATOMIC_RELAXED);
    while (count < ~0u - 1) {
        if (__atomic_compare_exchange_n(word, &count, count + 1, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return 1;
    }
    return 0;
}
static inline void package_put(unsigned slot) {
    __atomic_fetch_sub(package_leases + slot, 1, __ATOMIC_RELEASE);
}
static inline int package_exclusive(unsigned slot) {
    unsigned expected = 0;
    return package_leases && __atomic_compare_exchange_n(package_leases + slot, &expected,
        ~0u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}
static inline void package_release(unsigned slot) {
    __atomic_store_n(package_leases + slot, 0, __ATOMIC_RELEASE);
}
static inline unsigned package_shard(unsigned long long offset) {
    // The immutable directory offset is identical after fork and exec.
    return (unsigned)((offset * 11400714819323198485ULL) >> 59);
}

// Stripe only read(2) traffic, retaining locality within a 16 MiB disk band.
// A whole request uses one VMO, even if the read spans a band boundary.
static inline unsigned package_stream(unsigned long long disk) {
    return FL_PACKAGE_SHARDS + ((disk >> 24) % FL_STREAMS);
}
