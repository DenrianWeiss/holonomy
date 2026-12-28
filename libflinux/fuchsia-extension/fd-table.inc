// SPDX-License-Identifier: GPL-2.0-only
// Linux fs/file.c uses an open_fds bitmap plus a summary of full words.
// Keep a second summary for sparse walks (fork, exec, close_range). A limit
// change restricts new assignments only, never visibility of existing slots.
// The guest gate protects the table and its bitmap as one object.
_Static_assert(MAXFD % 4096 == 0, "complete two-level descriptor bitmaps");
struct bundle_view {
    struct file node;
    char name[512];
    zx_handle_t vmo;
    zx_koid_t inode;
    uint64_t ownership;
};
struct fd_table {
    uint64_t used[MAXFD / 64], full[MAXFD / 4096], occupied[MAXFD / 4096];
    unsigned leader[MAXFD], reader[MAXFD];
    struct guest_handle slots[MAXFD];
    struct security_file labels[MAXFD];
    struct bundle_view views[MAXFD];
};
static struct fd_table *fd_index;
static struct guest_handle *handles;
static struct security_file *security;
static struct bundle_view *bundle_views;
static unsigned *owner, *signal_reader;

// One supervisor-only mapping. No MAP_RANGE, eager memset, or large ELF BSS.
// Zircon backs touched slots on demand and addresses stay stable across dup.
int fd_table_init(void) {
    if (fd_index)
        return 0;
    uintptr_t address;
    zx_handle_t vmo;
    size_t bytes = (sizeof *fd_index + 4095) & ~4095UL;
    if (zx_vmo_create(bytes, 0, &vmo))
        return -12;
    int rc = zx_vmar_map(zx_vmar_root_self(), ZX_VM_PERM_READ | ZX_VM_PERM_WRITE,
                         0, vmo, 0, bytes, &address);
    zx_handle_close(vmo);
    if (rc)
        return -12;
    fd_index = (struct fd_table *)address;
    handles = fd_index->slots;
    security = fd_index->labels;
    bundle_views = fd_index->views;
    owner = fd_index->leader;
    signal_reader = fd_index->reader;
    return 0;
}

static void fd_set_file(unsigned fd, const struct file *file) {
    unsigned word = fd / 64, group = word / 64;
    uint64_t bit = 1UL << (fd % 64), mark = 1UL << (word % 64);
    handles[fd].file = file;
    if (file) {
        fd_index->used[word] |= bit;
        fd_index->occupied[group] |= mark;
        if (fd_index->used[word] == UINT64_MAX)
            fd_index->full[group] |= mark;
    } else {
        fd_index->used[word] &= ~bit;
        fd_index->full[group] &= ~mark;
        if (!fd_index->used[word])
            fd_index->occupied[group] &= ~mark;
    }
}
static void fd_clear(unsigned fd) {
    fd_set_file(fd, NULL);
    memset(&handles[fd], 0, sizeof handles[fd]);
}
static unsigned fd_find(unsigned start, int occupied) {
    if (start >= MAXFD)
        return MAXFD;
    unsigned word = start / 64;
    uint64_t invert = occupied ? 0 : UINT64_MAX;
    uint64_t bits = (fd_index->used[word] ^ invert) & (UINT64_MAX << (start % 64));
    if (bits)
        return word * 64 + __builtin_ctzll(bits);
    ++word;
    while (word < MAXFD / 64) {
        unsigned group = word / 64;
        bits = (occupied ? fd_index->occupied[group] : ~fd_index->full[group]) &
               (UINT64_MAX << (word % 64));
        if (bits) {
            word = group * 64 + __builtin_ctzll(bits);
            return word * 64 + __builtin_ctzll(fd_index->used[word] ^ invert);
        }
        word = (group + 1) * 64;
    }
    return MAXFD;
}
#define FOR_OPEN_FD(type, name, start) \
    for (type name = fd_find(start, 1); name < MAXFD; name = fd_find(name + 1, 1))
