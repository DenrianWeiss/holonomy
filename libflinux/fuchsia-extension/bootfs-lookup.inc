// SPDX-License-Identifier: GPL-2.0-only
#include <stdatomic.h>
enum { LOOKUP_SLOTS = 2048, LOOKUP_WALKED = 1u << 30 };
// The index is bounded at 131072 rows. A marked hint was reached by
// walking this exact absolute path, including its ancestors. A bare
// bsearch hit cannot prove that an ancestor did not redirect the path.
struct tree {
    const struct header *header;
    struct file *nodes;
    const struct file *board;
    // Only immutable row numbers, one based. Never cache a permission
    // decision, a mutable workspace object, or the outcome of extent_map.
    _Atomic unsigned recent[LOOKUP_SLOTS];
    // One-based insertion point for the previous immutable index miss.
    // A mutable workspace or hub lookup must still run after any ROM miss.
    _Atomic unsigned gap;
    // Interleaved sandbox and installer probes can displace the last gap.
    // Retain a small second-level index for repeated misses by path hash.
    _Atomic unsigned gaps[256];
};
#define FL_BOARD_DIR "/sys_prod/etc/param"
// OH init reads *.para in readdir order with LOAD_PARAM_ONLY_ADD; the board
// entry is emitted first by readdir, ahead of ROM hw_defaults.para.
#define FL_VIRT_COMMON "const.nearlink.enable=false\n" \
                       "persist.sys.graphic.GpuApitype=0\n"
// v1 selects the OS emulator service profile. v2 publishes the machine
// identity consistently through productModel, softwareModel and hardwareModel.
#define FL_EMULATOR_PROPERTIES "const.product.model=emulator\n" \
                               "const.product.model_alias=QEMU-virt-aarch64\n" \
                               "const.product.hardwareversion=QEMU-virt-aarch64\n" \
                               FL_VIRT_COMMON
static const unsigned char virt_board_data[] = FL_EMULATOR_PROPERTIES;
// Only the explicit diagnostic boot profile enables the VDI's own INFO
// gate and the matching HiLog domain. Keep normal boots unchanged.
static const unsigned char virt_hdm_data[] = FL_EMULATOR_PROPERTIES
    "vendor.debug.hdm_log_level=2\n"
    "hilog.loggable.domain.d0014a0=I\n"
    "persist.sys.hilog.loggable.domain.d0014a0=I\n";
#undef FL_EMULATOR_PROPERTIES
static const unsigned char virt_model_data[] =
    "const.product.model=QEMU-virt-aarch64\n"
    "const.product.model_alias=QEMU-virt-aarch64\n"
    "const.software.model=QEMU-virt-aarch64\n"
    "const.product.hardwareversion=QEMU-virt-aarch64\n"
    FL_VIRT_COMMON;
#undef FL_VIRT_COMMON
static const struct file virt_board = {
    FL_BOARD_DIR "/00_qemu_virt.para", virt_board_data,
    sizeof(virt_board_data) - 1, 0100444
};
static const struct file virt_hdm = {
    FL_BOARD_DIR "/00_qemu_virt.para", virt_hdm_data,
    sizeof(virt_hdm_data) - 1, 0100444
};
static const struct file virt_model = {
    FL_BOARD_DIR "/00_qemu_virt.para", virt_model_data,
    sizeof(virt_model_data) - 1, 0100444
};
static int extent_map(struct tree *, size_t);
// lib/bsearch.o from the same Kbuild object set as the LibLinux DSO.
extern void *fl_linux_bsearch(const void *, const void *, size_t, size_t,
                              int (*)(const void *, const void *));
struct rom_search {
    const char *path;
    const struct file **lower;
};
static int path_order(const void *key, const void *entry) {
    const struct rom_search *search = key;
    const struct file *row = entry;
    int cmp = strcmp(search->path, row->path);
    if (cmp > 0)
        *search->lower = row + 1;
    return cmp;
}
static unsigned lookup_hash(const char *path) {
    unsigned hash = 0;
    for (const unsigned char *p = (const unsigned char *)path; *p; ++p)
        hash = hash * 33u + *p;
    return hash % LOOKUP_SLOTS;
}
static struct file *find(struct tree *t, const char *path) {
    // Multiple kernel readers may replace a slot. The table is populated
    // before publication, so a stale hint is safe after checking the path.
    unsigned hash = lookup_hash(path);
    _Atomic unsigned *hint = &t->recent[hash];
    unsigned row = atomic_load_explicit(hint, memory_order_relaxed) & ~LOOKUP_WALKED;
    if (row && row <= t->header->count && !strcmp(path, t->nodes[row - 1].path))
        return &t->nodes[row - 1];
    // Negative directory entries for immutable data. Installer paths tend
    // to share a single gap between adjacent ROM rows. Check both bounds
    // on every hit so collisions and concurrent replacement are harmless.
    size_t count = t->header->count;
    if (!count)
        return NULL;
    unsigned gap = atomic_load_explicit(&t->gap, memory_order_relaxed) - 1u;
    if (gap <= count && (!gap || strcmp(t->nodes[gap - 1].path, path) < 0) &&
        (gap == count || strcmp(path, t->nodes[gap].path) < 0))
        return NULL;
    unsigned alt = atomic_load_explicit(&t->gaps[hash % 256], memory_order_relaxed) - 1u;
    if (alt != gap && alt <= count && (!alt || strcmp(t->nodes[alt - 1].path, path) < 0) &&
        (alt == count || strcmp(path, t->nodes[alt].path) < 0))
        return NULL;
    const struct file *lower = t->nodes;
    const struct rom_search search = {path, &lower};
    struct file *node = fl_linux_bsearch(&search, t->nodes, count, sizeof *t->nodes, path_order);
    if (node)
        atomic_store_explicit(hint, (unsigned)(node - t->nodes) + 1, memory_order_relaxed);
    else {
        unsigned miss = (unsigned)(lower - t->nodes) + 1;
        atomic_store_explicit(&t->gap, miss, memory_order_relaxed);
        atomic_store_explicit(&t->gaps[hash % 256], miss, memory_order_relaxed);
    }
    return node;
}
static int attach_virt_board(struct tree *t, char version) {
    if (version != '1' && version != '2' && version != 'H')
        return -1;
    const struct file *parent = find(t, FL_BOARD_DIR);
    if (!parent)
        return 0;
    if ((parent->mode >> 12) != 4 || find(t, virt_board.path))
        return -1;
    t->board = version == '2' ? &virt_model : version == 'H' ? &virt_hdm : &virt_board;
    return 0;
}
static const struct file *resolve(struct tree *tree, const char *name, int follow) {
    char todo[512], prefix[512] = "";
    if (*name != '/' || strlen(name) >= sizeof todo)
        return NULL;
    _Atomic unsigned *hint = &tree->recent[lookup_hash(name)];
    unsigned cached = atomic_load_explicit(hint, memory_order_relaxed);
    unsigned row = cached & ~LOOKUP_WALKED;
    if ((cached & LOOKUP_WALKED) && row && row <= tree->header->count) {
        struct file *hit = tree->nodes + row - 1;
        if ((!follow || (hit->mode >> 12) != 10) && !strcmp(name, hit->path))
            return extent_map(tree, row - 1) ? NULL : hit;
    }
    const char *p = name;
    unsigned links = 0;
    struct file *node = NULL;
    while (*p) {
        while (*p == '/')
            p++;
        if (!*p)
            break;
        size_t len = strcspn(p, "/");
        const char *rest = p + len;
        if (len == 2 && !strncmp(p, "..", 2)) {
            node = NULL;
            char *last = strrchr(prefix, '/');
            if (last)
                *last = 0;
        } else if (len != 1 || *p != '.') {
            size_t used = strlen(prefix);
            if (used + len + 2 > sizeof prefix)
                return NULL;
            prefix[used] = '/';
            memcpy(prefix + used + 1, p, len);
            prefix[used + len + 1] = 0;
            node = find(tree, prefix);
            if (node && (node->mode >> 12) == 10 && (follow || *rest)) {
                if (++links > 40 || !node->size || node->size + strlen(rest) >= sizeof todo)
                    return NULL;
                prefix[node->data[0] == '/' ? 0 : used] = 0;
                // A second symlink may refer into todo itself.
                memmove(todo + node->size, rest, strlen(rest) + 1);
                memcpy(todo, node->data, node->size);
                p = todo;
                node = NULL;
                continue;
            }
        }
        p = rest;
    }
    if (!node)
        node = find(tree, *prefix ? prefix : "/");
    if (!node && tree->board && !strcmp(prefix, tree->board->path))
        return tree->board;
    if (!node || extent_map(tree, node - tree->nodes))
        return NULL;
    if (!links && !strcmp(name, node->path))
        atomic_store_explicit(hint, LOOKUP_WALKED | ((unsigned)(node - tree->nodes) + 1),
                              memory_order_relaxed);
    return node;
}
