// SPDX-License-Identifier: GPL-2.0-only
// Inspect only the path to "hilog" in the verified commercial musl's
// read-mostly parameter trie. No parameter values, names or label data logged.
struct trie_path {
    uintptr_t root, table, entry[12];
    unsigned depth;
};

static int trie_path_read(uintptr_t ld, struct trie_path *p) {
    static const unsigned char id[16] = {0x8f,0xe2,0xa2,0xd6,0x85,0x3b,0x5f,0xcd,
                                        0xb4,0x11,0xa2,0x55,0x8d,0x95,0x92,0x9e};
    unsigned char actual[sizeof id];
    *p = (struct trie_path){0};
    if (!ld || __arch_copy_from_user(actual, (const void *)(ld + 0x364), sizeof id) ||
        memcmp(actual, id, sizeof id))
        return -1;
    if (__arch_copy_from_user(&p->root, (const void *)(ld + 0x425b68), sizeof p->root) || !p->root)
        return 0;
    if ((p->root & 7) || p->root > UINTPTR_MAX - 32 ||
        ffrt_read(&p->table, p->root + 24, sizeof p->table))
        return 2;
    uintptr_t cur;
    // HashMapGet: abs(sum(byte - 'A')) % 32 == 14.
    if ((p->table & 7) || p->table > UINTPTR_MAX - 256 ||
        ffrt_read(&cur, p->table + 14 * 8, sizeof cur))
        return 3;
    while (cur && p->depth < 12) {
        uintptr_t node[4];
        p->entry[p->depth++] = cur;
        if ((cur & 7) || ffrt_read(node, cur, sizeof node))
            return 4;
        if ((uint32_t)node[2] == 5) {
            char key[5];
            if (ffrt_read(key, node[3], sizeof key))
                return 5;
            if (!memcmp(key, "hilog", 5))
                return 1;
        }
        cur = node[0];
    }
    return 6;
}

#ifndef FL_TRIE_HOST_TEST
static struct trie_path trie_good;
static unsigned trie_reports;

static void trie_diag(unsigned seq, uintptr_t ld, uintptr_t site, uintptr_t sp,
                      const struct snapshot_storage *view, size_t count) {
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (!view && ((uid != 3060 && uid != 5555 && uid != 1008) || trie_reports >= 4))
        return;
    struct trie_path path;
    int status = trie_path_read(ld, &path);
    if (status < 0 || (!view && !status))
        return;
    unsigned common = 0;
    while (common < path.depth && common < trie_good.depth &&
           path.entry[common] == trie_good.entry[common])
        ++common;
    if (!view && status == 1 && path.root == trie_good.root && path.table == trie_good.table &&
        common == path.depth && common == trie_good.depth)
        return;
    if (!view)
        ++trie_reports;
    diag_print("FL_TRIE pid=%u ms=%ld seq=%u site=%lx status=%d depth=%u common=%u root_same=%u table_same=%u\n",
               pid, (long)(zx_clock_get_monotonic()/1000000), seq, site, status,
               path.depth, common, path.root == trie_good.root, path.table == trie_good.table);
    if (view) {
        diag_alloc_page("trie-root", path.root, view, count);
        diag_alloc_page("trie-bucket", path.table + 14 * 8, view, count);
        for (unsigned i = 0; i < trie_good.depth; ++i)
            diag_alloc_page("trie-baseline", trie_good.entry[i], view, count);
        for (unsigned i = 0; i < path.depth; ++i)
            diag_alloc_page("trie-current", path.entry[i], view, count);
        if (site == 0x14c408) {
            // Comparator frame 64 bytes + list lookup 48 + HashMapGet locals.
            uintptr_t args[3];
            if (!ffrt_read(args, sp + 128, sizeof args))
                diag_print("FL_TRIE_STACK pid=%u bucket14=%u table_same=%u key_len5=%u\n",
                           pid, (uint32_t)args[0] == 14, args[2] == path.table, (args[0] >> 32) == 5);
        }
    } else if (status == 1 && !trie_good.root) {
        trie_good = path;
    }
}
#endif
