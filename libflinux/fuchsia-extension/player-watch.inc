// SPDX-License-Identifier: GPL-2.0-only
// Passive ARM64 ResetMediaPlayerOnBg capture for libace_compatible 751a29b6.
// Never print URIs, object pointers, or arbitrary bytes.
static int player_capture_string(uintptr_t where, int classify) {
    uintptr_t s[3];
    if (__arch_copy_from_user(s, (const void *)where, sizeof s))
        return -1;
    size_t n = s[0] & 1 ? s[1] : (s[0] & 255) >> 1;
    if ((s[0] & 1) ? (n > 4096 || n >= (s[0] & ~1UL)) : (n > 22))
        return -1;
    if (!n || !classify)
        return !!n;
    char head[24] = {0};
    if (s[0] & 1) {
        if (__arch_copy_from_user(head, (const void *)s[2], n < 23 ? n : 23))
            return -1;
    } else {
        memcpy(head, (const char *)s + 1, n);
    }
    if (!strncmp(head, "resource://RAWFILE", 18)) return 2;
    if (!strncmp(head, "resource:///", 12)) return 3;
    if (!strncmp(head, "file://", 7)) return 4;
    if (!strncmp(head, "http", 4)) return 5;
    if (!strncmp(head, "datashare://", 12) || !strncmp(head, "dataability://", 14)) return 6;
    return 1;
}

// Read the same emulated TLS cell as ContainerScope::CurrentId(). Validate
// both resolved imports and the emutls descriptor before following any slot.
// Return -1 on a different binary layout, 0 for a missing/negative scope,
// 1 for the captured instance, and 2 for another nonnegative scope.
static int player_task_scope(uintptr_t ace, uintptr_t tp, int32_t instance) {
    uintptr_t getter, emutls, offset, low, high, descriptor[4], tsd, table, length, entry;
    uint32_t key;
    int32_t actual;
    if (tp < 272 || __arch_copy_from_user(&getter, (void *)(ace + 0x43cba70), sizeof getter))
        return -1;
    const char *name = trace_module(getter, &offset, &low, &high);
    if (!name || !strstr(name, "libace_container_scope.z.so") || offset != 0x2eb4)
        return -1;
    uintptr_t scope = getter - offset;
    if (__arch_copy_from_user(descriptor, (void *)(scope + 0x6c90), sizeof descriptor) ||
        descriptor[0] != 4 || descriptor[1] != 4 || descriptor[2] > 65536 ||
        descriptor[3] != scope + 0x1a78 ||
        __arch_copy_from_user(&emutls, (void *)(scope + 0x5c30), sizeof emutls))
        return -1;
    name = trace_module(emutls, &offset, &low, &high);
    if (!name || !strstr(name, "libc++.so") || offset != 0x12aea4 ||
        __arch_copy_from_user(&key, (void *)(emutls - offset + 0x13f6c4), sizeof key) || key >= 1024 ||
        __arch_copy_from_user(&tsd, (void *)(tp - 272), sizeof tsd) || !tsd ||
        __arch_copy_from_user(&table, (void *)(tsd + key * 8), sizeof table))
        return -1;
    if (!descriptor[2] || !table)
        return 0;
    if (__arch_copy_from_user(&length, (void *)(table+8), sizeof length))
        return -1;
    if (length < descriptor[2])
        return 0;
    if (__arch_copy_from_user(&entry, (void *)(table+8+descriptor[2]*8), sizeof entry))
        return -1;
    if (!entry)
        return 0;
    if (__arch_copy_from_user(&actual, (void *)entry, sizeof actual))
        return -1;
    return actual < 0 ? 0 : actual == instance ? 1 : 2;
}

static void player_watch_reset(unsigned tid, uintptr_t sp, uintptr_t fp, uintptr_t tp) {
    static atomic_uint count;
    if (atomic_fetch_add(&count, 1) >= 16)
        return;
    lock_guest();
    uintptr_t end = guest_private_stack_limit(sp), caller = 0, inner = 0;
    if (!end)
        end = sp + guest_stack_left(sp);
    if (end <= sp || end - sp > (8UL << 20))
        end = trace_limit(sp);
    int source = -1, bundle = -1, module = -1, context = -1, executor = -1, scope = -1;
    for (unsigned d = 0; d < 48 && !(fp & 15); ++d) {
        uintptr_t next, lr, off, lo, hi;
        if (watch_word_at(fp, &next, sp, end) || watch_word_at(fp + 8, &lr, sp, end) ||
            next <= fp || next > end)
            break;
        lr &= 0xffffffffffffUL;
        const char *name = trace_module(lr, &off, &lo, &hi);
        if (name && strstr(name, "libace_compatible.z.so")) {
            caller = off;
            if (off == 0x28d7f2c && inner >= 0x86c40 && inner < 0x86ee0 && next - fp == 144) {
                // PlayerImpl::Reset saves x21/x20/x19 at fp+24/+32/+40.
                // x20 points at the video task, x21 at its weak pattern.
                uintptr_t weak, task, player, saved, ui;
                int32_t instance;
                if (!watch_word_at(fp+24, &weak, sp, end) &&
                    !watch_word_at(fp+32, &task, sp, end) &&
                    !watch_word_at(fp+40, &player, sp, end) &&
                    task && task < (1UL << 48) && weak == task + 8 && player &&
                    !__arch_copy_from_user(&saved, (void *)(task+24), sizeof saved) && saved == player &&
                    !__arch_copy_from_user(&instance, (void *)(task+112), sizeof instance) &&
                    !__arch_copy_from_user(&ui, (void *)(task+120), sizeof ui)) {
                    source = player_capture_string(task+40, 1);
                    bundle = player_capture_string(task+64, 0);
                    module = player_capture_string(task+88, 0);
                    context = instance >= 0;
                    executor = !!ui;
                    scope = player_task_scope(lr - off, tp, instance);
                }
            }
            break;
        }
        inner = name && strstr(name, "libmedia_client.z.so") ? off : 0;
        fp = next;
    }
    unlock_guest();
    LOG("FL_PLAYER_RESET pid=%d tid=%u ms=%ld caller=%lx inner=%lx src=%d bundle=%d module=%d instance=%d ui=%d scope=%d\n",
        pid, tid, (long)(zx_clock_get_monotonic() / 1000000), caller, inner,
        source, bundle, module, context, executor, scope);
}

// A realpath walk can stop on an absent parent before it reaches /rawfile.
// Identify the resolver and its caller without reading the supplied path.
static inline void player_watch_path(unsigned tid, uintptr_t sp, uintptr_t fp) {
    static atomic_uint attempts;
    if (atomic_fetch_add(&attempts, 1) >= 512)
        return;
    lock_guest();
    uintptr_t end = guest_private_stack_limit(sp), ace = 0, manager = 0, outer = 0;
    if (!end)
        end = sp + guest_stack_left(sp);
    if (end <= sp || end - sp > (8UL << 20))
        end = trace_limit(sp);
    for (unsigned d = 0; d < 32 && !(fp & 15); ++d) {
        uintptr_t next, lr, off, lo, hi;
        if (watch_word_at(fp, &next, sp, end) || watch_word_at(fp + 8, &lr, sp, end) ||
            next <= fp || next > end)
            break;
        lr &= 0xffffffffffffUL;
        const char *name = trace_module(lr, &off, &lo, &hi);
        if (name && !manager && strstr(name, "libglobal_resmgr.z.so"))
            manager = off;
        if (name && strstr(name, "libace_compatible.z.so")) {
            if (!ace)
                ace = off;
            else {
                outer = off;
                break;
            }
        }
        fp = next;
    }
    unlock_guest();
    if (ace || manager)
        LOG("FL_PLAYER_PATH pid=%d tid=%u ms=%ld ace=%lx outer=%lx resmgr=%lx\n",
            pid, tid, (long)(zx_clock_get_monotonic() / 1000000), ace, outer, manager);
}
