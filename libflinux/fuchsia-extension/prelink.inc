// Commercial ARM64 init 0x550d8/0x553f8 and musl dlprelink_record,
// dlprelink_register, dlprelink_reserve_mem. The loader owns the RELRO data.
// The supervisor only carries a one-exec reservation request.
#define HM_PR_PRELINK 0x5072656cu
static unsigned prelink_mode;
static uintptr_t prelink_hint, prelink_active, prelink_ld;
static int prelink_producer;
static zx_handle_t prelink_loader;

static void release_window(zx_handle_t *window) {
    if (*window) {
        zx_vmar_destroy(*window);
        zx_handle_close(*window);
        *window = ZX_HANDLE_INVALID;
    }
}

// Only the first exec can consume startup handles. A mismatched sealed cache
// must fall back to its own addresses, never silently relocate the RELRO.
static zx_handle_t take_window(unsigned slot, size_t size, uintptr_t hint) {
    zx_handle_t window = zx_take_startup_handle(
        PA_HND(PA_USER2, FL_FIRST_GUARD_HANDLE + slot - FL_FORK_RELRO));
    zx_info_vmar_t info;
    if (window && (!prelink_mode ||
            zx_object_get_info(window, ZX_INFO_VMAR, &info, sizeof info, NULL, NULL) ||
            info.len != size || (hint && hint != info.base)))
        release_window(&window);
    return window;
}

static long prelink_control(uint64_t op, uintptr_t arg) {
    uint64_t range[2];
    if (op == 3) {
        if (__arch_copy_from_user(range, (void *)arg, sizeof range))
            return -14;
        if (range[1] != FL_PRELINK_SPAN)
            return -22;
        if (!prelink_active && !range[0]) {
            long addr = vm_call(FL_mmap, (uint64_t[6]){0, FL_PRELINK_SPAN, 0, 0x22, -1});
            if (addr < 0)
                return addr;
            range[0] = addr;
            if (__arch_copy_to_user((void *)arg, range, sizeof range)) {
                vm_call(FL_munmap, range);
                return -14;
            }
            prelink_active = addr;
            return 0;
        }
        if (!prelink_active)
            return -2;
        if (range[0] && range[0] != prelink_active)
            return -22;
        range[0] = prelink_active;
        return __arch_copy_to_user((void *)arg, range, sizeof range) ? -14 : 0;
    }
    if (op != 1 && op != 2)
        return -22;
    if (fl_session_parent() != 1 || strcmp(exe_path, "/system/bin/init"))
        return -1;
    if (op == 1) {
        if (__arch_copy_from_user(range, (void *)arg, sizeof range))
            return -14;
        // init passes AT_BASE and AT_SYSINFO_EHDR, *not* the RELRO arena.
        // musl 0x9c204..0x9c228 stores the latter at byte 16 of the header.
        // This guest has no vDSO. Never publish a host address as a guest vDSO.
        if ((range[0] & 4095) || range[1])
            return range[1] ? -95 : -22;
        uintptr_t hint = 0;
        int rc = guest_prelink_cache(range, &hint);
        if (rc)
            return rc;
        prelink_hint = hint;
        prelink_ld = range[0];
    } else {
        prelink_hint = prelink_ld = 0;
    }
    prelink_mode = op;
    return 0;
}

static void prelink_exec(void) {
    prelink_active = 0;
    prelink_producer = prelink_mode == 2;
    if (prelink_mode != 1)
        prelink_ld = 0;
    zx_handle_t window = take_window(FL_FORK_RELRO, FL_ARENA_MAX, prelink_hint);
    prelink_loader = take_window(FL_FORK_LOADER, FL_LOADER_WINDOW, prelink_ld);
    if (!prelink_mode)
        return;
    long address = guest_prelink_reserve_window(prelink_hint, window);
    if (address > 0)
        prelink_active = address;
    LOG("FL_PRELINK pid=%d op=%u reserve=%ld arena_guard=%d ld_guard=%d\n",
        pid, prelink_mode, address > 0 ? 0L : address, !!window, !!prelink_loader);
    prelink_mode = 0;
    prelink_hint = 0;
}
