// SPDX-License-Identifier: GPL-2.0-only
// This diagnostic is specific to the commercial ARM64 render_service.
// Validate the instructions determining the saved register and object
// layout before reading an ID. Never print pointers or user-visible names.
static const char *rs_cache_name(uintptr_t object) {
    uint64_t word[3];
    if (__arch_copy_from_user(word, (const void *)(object + 520), sizeof word))
        return "unknown";
    char name[65] = {0};
    if (word[0] & 1) {
        if (!word[1] || word[1] > 4096 || !word[2] ||
            __arch_copy_from_user(name, (const void *)(uintptr_t)word[2], word[1] < 64 ? word[1] : 64))
            return "unknown";
    } else {
        size_t len = (word[0] & 255) >> 1;
        if (len > 22)
            return "unknown";
        memcpy(name, (const char *)word + 1, len);
    }
    static const char *const names[] = {
        "StartupGuide", "startupguide", "LockScreen", "ScreenLock", "lockscreen",
        "Wallpaper", "wallpaper", "StartingWindow", "Splash", "Launcher", "launcher",
        "StatusBar", "NavigationBar", "SystemUI", "BootAnimation", "SceneBoard",
        "sceneboard", "InputMethod", "WindowScene", "Desktop", "DragWindow"
    };
    for (unsigned i = 0; i < sizeof names / sizeof *names; ++i)
        if (strstr(name, names[i]))
            return names[i];
    return "other";
}

static bool rs_read_drawable(uintptr_t fp, uintptr_t high, unsigned saved,
                             uintptr_t base, const uint32_t checks[][2], size_t count, uint64_t *id) {
    if (high - fp < saved + sizeof(uintptr_t))
        return false;
    for (size_t j = 0; j < count; ++j) {
        uint32_t word;
        if (__arch_copy_from_user(&word, (const void *)(base + checks[j][0]), sizeof word) ||
            word != checks[j][1])
            return false;
    }
    uintptr_t object;
    if (__arch_copy_from_user(&object, (const void *)(fp + saved), sizeof object))
        return false;
    object &= 0x00ffffffffffffffUL;
    return object >= 4096 && !(object & 7) &&
           !__arch_copy_from_user(id, (const void *)(object + 48), sizeof *id);
}

// The vendor parameter is read only once, lazily. Distinguish an unused
// getter from a disabled option. The code signatures cover the load,
// guard address, store, and branch in UpdateUifirstNodes.
static const char *rs_start_cache_state(uintptr_t base) {
    static const uint32_t checks[][2] = {
        {0x47519c, 0x940bf20c}, {0x4751a0, 0x360003e0},
        {0x565060, 0x90001353}, {0x565074, 0x912d8108},
        {0x565084, 0x396d6260}, {0x565154, 0x392d6268},
    };
    for (unsigned i = 0; i < sizeof checks / sizeof *checks; ++i) {
        uint32_t word;
        if (__arch_copy_from_user(&word, (const void *)(base + checks[i][0]), 4) ||
            word != checks[i][1])
            return "unknown";
    }
    uint8_t guard, value;
    if (__arch_copy_from_user(&guard, (const void *)(base + 0x7cdb60), 1))
        return "unknown";
    if (!(guard & 1))
        return "unused";
    if (__arch_copy_from_user(&value, (const void *)(base + 0x7cdb58), 1) || value > 1)
        return "unknown";
    return value ? "on" : "off";
}

static const char *rs_uifirst_global(uintptr_t base) {
    uint32_t checks[][2] = {
        {0x674ff0, 0xf0000a48}, {0x674ff4, 0xf9453508}, {0x674ff8, 0x39400100},
    };
    for (unsigned i = 0; i < sizeof checks / sizeof *checks; ++i) {
        uint32_t word;
        if (__arch_copy_from_user(&word, (const void *)(base + checks[i][0]), 4) ||
            word != checks[i][1])
            return "unknown";
    }
    uintptr_t slot = 0;
    uint8_t value = 0xff;
    if (__arch_copy_from_user(&slot, (const void *)(base + 0x7bfa68), sizeof slot) ||
        slot - base < 0x700000 || slot - base >= 0x800000 ||
        __arch_copy_from_user(&value, (const void *)slot, 1) || value > 1)
        return "unknown";
    return value ? "on" : "off";
}

// Read only the graphic tag and marker availability behind the imported
// StartTrace entry. Early init workspace errors do not describe this DSO.
static const char *rs_graphic_meter(uintptr_t base) {
    uint32_t plt[2], op[2], fd;
    uintptr_t pc, offset, lo, hi;
    uint64_t tags;
    if (__arch_copy_from_user(plt, (const void *)(base + 0x772340), sizeof plt) ||
        plt[0] != 0xd0000270 || plt[1] != 0xf9442a11 ||
        __arch_copy_from_user(&pc, (const void *)(base + 0x7c0850), sizeof pc) ||
        pc < 0x837c || (pc & 4095) != 0x37c)
        return "unknown";
    const char *name = trace_module(pc, &offset, &lo, &hi);
    if (!name || strcmp(name, "libhitrace_meter.so") || offset != 0x837c)
        return "unknown";
    uintptr_t meter = pc - offset;
    if (__arch_copy_from_user(op, (const void *)(meter + 0x69cc), sizeof op) ||
        op[0] != 0x1005de28 || op[1] != 0x9102c3f6 ||
        __arch_copy_from_user(op, (const void *)(meter + 0x6adc), sizeof op) ||
        op[0] != 0x90000068 || op[1] != 0xb9457108 ||
        __arch_copy_from_user(&tags, (const void *)(meter + 0x12590), sizeof tags) ||
        __arch_copy_from_user(&fd, (const void *)(meter + 0x12570), sizeof fd))
        return "unknown";
    if (!(tags & (1ULL << 38)))
        return "off";
    return (int32_t)fd < 0 ? "no-marker" : "enabled";
}

static void rs_cache_trace(int tid, unsigned kind, unsigned sample, uintptr_t sp, uintptr_t fp) {
    uintptr_t high = trace_limit(sp);
    unsigned load = ~0u, alpha = ~0u;
    for (unsigned i = 0; i < 40 && fp >= sp && fp < high && high - fp >= 24 && !(fp & 15); ++i) {
        uintptr_t rec[3];
        if (__arch_copy_from_user(rec, (const void *)fp, sizeof rec))
            return;
        uintptr_t ret = rec[1] & 0x00ffffffffffffffUL;
        if (kind == 0 && (ret & 4095) == 0xe4 && ret > 0x7300e4 && high - fp >= 80) {
            uintptr_t off = 0, lo, hi, pass;
            const char *mod = trace_module(ret, &off, &lo, &hi);
            uint32_t save, call, desc[6];
            // GrGLGpu::beginCommandBuffer saves its caller's x20 at FP+64.
            if (mod && off == 0x7300e4 && !strcmp(mod, "libskia_canvaskit.z.so") &&
                !__arch_copy_from_user(&call, (const void *)(ret - 4), 4) && call == 0x97ffcee4 &&
                !__arch_copy_from_user(&save, (const void *)(ret - off + 0x723c80), 4) && save == 0xa9044ff4 &&
                !__arch_copy_from_user(&pass, (const void *)(fp + 64), sizeof pass) &&
                pass >= 4096 && pass < (1UL << 56) && !(pass & 7) &&
                !__arch_copy_from_user(desc, (const void *)(pass + 84), sizeof desc)) {
                load = desc[0];
                alpha = desc[5];
            }
        }
        if ((ret & 4095) == 0x554 || (ret & 4095) == 0x778) {
            uintptr_t offset = 0, lo, hi;
            const char *mod = trace_module(ret, &offset, &lo, &hi);
            uint64_t id;
            if (mod && !strcmp(mod, "librender_service.z.so")) {
                static const uint32_t drawing[][2] = {
                    {0x288544, 0xaa1403e0}, {0x288550, 0x940efcab},
                    {0x64781c, 0xa90e4ff4}, {0x647820, 0x910243fd},
                    {0x646c48, 0xf9401a82},
                };
                static const uint32_t screen[][2] = {
                    {0x663764, 0xf9401ac0}, {0x663774, 0x97f65cdd},
                    {0x3faaf8, 0xa90357f6}, {0x3fab00, 0x910043fd},
                };
                const char *stage = NULL;
                // FlushForGL saves caller x20 (canvas drawable) at FP+80.
                if (offset == 0x288554 &&
                    rs_read_drawable(fp, high, 80, ret - offset, drawing,
                                     sizeof drawing / sizeof *drawing, &id))
                    stage = "canvas-flush";
                // Offline RenderFrame wrapper saves caller x22 at FP+32.
                if (offset == 0x663778 &&
                    rs_read_drawable(fp, high, 32, ret - offset, screen,
                                     sizeof screen / sizeof *screen, &id))
                    stage = "screen-flush";
                if (stage) {
                    LOG("FL_RS_PLAYBACK tid=%d kind=%u n=%u stage=%s id=%llu owner=%u load=%x alpha=%x start_cache=%s graphic=%s uifirst=%s\n",
                        tid, kind, sample, stage, (unsigned long long)id, (unsigned)(id >> 32), load, alpha,
                        rs_start_cache_state(ret - offset), rs_graphic_meter(ret - offset),
                        rs_uifirst_global(ret - offset));
                    return;
                }
            }
        }
        if ((ret & 4095) == 0xf9c && ret > 0x69ff9c) {
            uintptr_t offset = 0, lo, hi;
            const char *mod = trace_module(ret, &offset, &lo, &hi);
            if (mod && offset == 0x69ff9c && !strcmp(mod, "librender_service.z.so")) {
                static const uint32_t checks[][2] = {
                    {0x69ff98, 0x9403442d}, {0x5469f0, 0xa9527bfd}, {0x5469f4, 0xf9409bfc},
                    {0x69f960, 0xf940003c}, {0x45f730, 0xf9401a84},
                };
                for (unsigned j = 0; j < sizeof checks / sizeof *checks; ++j) {
                    uint32_t word;
                    if (__arch_copy_from_user(&word, (const void *)(ret - offset + checks[j][0]), 4) ||
                        word != checks[j][1])
                        return;
                }
                // OptimizedFlushAndSubmit saves the caller's x28 at FP+16.
                uintptr_t object = rec[2] & 0x00ffffffffffffffUL;
                uint64_t id;
                if (object < 4096 || (object & 7) ||
                    __arch_copy_from_user(&id, (const void *)(object + 48), sizeof id))
                    return;
                LOG("FL_RS_CACHE tid=%d kind=%u n=%u id=%llu owner=%u name=%s load=%x alpha=%x\n", tid, kind,
                    sample, (unsigned long long)id, (unsigned)(id >> 32), rs_cache_name(object), load, alpha);
                return;
            }
        }
        if (rec[0] <= fp)
            return;
        fp = rec[0];
    }
}
