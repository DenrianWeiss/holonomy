// SPDX-License-Identifier: GPL-2.0-only
// Guest gate serializes all access. Count across foundation worker threads.
// This measures overlap, not causality. No IPC is required for local callbacks.
static struct install_window {
    unsigned route, sequence, reverse, nested, unknown;
    unsigned replies, rejected, transport, after_policy, policy_errors;
    // A single account window spans many independent workers. These are
    // cumulative worker milliseconds, not wall-clock duration.
    unsigned policy_ok, peak_code, peak_tid;
    unsigned long long extract_ms, verify_ms, other_ms, peak_ms;
    unsigned long long start_ms, data_dir_ms, check_encryption_ms;
    struct install_counts {
        unsigned total, nonzero, failed, scene, launcher, zero, one;
    } calls[128];
} install_windows[4];

// MessageParcel::WriteInterfaceToken prefixes a length and terminated
// UTF-16 token. Read no user id, package list, token value or string argument.
static int install_create_user(const char *body, size_t size, size_t offsets, unsigned flags) {
    static const char descriptor[] = "ohos.appexecfwk.BundleUserMgr";
    size_t args = (12 + 2 * sizeof descriptor + 3) & ~(size_t)3;
    if (!body || (flags & (1 | 8)) || offsets || size < args + 8 || size % 4)
        return 0;
    unsigned units;
    memcpy(&units, body + 8, sizeof units);
    if (units != sizeof descriptor - 1)
        return 0;
    for (size_t i = 0; i < sizeof descriptor; ++i)
        if (body[12 + 2 * i] != descriptor[i] || body[13 + 2 * i])
            return 0;
    return 1;
}

// Track worker replies separately from the account route. The dispatching
// thread can be asleep in ThreadPool::AddTask while four workers run RPCs.
static unsigned install_active(void) {
    for (unsigned i = 0; i < 4; ++i)
        if (install_windows[i].route)
            return 1;
    return 0;
}

// Keep client IDs and server timestamps on the same set of InstalldInterfaceCode
// values. Data directory work is a subset of other_ms for historical comparisons.
static int install_trace_code(unsigned code) {
    return code == 2 || code == 4 || code == 0x1c || code == 0x1d || code == 0x1f || code == 0x21 ||
           code == 0x25 || code == 0x28;
}

static void install_latency(unsigned tid, unsigned code, unsigned replies, unsigned sequence,
                            long long start, long long end, int delivery) {
    static unsigned slow_by_code[128], slow_other, failed;
    if (!start || end < start || !install_active())
        return;
    unsigned long long ms = (unsigned long long)(end - start) / 1000000;
    for (unsigned i = 0; i < 4; ++i) {
        struct install_window *w = &install_windows[i];
        if (!w->route)
            continue;
        // InstalldInterfaceCode::EXTRACT_MODULE_FILES, VERIFY_CODE_SIGNATURE
        // and VERIFY_CODE_SIGNATURE_FOR_HAP. Do not log parcel contents.
        if (code == 2)
            w->extract_ms += ms;
        else if (code == 0x1c || code == 0x21)
            w->verify_ms += ms;
        else
            w->other_ms += ms;
        if (code == 4 || code == 0x25) // single or vector directory creation
            w->data_dir_ms += ms;
        if (code == 0x1f)
            w->check_encryption_ms += ms;
        if (ms > w->peak_ms) {
            w->peak_ms = ms;
            w->peak_code = code;
            w->peak_tid = tid;
        }
    }
    if (ms < 500 && !delivery)
        return;
    unsigned sample;
    if (delivery) {
        sample = ++failed;
        if (sample > 32 && (sample & (sample - 1)))
            return;
    } else {
        sample = code < 128 ? ++slow_by_code[code] : ++slow_other;
        if (sample > 16 && (sample & (sample - 1)))
            return;
    }
    TRACE("FL_INSTALL_LATENCY tid=%u code=%x replies=%u seq=%u ms=%llu delivery=%d samples=%u end_ms=%llu\n",
          tid, code, replies, sequence, ms, delivery, sample, (unsigned long long)(end / 1000000));
}

// Only the exact synchronous CreateNewUser route can finish this window.
// An install service error is not the result of the account request.
static void install_account_status(unsigned route, const char *body, size_t bytes,
                                   size_t offsets, unsigned flags, int sent) {
    for (unsigned i = 0; route && i < 4; ++i) {
        const struct install_window *w = &install_windows[i];
        if (w->route != route)
            continue;
        int valid = body && bytes == 4 && !offsets && !(flags & 8);
        int status = 0;
        if (valid)
            memcpy(&status, body, 4);
        TRACE("FL_INSTALL_ACCOUNT seq=%u sent=%d valid=%d status=%d replies=%u policy_errors=%u after_policy=%u\n",
              w->sequence, sent, valid, status, w->replies, w->policy_errors, w->after_policy);
        return;
    }
}

static int desktop_marker(const char *body, size_t size) {
    return scene_marker(body, size) |
        (package_marker(body, size, "Animatronix", "animatronix") << 2) |
        (package_marker(body, size, "com.ohos.launcher", "com.huawei.android.launcher") << 1);
}

static void install_begin(unsigned route, unsigned account_seq) {
    static unsigned sequence;
    if (!route || sequence >= 8)
        return;
    for (unsigned i = 0; i < 4; ++i) {
        struct install_window *w = &install_windows[i];
        if (w->route)
            continue;
        memset(w, 0, sizeof *w);
        w->route = route;
        w->sequence = ++sequence;
        w->start_ms = zx_clock_get_monotonic() / 1000000;
        TRACE("FL_INSTALL_BEGIN seq=%u account_seq=%u ms=%llu\n", sequence, account_seq, w->start_ms);
        return;
    }
    TRACE("FL_INSTALL_BEGIN overflow=1\n");
}

static void install_cost(const struct install_window *w) {
    unsigned long long now = zx_clock_get_monotonic() / 1000000;
    TRACE("FL_INSTALL_STAGE seq=%u replies=%u ms=%llu elapsed_ms=%llu data_dir_ms=%llu check_encryption_ms=%llu\n",
          w->sequence, w->replies, now, now - w->start_ms, w->data_dir_ms, w->check_encryption_ms);
    TRACE("FL_INSTALL_COST seq=%u replies=%u extract_ms=%llu verify_ms=%llu other_ms=%llu peak_ms=%llu code=%x tid=%u policy_ok=%u\n",
          w->sequence, w->replies, w->extract_ms, w->verify_ms, w->other_ms,
          w->peak_ms, w->peak_code, w->peak_tid, w->policy_ok);
}

static void install_end(unsigned route, int sent) {
    for (unsigned i = 0; route && i < 4; ++i) {
        struct install_window *w = &install_windows[i];
        if (w->route != route)
            continue;
        install_cost(w);
        for (unsigned code = 0; code < 128; ++code) {
            const struct install_counts *c = &w->calls[code];
            if (c->total)
                TRACE("FL_INSTALL_TOTAL seq=%u code=%x n=%u nonzero=%u failed=%u scene=%u launcher=%u b0=%u b1=%u\n",
                      w->sequence, code, c->total, c->nonzero, c->failed, c->scene, c->launcher,
                      c->zero, c->one);
        }
        TRACE("FL_INSTALL_END seq=%u sent=%d reverse=%u nested=%u unknown=%u\n",
              w->sequence, sent, w->reverse, w->nested, w->unknown);
        w->route = 0;
        return;
    }
}

static void install_result(unsigned code, int marker, const char *data, size_t size,
                           int value, int delivery) {
    static unsigned provider_samples;
    if ((marker & 4) && provider_samples++ < 64) {
        TRACE("FL_PROVIDER_REPLY code=%x bytes=%zu status=%d delivery=%d\n",
              code, size, value, delivery);
    }
    // OpenHarmony IS_EXIST_DIR can carry a boolean after its status.
    // Only classify exact 0/1 words on this shape, never dump extra bytes.
    int candidate = -1;
    if (code == 0x13 && size == 8 && !value && !delivery)
        memcpy(&candidate, data + 4, 4);
    for (unsigned i = 0; i < 4; ++i) {
        struct install_window *w = &install_windows[i];
        if (!w->route)
            continue;
        // Report even when the VM ends before the account reply. Counters
        // measure aggregate activity, never a package's install outcome.
        ++w->replies;
        int bad = delivery || size < 4;
        w->transport += bad;
        w->rejected += !bad && value != 0;
        if (!bad && code == 0x28 && value)
            ++w->policy_errors;
        else if (w->policy_errors && !bad && !value && code != 0x28)
            ++w->after_policy;
        unsigned n = w->replies;
        if (!bad && code == 0x28 && !value)
            ++w->policy_ok;
        // In an incomplete boot the last group often never reaches another
        // 128 replies. Keep a bounded tail sample after EL5 has answered.
        if ((n <= 65536 && !(n % 128)) || (w->policy_ok &&
            ((n <= 8192 && !(n % 16)) || (code == 0x28 && w->policy_ok <= 4))))
            install_cost(w);
        if ((n <= 65536 && !(n % 128)) || (n > 65536 && !(n & (n - 1))) ||
            (code == 0x28 && !bad && value && w->policy_errors <= 8) ||
            (w->after_policy && w->after_policy <= 16 && !bad && !value && code != 0x28))
            TRACE("FL_INSTALL_PROGRESS seq=%u replies=%u code=%x nonzero=%u transport=%u policy_errors=%u after_policy=%u\n",
                  w->sequence, n, code, w->rejected, w->transport, w->policy_errors, w->after_policy);
        if (code >= 128) {
            w->unknown++;
            continue;
        }
        struct install_counts *c = &w->calls[code];
        c->total++;
        c->nonzero += value != 0;
        c->failed += delivery != 0 || size < 4;
        c->scene += marker & 1;
        c->launcher += !!(marker & 2);
        c->zero += candidate == 0;
        c->one += candidate == 1;
    }
}

static void install_reverse(unsigned code, int nested, const char *body, size_t size) {
    static unsigned samples;
    for (unsigned i = 0; i < 4; ++i) {
        if (install_windows[i].route) {
            install_windows[i].reverse++;
            install_windows[i].nested += nested;
        }
    }
    if (samples < 32) {
        int marker = desktop_marker(body, size);
        ++samples;
        TRACE("FL_INSTALL_REVERSE code=%x nested=%d scene=%d launcher=%d\n",
              code, nested, marker & 1, !!(marker & 2));
    }
}
