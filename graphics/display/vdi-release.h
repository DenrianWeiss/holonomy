// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <string.h>

// DoGenNetworkCmd keeps the FrameNetwork shared_ptr in x21 and the
// failing prePipeline iterator in x24. The observed ReleaseCmdClient,
// CmdlistClient::Release and KMNode chain preserve both. Validate the
// iterator before consulting it. Never expose addresses or pixel data.
static int vdi_field(uintptr_t base, unsigned off, void *out, size_t n) {
    if (!base || (base & 7) || base > UINTPTR_MAX - off - n)
        return -1;
    return __arch_copy_from_user(out, (const void *)(base + off), n);
}
static int vdi_frame(uintptr_t sp, uintptr_t fp, uintptr_t end, uintptr_t *next, uintptr_t *pc) {
    if (fp < sp || (fp & 15) || fp >= end || end - fp < 16 || watch_word_at(fp, next, sp, end) ||
        watch_word_at(fp + 8, pc, sp, end) || *next <= fp || (*next & 15) || *next >= end ||
        end - *next < 16)
        return -1;
    *pc &= 0xffffffffffffUL;
    return 0;
}
static uintptr_t vdi_online_display(uintptr_t sp, uintptr_t fp, uintptr_t end, uintptr_t vdi_base) {
    // GenerateCmdlist saves PresentOneOnlineScene's x19 (display) at FP+64.
    static const unsigned returns[] = {0x143468, 0x10e6a0, 0xff460};
    static const unsigned steps[] = {0x90, 0x80, 0x120};
    uintptr_t saved_display = 0;
    for (unsigned i = 0; i < sizeof returns / sizeof returns[0]; ++i) {
        uintptr_t next, pc;
        if (vdi_frame(sp, fp, end, &next, &pc) || next - fp != steps[i] || pc - vdi_base != returns[i])
            return 0;
        saved_display = fp + 64;
        fp = next;
    }
    uintptr_t display;
    return watch_word_at(saved_display, &display, sp, end) ? 0 : display;
}

static void vdi_trace_work_input(uintptr_t display) {
    // ValidateDisplay (0xf7774) saves the multiset passed to BuildWorkList.
    // Its sole node has no children and points back to the end-node anchor.
    uintptr_t tree, head[3], node[5];
    if (vdi_field(display, 0x30, &tree, sizeof tree) || vdi_field(tree, 0, head, sizeof head) || head[2] > 128)
        return;
    char msg[204];
    if (head[2] != 1) {
        if (!head[2] && (head[0] != tree + 8 || head[1]))
            return;
        snprintf(msg, sizeof msg, "FL_CMD_WORK_INPUT count=%u\n", (unsigned)head[2]);
    } else {
        if (head[0] != head[1] || vdi_field(head[0], 0, node, sizeof node) ||
            node[0] || node[1] || node[2] != tree + 8)
            return;
        uintptr_t handle;
        int32_t rect[4];
        uint32_t comp[2], allowed;
        uint64_t id;
        if (vdi_field(node[4], 8, &handle, sizeof handle) || vdi_field(node[4], 32, &id, sizeof id) ||
            vdi_field(node[4], 0xc0, rect, sizeof rect) || vdi_field(node[4], 0x58, &allowed, sizeof allowed) ||
            vdi_field(node[4], 0x3a4, comp, sizeof comp))
            return;
        snprintf(msg, sizeof msg,
                 "FL_CMD_WORK_INPUT count=1 layer=%llu buffer=%u dst=%lldx%lld selected=%u requested=%u allowed=%x\n",
                 (unsigned long long)id, !!handle, (long long)rect[2] - rect[0], (long long)rect[3] - rect[1],
                 comp[0], comp[1], allowed);
    }
    zx_debug_write(msg, strlen(msg));
}

static const char *vdi_pre_input(uintptr_t netref, uintptr_t iter, uintptr_t self, uintptr_t display) {
    uintptr_t net, pre[3], pipe, ops[3], layer, handle;
    if (vdi_field(netref, 0, &net, sizeof net) || vdi_field(net, 0, pre, sizeof pre) || !pre[0] ||
        pre[2] < pre[1] || pre[1] < pre[0] || (pre[1] - pre[0]) % 16 || pre[1] - pre[0] > 128 * 16 ||
        iter < pre[0] || iter >= pre[1] || (iter - pre[0]) % 16 ||
        vdi_field(iter, 0, &pipe, sizeof pipe))
        return "pre";
    if (!pipe)
        return "pre-null";
    if (vdi_field(pipe, 72, &layer, sizeof layer) || vdi_field(pipe, 24, ops, sizeof ops))
        return "pre";
    if (!layer)
        return "pre-no-layer";
    if (ops[0] == ops[1])
        return "pre-no-opr";
    if (!ops[0] || ops[2] < ops[1] || ops[1] < ops[0] || (ops[1] - ops[0]) % 4 ||
        ops[1] - ops[0] > 64 * 4)
        return "pre";
    uint32_t op[64], n = (ops[1] - ops[0]) / 4;
    if (vdi_field(ops[0], 0, op, n * 4))
        return "pre";
    for (unsigned j = 0; j < n; ++j)
        if ((op[j] & 255) >= 16)
            return "pre-opr-range";
    // x19 saved by ReleaseCmdClient points at the outer command
    // manager. Check the exact first lookups used by GenOprCmd and
    // OprTypeFactory::GetOpr before interpreting SDMA layer fields.
    uintptr_t manager, factory, type, buckets;
    if (vdi_field(self, 112, &manager, sizeof manager) ||
        vdi_field(manager, 128, &factory, sizeof factory))
        return "pre";
    if (!factory)
        return "pre-no-factory";
    if (vdi_field(factory, 16 + 16 * (op[0] & 255), &type, sizeof type))
        return "pre";
    if (!type)
        return "pre-no-type";
    if (vdi_field(type, 80, &buckets, sizeof buckets))
        return "pre";
    if (!buckets)
        return "pre-empty-type";
    if ((op[0] & 255) != 0)
        return "pre-other";
    unsigned fmt, compress, source, dm;
    if (vdi_field(layer, 8, &handle, sizeof handle) || vdi_field(layer, 84, &compress, 4) ||
        vdi_field(layer, 96, &fmt, 4) || vdi_field(layer, 664, &source, 4) ||
        vdi_field(layer, 868, &dm, 4))
        return "pre-sdma";
    // IsDim (0x1bd838) is a valid input to SetDmData without a buffer.
    unsigned char flags;
    uint32_t transform;
    uint64_t iova, layer_id;
    if (vdi_field(layer, 968, &flags, 1) || vdi_field(layer, 80, &transform, 4) ||
        vdi_field(layer, 800, &iova, sizeof iova) || vdi_field(layer, 32, &layer_id, sizeof layer_id))
        return "pre-sdma";
    unsigned dim = !handle && (flags & 72) && !transform;
    uint64_t target_id;
    uintptr_t target, target_handle;
    int client = -1, client_buffer = -1;
    if (!vdi_field(display, 0xf0, &target, sizeof target) &&
        !vdi_field(target, 32, &target_id, sizeof target_id) &&
        !vdi_field(target, 8, &target_handle, sizeof target_handle)) {
        client = layer_id == target_id;
        client_buffer = !!target_handle;
    }
    char msg[288];
    snprintf(msg, sizeof msg,
             "FL_CMD_SDMA index=%u n=%u first=%x last=%x handle=%u source=%u fmt=%u compress=%u dm=%u dim=%u transform=%u iova=%u layers=%u layer=%llu client=%d client_buffer=%d\n",
             (unsigned)((iter - pre[0]) / 16), n, op[0], op[n - 1], !!handle, source != UINT32_MAX, fmt,
             compress, dm, dim, transform, !!iova, (unsigned)((pre[1] - pre[0]) / 16),
             (unsigned long long)layer_id, client, client_buffer);
    zx_debug_write(msg, strlen(msg));
    if (!dim && !handle && source == UINT32_MAX) {
        if (client == 1)
            vdi_trace_work_input(display);
#ifdef FL_CORE_IMAGES
        extern void fl_display_cpu_recover(uint64_t layer, unsigned fmt, unsigned worker);
        extern unsigned fl_signal_reader(void);
        if (!iova && !transform && pre[1] - pre[0] == 16 && n == 2 && (op[1] & 255) == 8)
            fl_display_cpu_recover(layer_id, fmt, fl_signal_reader());
#endif
        return "pre-sdma-no-buffer";
    }
    return dim ? "pre-sdma-dim" : "pre-sdma";
}

// Called under the guest gate. Match the observed ARM64 VDI's caller PC
// and frame sizes before interpreting any local. A new binary, missing
// frame pointers or disabled HiLog can leave the stage unknown.
static const char *vdi_release_stage(uintptr_t sp, uintptr_t fp, uintptr_t end, uintptr_t netref,
                                     uintptr_t iter) {
    if (!sp || end <= sp)
        return "unknown";
    if (end - sp > (8UL << 20))
        end = sp + (8UL << 20);
    for (unsigned i = 0; i < 48; ++i) {
        uintptr_t next, pc;
        if (vdi_frame(sp, fp, end, &next, &pc))
            break;
        // ReleaseCmdClient saves FP/LR at SP+32 in an 80-byte frame.
        // DoGenNetworkCmd has FP=SP+48, giving a 96-byte step.
        if (next - fp == 96 && ((pc & 4095) == 0x1ac || (pc & 4095) == 0x018)) {
            uintptr_t off = 0, lo, hi;
            const char *mod = trace_module(pc, &off, &lo, &hi);
            if (mod && !strcmp(mod, "libdisplay_composer_vdi_impl.z.so")) {
                if (off == 0x143018)
                    return "request-client";
                if (off == 0x1431ac) {
                    // The three log sites store {module, format offset}
                    // at SP+8 or SP+16, relative to _hilog_ (VMA 0x31c).
                    // Only report exact matches, never raw guest words.
                    uintptr_t a, b;
                    if (watch_word_at(next - 40, &a, sp, end) || watch_word_at(next - 32, &b, sp, end))
                        break;
                    int pre = (a >> 32) == 0x14ba0;
                    int start = (b >> 32) == 0x254bd;
                    int post = (b >> 32) == 0x145bd;
                    if (pre + start + post != 1)
                        return "pipeline-unknown";
                    if (!pre)
                        return start ? "start-opr" : "post";
                    uintptr_t self;
                    if (watch_word_at(fp + 32, &self, sp, end))
                        return "pre";
                    uintptr_t display = vdi_online_display(sp, next, end, pc - off);
                    return vdi_pre_input(netref, iter, self, display);
                }
            }
        }
        fp = next;
    }
    return "unknown";
}

#ifdef FL_CORE_IMAGES
// Read-only, under the guest gate, on the submitter's synchronous ioctl.
// Accept only the exact ARM64 image used to resolve these structure offsets.
// Never log guest addresses, layer contents, handles or arbitrary strings.
static uintptr_t vdi_policy_base(uintptr_t sp, uintptr_t fp, uintptr_t end, uintptr_t lr) {
    static const uint8_t id[16] = {
        0xe1,0x45,0xf0,0xd8,0x03,0xcb,0xe2,0x75,0xb8,0x47,0x74,0xf2,0x31,0x04,0xca,0x36
    };
    for (unsigned i = 0; i < 20; i++) {
        uintptr_t off, lo, hi;
        lr &= 0xffffffffffffUL;
        const char *mod = lr ? trace_module(lr, &off, &lo, &hi) : NULL;
        if (mod && !strcmp(mod, "libdisplay_composer_vdi_impl.z.so") &&
            off >= 0x85bf4 && off < 0x1d99b0 && lr > off && !((lr - off) & 4095)) {
            uint8_t build[sizeof id];
            if (!vdi_field(lr - off, 0x30c, build, sizeof build) && !memcmp(id, build, sizeof id))
                return lr - off;
        }
        uintptr_t next;
        if (vdi_frame(sp, fp, end, &next, &lr))
            break;
        fp = next;
    }
    return 0;
}
static unsigned vdi_policy_sample(uintptr_t base, unsigned seq) {
    // DisplayMgr::GetDisplay(0) at 0xe46b4 walks hash bucket zero.
    uintptr_t buckets, before, node, entry[4], display = 0;
    if (!base || vdi_field(base, 0x213808+16, &buckets, 8) ||
        vdi_field(buckets, 0, &before, 8) || vdi_field(before, 0, &node, 8))
        return 1;
    for (unsigned i = 0; node && i < 8; i++) {
        if (vdi_field(node, 0, entry, sizeof entry))
            return 2;
        if (!entry[1] && !entry[2]) {
            display = entry[3];
            break;
        }
        node = entry[0];
    }
    // HdmDisplay::ValidateDisplay 0xea320, HdmDisplayImpl 0xf7770.
    uintptr_t impl, table, dmd, tree;
    if (vdi_field(display, 0, &table, 8) || table != base + 0x1dc310 ||
        vdi_field(display, 184, &impl, 8))
        return 3;
    if (vdi_field(impl, 0, &table, 8) || table != base + 0x1dc470 ||
        vdi_field(impl, 168, &dmd, 8) || vdi_field(dmd, 136, &tree, 8) || tree != display + 8)
        return 4;
    // DoDmd 0x111568 records rule IDs by policy. ResetPolicyDumpInfoList
    // clears the map at 0x1119d0 on the next validation.
    uintptr_t count;
    if (vdi_field(dmd, 160, &node, 8) || vdi_field(dmd, 168, &count, 8) || count > 16)
        return 5;
    vdi_trace_work_input(impl);
    // GetPlatformAllowPolicy (0xb571c) stores one mask byte per display.
    // ValidateDisplay (0xf7974) uses the low bit to select a frame slot.
    uint8_t mask;
    uint32_t product, slot, allowed, selected;
    uintptr_t frame;
    if (!vdi_field(base, 0x1ff540, &mask, 1) &&
        !vdi_field(impl, 1092, &product, 4) && product <= 255 &&
        !vdi_field(impl, 288, &slot, 4) &&
        !vdi_field(impl, 208 + 16*(slot & 1), &frame, 8) &&
        !vdi_field(frame, 216, &allowed, 4) &&
        !vdi_field(impl, 304, &selected, 4) && selected <= 8)
        LOG("FL_VDI_POLICY n=%u product=%x platform=%x frame=%x selected=%u\n",
            seq, product, (unsigned)mask, allowed, selected);
    for (unsigned i = 0; i < count; ++i) {
        uintptr_t row[6];
        if (vdi_field(node, 0, row, sizeof row) || row[1] != (uint32_t)row[2] ||
            row[1] > UINT32_MAX || row[3] > row[4] || row[4] > row[5] ||
            ((row[4]-row[3]) & 3) || row[4]-row[3] > 4096)
            return 6;
        unsigned n = (row[4]-row[3])/4;
        uint32_t rules[4] = {0};
        if (n && vdi_field(row[3], 0, rules, n > 4 ? sizeof rules : n*4))
            return 7;
        for (unsigned j = 0; j < 4; j++)
            if (rules[j] > 4096)
                return 8;
        LOG("FL_VDI_RULE n=%u policy=%u count=%u ids=%u,%u,%u,%u\n",
            seq, (unsigned)row[1], n, rules[0], rules[1], rules[2], rules[3]);
        node = row[0];
    }
    return node ? 9 : 0;
}
#endif
