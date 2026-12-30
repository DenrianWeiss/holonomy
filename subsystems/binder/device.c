// SPDX-License-Identifier: GPL-2.0-only
// ARM64 Binder for a disposable, single-tenant guest. Handle 0 routes to
// samgr. FD transfer is limited to DMA, ashmem and public immutable image files.
#include "device.h"
#include <stdatomic.h>
#include <errno.h>
#include "native.h"
#include "hub.h"
#include "guest.h"
#include <liblinux/fl_port.h>
#include <liblinux/terminal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zircon/syscalls.h>
#include <zircon/syscalls/port.h>
#include <threads.h>
#define TRACE(...)                                                                                 \
    do {                                                                                           \
        char line[168];                                                                            \
        snprintf(line, sizeof line, __VA_ARGS__);                                                  \
        zx_debug_write(line, strlen(line));                                                        \
    } while (0)
struct tx {
    uint64_t target, cookie;
    uint32_t code, flags, pid, uid;
    uint64_t size, offset_size, data, offsets;
};
#include "route.inc"
#include "sender.inc"
struct packet {
    struct tx tx;
    struct sender_tokens identity;
    uint64_t ticket;
    zx_time_t sent_at;
    zx_time_t app_dispatch_at; // request marker or reply dispatch timestamp, not routing state
    unsigned sender, callback, owner, install_seq;
    unsigned sender_generation; // Captured with the authenticated PID for delayed delivery.
    unsigned dispatch_tid; // diagnostic sender TID, never used for routing
    unsigned account_seq; // only a diagnostic ordinal, never used for routing
    struct route route;
    char domain[128];
    char body[240 * 1024];
};
_Static_assert(sizeof(struct packet) < 256 * 1024, "Binder wire packet too large");
#include "packet-cache.inc"
#include "arena.inc"
#define FL_BINDER_REMOTE_REFS 1
#include "objects.inc"
#include "install-trace.inc"
#include "el5-trace.h"
#include "hap-trace.inc"
#include "install-window.inc"
#include "rs-trace.inc"
#include "rs-sender.inc"
#include "player-trace.inc"
#include "settings-trace.inc"
static _Thread_local struct settings_sample settings_pending[ROUTE_DEPTH + 1];
static unsigned max_threads, registered, waiting, requested;
static _Thread_local unsigned looper, completions;
static int secctx;
static zx_handle_t manager, buffer;
static uintptr_t mapped;
static struct binder_arena arena;
static _Thread_local unsigned request_code, request_flags, return_flags;
static _Thread_local unsigned return_to, reply_id;
static _Thread_local zx_handle_t reply, reply_peer, reply_target;
static _Thread_local struct route ancestors;
struct suspended {
    unsigned request_code, return_to, reply_id, request_flags, return_flags;
    zx_handle_t reply, peer, target;
    struct route route;
};
static _Thread_local struct suspended previous[ROUTE_DEPTH];
static _Thread_local unsigned depth;
#ifdef FL_QOS_ROUTING
// last_sender outlives a reply and may change on a nested transaction.
// Only use the synchronous frame active on this particular guest thread.
static _Thread_local unsigned qos_caller_pid[ROUTE_DEPTH + 1];
unsigned binder_qos_caller(unsigned *owner) {
    *owner = 0;
    if (!reply_target || !return_to || !ancestors.count || ancestors.count > ROUTE_DEPTH)
        return 0;
    const struct hop *hop = &ancestors.hops[ancestors.count - 1];
    if (hop->endpoint != return_to)
        return 0;
    *owner = hop->pid; // generation-specific Binder owner, distinct after PID reuse
    return qos_caller_pid[depth];
}
#endif
#include "el5-trace.inc"
// Replies unwind on the same thread, with one record per callback depth.
static _Thread_local unsigned char request_desktop[ROUTE_DEPTH + 1];
static _Thread_local unsigned request_sa[ROUTE_DEPTH + 1];
static _Thread_local enum player_wire request_player[ROUTE_DEPTH + 1];
static _Thread_local unsigned codec_error_pending;
unsigned binder_take_codec_error(void) {
    unsigned n = codec_error_pending;
    codec_error_pending = 0;
    return n;
}
static _Thread_local unsigned player_reset_pending;
unsigned binder_take_player_reset(void) {
    unsigned reset = player_reset_pending;
    player_reset_pending = 0;
    return reset;
}
static _Thread_local unsigned mod_sid[ROUTE_DEPTH + 1];
static _Thread_local unsigned query_sid[ROUTE_DEPTH + 1];
static _Thread_local unsigned char request_user[ROUTE_DEPTH + 1];

// Observe only the return code for the exact CreateNewUser interface or a
// context-manager registration. An uncommitted ioctl is not a delivery.
static void report_receipt(const struct received *r, int copyout) {
    int rc = copyout ? copyout : r->delivery;
    if (r->sa && r->valid_result)
        TRACE("FL_SA_RESULT pid=%u from=%u id=%u status=%d delivery=%d\n",
              r->client_pid, r->server_pid, r->sa, r->status, rc);
    if (r->create_user)
        TRACE("FL_CREATE_USER_RESULT pid=%u from=%u valid=%u status=%d delivery=%d\n",
              r->client_pid, r->server_pid, r->valid_result, r->status, rc);
}
// Match the RS wire shape at both ends. At dispatch, also require the
// receiver's actual domain. The sender only knows the endpoint.
static void rs_commit_trace(const struct packet *p, unsigned pid, int sending, const char *phase, int rc, unsigned reason) {
    if (!p->tx.target || (!sending && !rs_render_target(guest_domain())))
        return;
    unsigned app = sending ? 0 :
        !strncmp(p->domain, "u:r:hishell_hap:s0", sizeof p->domain) ? 2 :
        !strncmp(p->domain, "u:r:hoskey_hap:s0", sizeof p->domain) ? 3 : 0;
    // RSClientToRenderConnectionProxy::RegisterBufferAvailableListener (ROM 0x90fe38).
    if (!sending && p->tx.code == 18 && !(p->tx.flags & 8) && p->tx.offset_size == 8 &&
        p->tx.size <= sizeof p->body && payload(&p->tx) <= sizeof p->body) {
        uint64_t offset;
        memcpy(&offset, p->body + ((p->tx.size + 7) & ~7UL), 8);
        unsigned render = 0;
        uint64_t id = rs_listener_shape(p->body, p->tx.size, offset, &render);
        static _Atomic unsigned listeners;
        if (id && atomic_fetch_add_explicit(&listeners, 1, memory_order_relaxed) < 512)
            TRACE("FL_RS_LISTENER_SHAPE pid=%u from=%u code=%u node=%llu render=%u rc=%d ms=%ld\n",
                  pid, p->tx.pid, p->tx.code, (unsigned long long)id, render, rc,
                  (long)(zx_clock_get_monotonic() / 1000000));
    }
    const char *wire = rs_commit_request(p->tx.code, p->tx.flags, p->body, p->tx.size);
    if (!wire) {
        // Keep unknown code-zero traffic separate from verified transactions.
        // Do not expose parcel words, handles or a guessed interface.
        if (p->tx.code || (sending && !rc))
            return;
        static _Atomic unsigned unknown[2];
        unsigned seen = atomic_fetch_add_explicit(&unknown[!!sending], 1, memory_order_relaxed) + 1;
        if (rs_trace_sample(seen))
            TRACE("FL_BINDER_ZERO phase=%s pid=%u from=%u bytes=%lu flags=%x obj=%lu rc=%d n=%u\n",
                  phase, pid, sending ? pid : p->tx.pid, p->tx.size, p->tx.flags,
                  p->tx.offset_size / 8, rc, seen);
        return;
    }
    unsigned scene = sending ? !strcmp(guest_domain(), "u:r:sceneboard_hap:s0") :
                               !strncmp(p->domain, "u:r:sceneboard_hap:s0", sizeof p->domain);
    static _Atomic unsigned samples[2][2][2];
    unsigned n = atomic_fetch_add_explicit(&samples[!!sending][scene][rc != 0],
                                           1, memory_order_relaxed) + 1;
    if (rs_trace_sample(n))
        TRACE("FL_RS_TX phase=%s pid=%u from=%u scene=%u bytes=%lu obj=%lu rc=%d why=%x n=%u ms=%ld wire=%s\n",
              phase, pid, sending ? pid : p->tx.pid, scene, p->tx.size,
              p->tx.offset_size / 8, rc, reason, n,
              (long)(zx_clock_get_monotonic() / 1000000), wire);
    // Decode only the display domains and successful receipt of inline wire
    // commands. Report selected IDs and types without exporting parcel data.
    if (sending || rc || strcmp(wire, "inline") ||
        (!scene && !app && strncmp(p->domain, "u:r:hwstartupguide_hap:s0", sizeof p->domain)))
        return;
    if (scene && n <= 16384)
        TRACE("FL_SCENE_TX us=%ld bytes=%lu\n", (long)(zx_clock_get_monotonic() / 1000), p->tx.size);
    unsigned group = app ? app : scene;
    static _Atomic unsigned guide_inline[4];
    unsigned scan = scene ? n : atomic_fetch_add_explicit(&guide_inline[group], 1, memory_order_relaxed) + 1;
    if (!scene && scan > 128 && !rs_trace_sample(scan))
        return;
    const struct rs_command_scan commands = rs_scan_inline_commands(p->body, p->tx.size);
    if (scan <= 128 || rs_trace_sample(scan))
        TRACE("FL_RS_CMD_SCAN pid=%u from=%u n=%u scan=%u checked=%u count=%u hits=%u stop=%u type=%u sub=%u first=%u/%u modifier=%u property_type=%u\n",
              pid, p->tx.pid, n, scan, commands.checked, commands.count, commands.hits,
              commands.stop_stage, commands.stop_type, commands.stop_sub, commands.first_type, commands.first_sub,
              commands.stop_modifier, commands.stop_property);
    if (app && scan <= 128 && (commands.geometries || commands.ranges || commands.count > 100)) {
        TRACE("FL_RS_LAYOUT from=%u scan=%u checked=%u count=%u offset=%u bytes=%lu vectors=%u ranges=%u ms=%ld\n",
              p->tx.pid, scan, commands.checked, commands.count, commands.consumed, p->tx.size,
              commands.vector_updates, commands.ranges, (long)(zx_clock_get_monotonic() / 1000000));
        for (unsigned i = 0; i < commands.geometries; ++i) {
            const struct rs_geometry *g = &commands.geometry[i];
            TRACE("FL_RS_SIZE from=%u scan=%u index=%u node=%llu kind=%u key=%u property=%llu w=%x h=%x\n",
                  p->tx.pid, scan, g->index, (unsigned long long)g->node, g->kind, g->key,
                  (unsigned long long)g->property, g->width, g->height);
        }
    }
    static const char *const actions[] = {
        "destroy", "add-child", "remove-child", "remove-tree",
        "recording", "canvas-reset", "animation-finish", "animation-cancel",
        "surface-create", "buffer-notify", "clear-children",
        "root-create", "root-attach", "ui-lifecycle", "node-name", "background", "root-enable",
    };
    static _Atomic unsigned observed[4][RS_COMMAND_ACTIONS];
    for (unsigned i = 0; i < commands.hits; ++i) {
        const struct rs_command_hit *hit = &commands.hit[i];
        unsigned seen = atomic_fetch_add_explicit(&observed[group][hit->action], 1,
                                                  memory_order_relaxed) + 1;
        static _Atomic uint64_t recorded[4][64];
        int new_recording = 0;
        if (hit->action == RS_COMMAND_RECORDING) {
            for (unsigned j = 0; j < 64; ++j) {
                uint64_t previous = 0;
                if (atomic_compare_exchange_strong_explicit(&recorded[group][j], &previous,
                        hit->node, memory_order_relaxed, memory_order_relaxed)) {
                    new_recording = 1;
                    break;
                }
                if (previous == hit->node)
                    break;
            }
        }
        if ((app && hit->action != RS_COMMAND_RECORDING && scan <= 128) || new_recording || (rs_lifecycle_action(hit->action) && rs_lifecycle_once(hit->action, hit->node)) || (seen <= 96 && hit->action != RS_COMMAND_RECORDING) || rs_trace_sample(seen)) {
            TRACE("FL_RS_CMD pid=%u from=%u n=%u index=%u op=%s node=%llu detail=%llu ms=%ld type=%u sub=%u\n",
                  pid, p->tx.pid, n, hit->index, actions[hit->action],
                  (unsigned long long)hit->node, (unsigned long long)hit->detail,
                  (long)(zx_clock_get_monotonic() / 1000000), hit->type, hit->subtype);
            if (hit->draw.width)
                TRACE("FL_RS_RECORDING pid=%u from=%u n=%u index=%u node=%llu size=%ux%u ops=%u black=%u transparent=%u other_clear=%u ops0=%u ops1=%u ops2=%u\n",
                      pid, p->tx.pid, n, hit->index, (unsigned long long)hit->node, hit->draw.width,
                      hit->draw.height, hit->draw.ops, hit->draw.opaque_black,
                      hit->draw.transparent_black, hit->draw.other,
                      hit->draw.op0, hit->draw.op1, hit->draw.op2);
        }
    }
}
// Record the player handshake without logging URIs, parcel bodies or handles.
static void player_trace(const struct packet *p, const struct received *r, unsigned pid,
                         unsigned code, unsigned reply_side, int delivery) {
    const char *local = guest_domain();
    int service = !strcmp(local, "u:r:media_service:s0");
    int guide = !strcmp(local, "u:r:hwstartupguide_hap:s0");
    int codec = !strcmp(local, "u:r:av_codec_service:s0");
    if ((codec && reply_side && request_player[depth] == VIDEO_PRODUCER) ||
        (!reply_side && !strncmp(p->domain, "u:r:av_codec_service:s0", sizeof p->domain) &&
         player_wire_type(p->body, p->tx.size) == VIDEO_PRODUCER)) {
        static atomic_uint samples;
        unsigned n = atomic_fetch_add_explicit(&samples, 1, memory_order_relaxed) + 1;
        int32_t value = 0;
        int scalar = reply_side && !delivery && !(p->tx.flags & 8u) &&
                     p->tx.size == sizeof value && !p->tx.offset_size;
        if (scalar)
            memcpy(&value, p->body, sizeof value);
        if (n <= 128 || !(n & (n - 1)))
            TRACE("FL_VIDEO_BUFFER pid=%u from=%u ms=%ld code=%x reply=%u bytes=%lu objects=%lu fds=%u rc=%d scalar=%d value=%d\n",
                  pid, p->tx.pid, (long)(zx_clock_get_monotonic() / 1000000), code, reply_side,
                  p->tx.size, p->tx.offset_size / 8, r->installed, delivery, scalar, value);
        return;
    }
    if ((codec && !strncmp(p->domain, "u:r:media_service:s0", sizeof p->domain)) ||
        (service && !strncmp(p->domain, "u:r:av_codec_service:s0", sizeof p->domain))) {
        static _Atomic unsigned calls[2][2];
        unsigned n = atomic_fetch_add_explicit(&calls[!!reply_side][codec], 1, memory_order_relaxed) + 1;
        enum player_wire wire = reply_side ? request_player[depth] : player_wire_type(p->body, p->tx.size);
        int32_t value = 0;
        // Single integer replies may also be getters. Do not label them as errors.
        int scalar = reply_side && wire >= CODEC_MANAGER && !delivery && !(p->tx.flags & 8u) &&
                     p->tx.size == sizeof value && !p->tx.offset_size;
        if (scalar)
            memcpy(&value, p->body, sizeof value);
        if (n <= 128 || !(n & (n - 1)))
            TRACE("FL_CODEC_IPC pid=%u from=%u ms=%ld code=%x reply=%u wire=%u bytes=%lu objects=%lu fds=%u rc=%d scalar=%d value=%d\n",
                  pid, p->tx.pid, (long)(zx_clock_get_monotonic() / 1000000), code, reply_side,
                  (unsigned)wire, p->tx.size, p->tx.offset_size / 8, r->installed, delivery, scalar, value);
        return;
    }
    if (!service && !guide)
        return;
    const char *other = service ? "u:r:hwstartupguide_hap:s0" : "u:r:media_service:s0";
    if (strncmp(p->domain, other, sizeof p->domain))
        return;
    static _Atomic unsigned counts[2][2];
    unsigned n = atomic_fetch_add_explicit(&counts[!!reply_side][delivery != 0], 1,
                                           memory_order_relaxed) + 1;
    if (n <= 128 || !(n & (n - 1))) {
        enum player_wire wire = reply_side ? request_player[depth] : player_wire_type(p->body, p->tx.size);
        int32_t status = 0;
        int valid = player_wire_status(wire, code, p->tx.flags, p->body, p->tx.size,
                                       p->tx.offset_size, delivery || !reply_side || !guide, &status);
        int32_t event, extra;
        if (guide && !reply_side && !delivery && !(p->tx.flags & 8u) &&
            player_listener_event(code, p->body, p->tx.size, p->tx.offset_size, &event, &extra))
            TRACE("FL_PLAYER_EVENT pid=%u from=%u ms=%ld code=%u value=%d extra=%d\n",
                  pid, p->tx.pid, (long)(zx_clock_get_monotonic() / 1000000), code, event, extra);
        TRACE("FL_PLAYER_IPC pid=%u from=%u code=%x reply=%u bytes=%lu objects=%lu fds=%u rc=%d n=%u ms=%ld wire=%u valid=%d status=%d\n",
              pid, p->tx.pid, code, reply_side, p->tx.size, p->tx.offset_size / 8, r->installed,
              delivery, n, (long)(zx_clock_get_monotonic() / 1000000), (unsigned)wire, valid, status);
    }
}

static _Thread_local unsigned char request_ams[ROUTE_DEPTH + 1];

static void desktop_callback_trace(const struct packet *p, unsigned pid, int sending, int rc) {
    static unsigned samples;
    int result;
    if (samples >= 64 || !desktop_user_done(p->tx.code, p->body, p->tx.size, p->tx.offset_size,
                                            p->tx.flags, &result))
        return;
    ++samples;
    TRACE("FL_AMS_USER_DONE phase=%s pid=%u tid=%u oneway=%u rc=%d status=%d ms=%llu\n",
          sending ? "send" : "dispatch", pid, fl_signal_reader(), p->tx.flags & 1u, rc, result,
          (unsigned long long)(zx_clock_get_monotonic() / 1000000));
}

// Set under the Binder guest gate after AppScheduler launch is delivered.
static int app_launched;
static void desktop_ams_call(const struct packet *p, int delivered, unsigned pid, unsigned queued) {
    if (!p->tx.code && !strcmp(guest_domain(), "u:r:accountmgr:s0") &&
        !strncmp(p->domain, "u:r:foundation:s0", sizeof p->domain))
        desktop_callback_trace(p, pid, 0, delivered);
    // libapp_manager: AttachApplication 0xce844, ScheduleLaunchApplication
    // 0xf8c14, ScheduleAbilityStage 0xf90d4 and ScheduleLaunchAbility 0xf948c.
    static const char appmgr[] = "ohos.appexecfwk.AppMgr";
    static const char dispatch[] = "ohos.appexecfwk.AppScheduler";
    static unsigned app_samples;
    unsigned code = p->tx.code;
    // ApplicationTerminated 0xcfde4 and ScheduleTerminateApplication 0xf8030.
    int app_report = !code || code == 3;
    if (app_samples < 384 && !(p->tx.flags & 8) &&
        ((app_report && !strcmp(guest_domain(), "u:r:foundation:s0") &&
          desktop_interface(p->body, p->tx.size, appmgr, sizeof appmgr)) ||
         ((code == 2 || code == 5 || code == 7 || code == 11) &&
          !strncmp(p->domain, "u:r:foundation:s0", sizeof p->domain) &&
          desktop_interface(p->body, p->tx.size, dispatch, sizeof dispatch)))) {
        if (code == 7 && !delivered)
            app_launched = 1;
        ++app_samples;
        TRACE("FL_APP_DISPATCH pid=%u code=%u delivery=%d sent_ms=%llu ms=%llu tid=%u sender_tid=%u sender_pid=%u async=%u node=%u queued=%u\n",
              app_report ? p->tx.pid : pid, code, delivered, (unsigned long long)(p->sent_at / 1000000),
              (unsigned long long)(zx_clock_get_monotonic() / 1000000), fl_signal_reader(),
              p->dispatch_tid, p->tx.pid, p->tx.flags & 1, (unsigned)p->tx.target & 65535, queued);
    }
    // AppScheduler::ScheduleCleanAbility (0xf9668) and AppMgr::AbilityCleaned
    // (0xcff58). AppMgr 5 is distinct from AppScheduler 5, launch ability.
    static unsigned clean_samples;
    if (clean_samples < 256 && !(p->tx.flags & 8) &&
        ((code == 5 && !strcmp(guest_domain(), "u:r:foundation:s0") &&
          desktop_interface(p->body, p->tx.size, appmgr, sizeof appmgr)) ||
         (code == 6 && !strncmp(p->domain, "u:r:foundation:s0", sizeof p->domain) &&
          desktop_interface(p->body, p->tx.size, dispatch, sizeof dispatch)))) {
        ++clean_samples;
        TRACE("FL_ABILITY_CLEAN pid=%u code=%u delivery=%d sent_ms=%llu ms=%llu\n",
              code == 5 ? p->tx.pid : pid, code, delivered, (unsigned long long)(p->sent_at / 1000000),
              (unsigned long long)(zx_clock_get_monotonic() / 1000000));
    }
    static const char connection[] = "ohos.abilityshell.DistributedConnection";
    static unsigned callbacks;
    if ((p->tx.code == 1 || p->tx.code == 2) && !(p->tx.flags & 8) &&
        !strncmp(p->domain, "u:r:foundation:s0", sizeof p->domain) &&
        desktop_interface(p->body, p->tx.size, connection, sizeof connection) && callbacks++ < 256)
        TRACE("FL_ABILITY_CALLBACK pid=%u from=%u code=%u delivery=%d sent_ms=%llu ms=%llu tid=%u node=%u\n",
              pid, p->tx.pid, p->tx.code, delivered, (unsigned long long)(p->sent_at / 1000000),
              (unsigned long long)(zx_clock_get_monotonic() / 1000000), fl_signal_reader(),
              delivered ? 0u : (unsigned)p->tx.target & 65535u);
    static const char scheduler[] = "ohos.aafwk.AbilityScheduler";
    static unsigned scheduled;
    // 0x3eb72c dispatches ScheduleAbilityTransaction (code 0).
    if ((!p->tx.code || p->tx.code == 2 || p->tx.code == 3) && !(p->tx.flags & 8) &&
        !strncmp(p->domain, "u:r:foundation:s0", sizeof p->domain) &&
        desktop_interface(p->body, p->tx.size, scheduler, sizeof scheduler) && scheduled++ < 512)
        TRACE("FL_ABILITY_SCHEDULE pid=%u from=%u code=%u delivery=%d sent_ms=%llu ms=%llu\n",
              pid, p->tx.pid, p->tx.code, delivered, (unsigned long long)(p->sent_at / 1000000),
              (unsigned long long)(zx_clock_get_monotonic() / 1000000));
    // HiShell teardown can precede CleanAbility. Sample lifecycle codes
    // only; do not log Want, PacMap, object identifiers or user data.
    static const char ams[] = "ohos.aafwk.AbilityManager";
    static unsigned shell_calls, frame_calls;
    int shell = !strncmp(p->domain, "u:r:hishell_hap:s0", sizeof p->domain);
    if (!(p->tx.flags & 8) && ((shell && shell_calls < 128) || (code == 2506 && frame_calls < 128)) &&
        p->tx.size <= sizeof p->body && desktop_interface(p->body, p->tx.size, ams, sizeof ams)) {
        if (shell)
            ++shell_calls;
        else
            ++frame_calls;
        int state = -1;
        if (code == 3 && p->tx.offset_size == 8 && payload(&p->tx) <= sizeof p->body) {
            uint64_t off;
            memcpy(&off, p->body + ((p->tx.size + 7) & ~7UL), 8);
            if (off == ((12 + 2 * sizeof ams + 3) & ~3UL) &&
                off + sizeof(struct flat) + sizeof state <= p->tx.size)
                memcpy(&state, p->body + off + sizeof(struct flat), sizeof state);
            if ((unsigned)state > 12)
                state = -1;
        }
        TRACE("FL_SHELL_AMS pid=%u tid=%u code=%u state=%d rc=%d sent_ms=%llu ms=%llu\n",
              p->tx.pid, p->dispatch_tid, code, state, delivered, (unsigned long long)(p->sent_at/1000000),
              (unsigned long long)(zx_clock_get_monotonic()/1000000));
    }
    int api = desktop_ams_request(p->tx.code, p->body, p->tx.size, p->tx.flags);
    if (!api ||
        strcmp(guest_domain(), "u:r:foundation:s0"))
        return;
    static unsigned requests;
    if (requests++ < 1024)
        TRACE("FL_AMS_CALL pid=%u from=%u code=%u delivery=%d oneway=%u tid=%u ms=%llu api=%d sent_ms=%llu node=%u\n",
              pid, p->tx.pid, p->tx.code, delivered, p->tx.flags & 1u, fl_signal_reader(),
              (unsigned long long)(zx_clock_get_monotonic() / 1000000), api, (unsigned long long)(p->sent_at / 1000000),
              !delivered && api == 2 && !strncmp(p->domain, "u:r:sceneboard_hap:s0", sizeof p->domain)
                ? desktop_connection_node(p->body, sizeof p->body, p->tx.size, p->tx.offset_size, p->owner)
                : 0);
}

static _Thread_local unsigned install_replies;
static _Thread_local zx_time_t install_started[ROUTE_DEPTH + 1];
unsigned binder_install_replies(void) { return install_replies; }
// Only the receiving thread owns this route. Follow nested callbacks
// without attributing another worker's waits to the same installation.
unsigned binder_install_sequence(void) {
    for (unsigned i = 0; i < 4; ++i) {
        unsigned route = install_windows[i].route;
        if (!route)
            continue;
        if (return_to == route)
            return install_windows[i].sequence;
        for (unsigned j = 0; j < depth; ++j)
            if (previous[j].return_to == route)
                return install_windows[i].sequence;
    }
    return 0;
}
// One slot per incoming synchronous call. A callback can temporarily
// suspend a service thread without replacing its caller's diagnostic ID.
// Callbacks can suspend a client transaction. Keep server and client
// clocks separate, indexed by the same nesting level as the reply socket.
static _Thread_local zx_time_t app_client[ROUTE_DEPTH + 1], app_service[ROUTE_DEPTH + 1];
static _Thread_local unsigned account_spans[ROUTE_DEPTH + 1];
static void account_span(const char *event, unsigned seq, unsigned pid, unsigned code, int rc) {
    if (seq && (seq <= 256 || !(seq & (seq - 1)) || rc))
        TRACE("FL_ACCOUNT_RPC phase=%s seq=%u pid=%u tid=%u code=%x rc=%d ms=%llu\n",
              event, seq, pid, fl_signal_reader(), code, rc,
              (unsigned long long)(zx_clock_get_monotonic() / 1000000));
}
static _Thread_local unsigned install_service[ROUTE_DEPTH + 1], service_seq[ROUTE_DEPTH + 1];
static _Thread_local unsigned client_seq[ROUTE_DEPTH + 1];
static _Thread_local zx_time_t client_ready[ROUTE_DEPTH + 1], client_locked[ROUTE_DEPTH + 1];
#ifdef FL_CORE_IMAGES
static void display_cpu_end(unsigned worker, unsigned depth, int sent);
#endif
static void finish_request(int sent) {
#ifdef FL_CORE_IMAGES
    if (reply_target)
        display_cpu_end(fl_signal_reader(), depth, sent);
#endif
    if (install_service[depth]) {
        TRACE("FL_INSTALL_SERVICE phase=finish tid=%u code=%x sent=%d ms=%llu seq=%u\n",
              fl_signal_reader(), install_service[depth], sent,
              (unsigned long long)(zx_clock_get_monotonic() / 1000000), service_seq[depth]);
        install_service[depth] = 0;
    }
    app_service[depth] = 0;
    account_spans[depth] = 0;
    if (reply_target)
        zx_handle_close(reply_target);
    reply_target = 0;
#ifdef FL_QOS_ROUTING
    qos_caller_pid[depth] = 0;
#endif
    el5_spans[depth] = (struct el5_span){0};
    install_end(return_to, sent);
    if (!depth) {
        return_to = return_flags = 0;
        ancestors = (struct route){0};
        return;
    }
    struct suspended *s = &previous[--depth];
    request_code = s->request_code;
    request_flags = s->request_flags;
    return_flags = s->return_flags;
    return_to = s->return_to;
    reply_id = s->reply_id;
    reply = s->reply;
    reply_peer = s->peer;
    reply_target = s->target;
    ancestors = s->route;
}
static int read_guest(void *dest, uintptr_t address, size_t n) {
    return n && __arch_copy_from_user(dest, (void *)address, n);
}
#include "death.inc"
static void retire_watch(unsigned id) {
    for (unsigned i = 0; i < watch_limit; ++i) {
        struct watch *w = &watches[i];
        if (w->handle != id || w->clearing || w->state == WATCH_CLEAR)
            continue;
        if (w->peer)
            zx_handle_close(w->peer);
        *w = (struct watch){0};
    }
}
#include "target.inc"
#include "reply-queue.inc"
static int consume_failure(uint64_t *io, unsigned command) {
    close_reply_pair(&reply, &reply_peer);
    int rc = transaction_result(io, command, 0);
    return rc ? rc : 1;
}
static void consider_drop(unsigned);
#include "refs.inc"
#include "async-work.inc"
#include "buffer-release.inc"
// Takes ownership of v after the VMAR replacement commits. A zero handle
// revokes the receive arena. Do not perform a fallible duplicate after mmap.
void binder_mapping(zx_handle_t v, uintptr_t address, size_t size) {
    if (buffer)
        zx_handle_close(buffer);
    buffer = 0;
    mapped = 0;
    for (unsigned i = 0; i < arena.limit; ++i)
        release_arena_unit(i);
    arena_init(&arena, 0);
    if (v) {
        // Shared by current and future waiters, including across remaps.
        if (!async_event)
            (void)zx_event_create(0, &async_event);
        buffer = v;
        mapped = address;
        arena_init(&arena, size);
    }
}
#include "dequeue.inc"
#include "export-lifetime.inc"
#include "wait-select.inc"
static int display_host(const char *domain) {
    return !strcmp(domain, "u:r:allocator_host:s0") ||
           !strcmp(domain, "u:r:composer_host:s0");
}
#ifdef FL_CORE_IMAGES
#include "ashmem.h"
#include "../dma-buf/dma.h"
#include "display-smq.inc"
#include "../display/ramfb.h"
#include "../display/smq-scanout.h"
#include "plane-cache.inc"
// Track the initial RenderService submission on its own thread. The first
// setter can fail locally before any DoCmdRequest reaches the Binder driver.
static unsigned display_owner, display_samples;
static _Thread_local unsigned display_code, display_window;
unsigned binder_display_sample(int ioctl_call) {
    if (ioctl_call && display_code) {
        unsigned code = display_code;
        display_code = 0;
        return code;
    }
    if (!display_window)
        return 0;
    --display_window;
    return 0x100;
}
// Runs under the Binder gate before returning a received transaction to
// userspace. Keep only the newest render-service/composer pair per process.
// A bounded read-only duplicate survives the parcel fd close. It is replaced
// on reinitialization and never exported, mapped or used for guest dispatch.
static void display_queue_trace(struct packet *p, const struct received *r, unsigned code,
                                unsigned reply_side, int delivery) {
    static zx_handle_t queue;
    static size_t bytes;
    static unsigned peer, peer_owner, samples, last_write, have_write;
    if (delivery || (code != 0x34 && code != 0x35) ||
        strcmp(guest_domain(), reply_side ? "u:r:render_service:s0" : "u:r:composer_host:s0") ||
        strncmp(p->domain, reply_side ? "u:r:composer_host:s0" : "u:r:render_service:s0", sizeof p->domain))
        return;
    if (code == 0x34) {
        display_cpu_clear();
        plane_reset();
        if (queue)
            zx_handle_close(queue);
        queue = 0;
        peer = p->tx.pid;
        peer_owner = p->owner;
        if (reply_side)
            display_owner = p->owner;
        samples = 0;
        struct ashmem *a = r->installed == 1 ? ashmem_by_fd(r->fds[0]) : NULL;
        bytes = 0;
        have_write = 0;
        if (a && p->tx.offset_size == 8) {
            uint64_t off;
            memcpy(&off, p->body + ((p->tx.size + 7) & ~7UL), sizeof off);
            bytes = display_ring_bytes(p->body, p->tx.size, off, a->size);
        }
        if (bytes &&
            zx_handle_duplicate(a->vmo, ZX_RIGHT_READ, &queue))
            queue = 0;
        TRACE("FL_SMQ_INIT reply=%u peer=%u size=%zu available=%u ring=%zu\n",
              reply_side, peer, a ? (size_t)a->size : 0, !!queue, bytes);
        return;
    }
    if (peer != p->tx.pid || peer_owner != p->owner) {
        display_cpu_clear();
        plane_reset();
        return;
    }
    ++samples;
    unsigned trace = samples <= 128 || !(samples & (samples-1));
    struct display_batch b = {0};
    int parcel = 0;
    int valid = reply_side && p->tx.size >= 4;
    if (valid)
        memcpy(&parcel, p->body, 4);
    // A negative transport result carries no trustworthy SMQ reply. The
    // queue may still contain a serialized result that the caller discards.
    int rc = reply_side && (!valid || parcel < 0) ? -7 :
             queue ? display_batch(queue, bytes, reply_side, &b) : -6;
    if (!rc) {
        unsigned gap = have_write && last_write != b.read_pos;
        if (gap || (!reply_side && (b.mask & 0xe2)))
            trace = 1;
        if (trace)
            TRACE("FL_SMQ_CURSOR reply=%u n=%u read=%u write=%u gap=%u unknown=%u\n",
                  reply_side, samples, b.read_pos, b.write_pos, gap, b.unknown);
        last_write = b.write_pos;
        have_write = 1;
    } else {
        have_write = 0;
    }
    if (!reply_side && !rc) plane_stage(&b,r);
    if (!reply_side && !(p->tx.flags & 1))
        display_cpu_stage(&b, r, fl_signal_reader(), depth + !!p->callback);
    for (unsigned j = 0; !rc && (trace || samples <= 4096) && j < b.choices; ++j)
        TRACE("FL_SMQ_CHOICE reply=%u n=%u layer=%u type=%u\n",
              reply_side, samples, b.choice[j].layer, b.choice[j].type);
    if (!trace)
        return;
    TRACE("FL_SMQ reply=%u n=%u rc=%d words=%u sections=%u first=%u last=%u mask=%x parcel_valid=%d parcel=%d fds=%u\n",
          reply_side, samples, rc, b.words, b.count, b.first, b.last, b.mask, valid, parcel, r->installed);
    if (!rc && b.mode_valid)
        TRACE("FL_SMQ_MODE n=%u display=%u commit_path=%u force=%u\n",
              samples, b.display, !!(b.attempt || b.force), b.force);
    if (!rc && b.validated)
        TRACE("FL_SMQ_FIELDS n=%u display=%u flush=%u changed=%u\n",
              samples, b.display, b.flush, b.changed);
    if (!rc && b.inputs) {
        const struct display_input *h = &b.input;
        unsigned matches = 0;
        for (unsigned i = 0; i < r->installed; ++i) {
            struct fl_dma *d = dma_by_fd(r->fds[i]);
            if (d && (d->flags & 3) != 1 && h->size && d->size >= h->size)
                ++matches;
        }
        TRACE("FL_SMQ_INPUT n=%u count=%u tag=%u valid=%u cached=%u refs=%u ints=%u fence=%u dma=%u iova=%u\n",
              samples, b.inputs, h->tag, h->valid, h->cached, h->fds, h->ints, h->fence, matches, h->address);
        if (h->valid)
            TRACE("FL_SMQ_LAYER n=%u display=%u layer=%u sequence=%u\n",
                  samples, h->display, h->layer, h->sequence);
        if (h->valid && !h->cached)
            TRACE("FL_SMQ_LAYOUT n=%u w=%u h=%u stride=%u size=%u fmt=%u usage=%x:%x\n",
                  samples, h->width, h->height, h->stride, h->size, h->format, h->usage_hi, h->usage);
    }
    if (!rc && b.has_commit)
        TRACE("FL_SMQ_COMMIT n=%u rc=%d fence_ref=%d bytes=%u\n",
              samples, b.commit, b.fence, b.section_bytes);
}
#else
#define display_queue_trace(...) ((void)0)
#endif
static long deliver(struct packet *p, unsigned cmd, uint64_t *io, struct received *r) {
    if (!buffer || io[3] < 68)
        return -22;
    struct tx tx = p->tx;
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    unsigned owner = fl_session_binder_owner();
    // Commercial RS validates command node owners against GetCallingPid,
    // not the separate GetCallingRealPid. Keep Linux semantics everywhere
    // else. The PID comes from stamp_sender, never from the RS parcel.
    int retain = 0;
    if (cmd == 0x80407202U && (tx.flags & 1) && tx.target && rs_pid_code(tx.code) &&
        tx.size <= sizeof p->body && payload(&tx) <= sizeof p->body && rs_render_target(guest_domain())) {
        uint64_t offset = 0;
        if (tx.code == 37 && tx.offset_size == 8)
            memcpy(&offset, p->body + ((tx.size + 7) & ~7UL), 8);
        retain = rs_pid_request(tx.code, tx.flags, p->body, tx.size, tx.offset_size, offset) &&
                 live_async_sender(owner, tx.pid, p->sender_generation);
    }
    prepare_sender(&r->sender, &tx, p->identity, cmd, retain);
    struct fd_list list __attribute__((cleanup(release_fd_list))) = {0};
    int rc = translate(p, owner, 0, &list, &r->lease);
    if (rc)
        return rc;
    int accepts = cmd == 0x80407203 && (request_flags & 0x10);
    int with_context = secctx;
    if (cmd == 0x80407202 && tx.target) {
        if ((tx.target >> 16) != owner || !(tx.target & 65535) || (tx.target & 65535) > local_count)
            return -22;
        struct flat node = exports[tx.target & 65535].object;
        accepts = node.flags & 0x100;
        with_context = !!(node.flags & 0x1000);
        tx.target = node.object;
        tx.cookie = node.cookie;
    }
    size_t bytes_needed = payload(&tx);
    if (with_context && cmd == 0x80407202)
        bytes_needed += sizeof p->domain;
    if (bytes_needed > 8192) {
        static unsigned samples;
        if (samples++ < 6)
            TRACE("FL_BINDER_LARGE receiver=%u from=%u bytes=%zu\n", pid, p->tx.pid, bytes_needed);
    }
    size_t offset = arena_find(&arena, bytes_needed);
    if (offset == SIZE_MAX) {
        static unsigned failures;
        if (++failures <= 8)
            TRACE("FL_BINDER_FULL pid=%u bytes=%zu live=%u capacity=%u\n",
                  pid, bytes_needed, arena.live, arena.limit * BINDER_UNIT);
        return -12;
    }
    if (list.count && !accepts)
        return -1;
    rc = install_fds(p, &list, r);
    if (rc) {
        static unsigned failures;
        unsigned n = ++failures;
        if (!(n & (n - 1)))
            TRACE("FL_BINDER_FD_IMPORT pid=%u from=%u code=%x rc=%d samples=%u\n",
                  pid, p->tx.pid, p->tx.code, rc, n);
        return rc;
    }
    if (zx_vmo_write(buffer, p->body, offset, payload(&tx)))
        return -5;
    tx.data = mapped + offset;
    tx.offsets = tx.data + ((tx.size + 7) & ~7UL);
    unsigned char bytes[76];
    unsigned length = 68;
    if (with_context && cmd == 0x80407202) {
        size_t off = payload(&tx);
        if (io[3] < 76)
            return -28;
        uintptr_t label = tx.data + off;
        if (zx_vmo_write(buffer, p->domain, offset + off, sizeof p->domain))
            return -5;
        cmd = 0x80487202;
        memcpy(bytes + 68, &label, 8);
        length = 76;
    }
    memcpy(bytes, &cmd, 4);
    memcpy(bytes + 4, &tx, 64);
    // In binder.c BR_SPAWN_LOOPER replaces the initial BR_NOOP when the
    // calling looper was the last available worker. Leave room for both records.
    if (!p->callback && cmd != 0x80407203 && looper && !waiting && !requested &&
        registered < max_threads && io[3] >= length + 4) {
        unsigned spawn = 0x720d;
        if (__arch_copy_to_user((void *)io[5], &spawn, 4) ||
            __arch_copy_to_user((void *)(io[5] + 4), bytes, length))
            return -14;
        requested = r->spawned = 1;
        io[4] = length + 4;
        arena_commit(&arena, offset, bytes_needed);
        r->allocation = offset + 1;
        return 0;
    }
    if (__arch_copy_to_user((void *)io[5], bytes, length))
        return -14;
    io[4] = length;
    r->allocation = offset + 1;
    arena_commit(&arena, offset, bytes_needed);
    return 0;
}
struct binder_signal_wait {
    zx_handle_t event;
    int result;
    struct binder_work_waiter work;
};

static void binder_signal_wait_end(struct binder_signal_wait *wait) {
    // USER_SIGNAL_0 belongs solely to fl_poll_begin. Handoff is level
    // triggered, including when it precedes the next wait_many call.
    zx_handle_t next = binder_leave_work(&wait->work);
    if (next)
        (void)zx_object_signal(next, 0, ZX_USER_SIGNAL_1);
    if (wait->event)
        (void)fl_poll_end(wait->result);
}

// Unbounded logging of ordinary low-PID IPC serializes vCPUs in PL011.
// Keep service-specific timings, exceptional returns and slow-wake traces.
static int binder_trace_sample(unsigned kind) {
    static _Atomic unsigned samples[3];
    unsigned n = atomic_fetch_add_explicit(&samples[kind], 1, memory_order_relaxed) + 1;
    return n <= 16 || !(n & (n - 1));
}
static int receive(zx_handle_t h, struct packet_scratch *scratch, uint64_t *io, struct received *r) {
    struct packet *p = &scratch->wire;
    if (!h) {
        static unsigned nohandle;
        if (nohandle++ < 32)
            TRACE("FL_BINDER_NOHANDLE reply=%lu target=%lu peer=%lu manager=%lu\n",
                  (unsigned long)reply, (unsigned long)reply_target,
                  (unsigned long)reply_peer, (unsigned long)manager);
        return -11;
    }
    zx_time_t now, wait_started = zx_clock_get_monotonic();
    unsigned pressure_ms = 1;
    int prefer_inbox = 0;
    struct async_packet *pending __attribute__((cleanup(async_dispose))) = NULL;
    struct binder_signal_wait interrupt __attribute__((cleanup(binder_signal_wait_end))) = {0};
again:
    async_dispose(&pending);
    if (!reply) {
        int dropped = emit_drop(io);
        if (dropped)
            return dropped;
        if (async_ready) {
            if (io[3] < command_room(1, request_context(async_ready->id)))
                return short_read_result(io);
            packet_touch(scratch, async_take(p, &r->channel));
            goto received;
        }
        int ev = watch_event(io);
        if (ev)
            return ev;
    }
    // A synchronous transaction lasts until a reply or peer death. The
    // manager can own exported objects in addition to its context endpoint.
    // Re-resolve incoming endpoints on every pass: manager or inbox can be
    // bound while this thread is already inside its read loop.
    zx_handle_t primary = h, secondary = 0;
    zx_signals_t secondary_signals = 0;
    if (reply) {
        secondary = reply_peer;
        secondary_signals = ZX_SOCKET_PEER_CLOSED;
    } else {
        binder_incoming_queues(manager, inbox, h, prefer_inbox, &primary, &secondary);
        secondary_signals = ZX_SOCKET_READABLE;
    }
    zx_wait_item_t items[4] = {{primary, ZX_SOCKET_READABLE | ZX_SOCKET_PEER_CLOSED, 0},
                               {secondary, secondary_signals, 0}};
    unsigned socket_count = secondary ? 2 : 1;
    if (!reply && async_event)
        items[socket_count++] = (zx_wait_item_t){async_event, ZX_USER_SIGNAL_0, 0};
    // As in binder_wait_for_work, check queued work before sleeping. Once
    // asleep, a guest signal must wake both loopers and synchronous callers.
    int status = zx_object_wait_many(items, socket_count, 0);
    if (status == ZX_ERR_TIMED_OUT && !interrupt.event) {
        int rc = fl_poll_begin(0, 0, 0, &interrupt.event);
        if (rc)
            return rc;
    }
    if (!reply && looper)
        waiting++;
    if (status == ZX_ERR_TIMED_OUT) {
        int defer = binder_defer_work(&interrupt.work, interrupt.event, !!reply, !!looper, !!manager);
        // After promotion the looper ignores the sticky handoff bit.
        // Re-probe the level-triggered socket even on a periodic timeout
        // so a stalled owner cannot strand work or death notifications.
        zx_signals_t signals = ZX_USER_SIGNAL_0 | (defer ? ZX_USER_SIGNAL_1 : 0);
        items[socket_count] = (zx_wait_item_t){interrupt.event, signals, 0};
        unsigned pid, uid, gid;
        guest_ids(&pid, &uid, &gid);
        zx_time_t deadline = binder_receive_deadline(!!reply, defer, zx_clock_get_monotonic(),
                                                    pid, fl_signal_reader());
        guest_wait_unlock();
        status = zx_object_wait_many(items + (defer ? socket_count : 0), defer ? 1 : socket_count + 1,
                                     deadline);
        int socket_ready = !defer && binder_socket_ready(items, socket_count);
        int sampled = !status && socket_ready && reply && (client_seq[depth] || app_client[depth]);
        zx_time_t ready_at = sampled ? zx_clock_get_monotonic() : 0;
        guest_wait_lock();
        if (sampled) {
            client_ready[depth] = ready_at;
            client_locked[depth] = zx_clock_get_monotonic();
        }
        if (!status && !socket_ready) {
            // A consumed write remains consumed. Keep the synchronous reply
            // endpoints and callback stack for the next BINDER_WRITE_READ.
            if (fl_poll_interrupted())
                interrupt.result = -EINTR;
            // The event can also be a stale wake for a shared signal.
            status = ZX_ERR_CANCELED;
        }
    } else if (!status && reply && (client_seq[depth] || app_client[depth])) {
        client_ready[depth] = client_locked[depth] = zx_clock_get_monotonic();
    }
    if (!reply && looper)
        waiting--;
    if (interrupt.result)
        return interrupt.result;
    if (status == ZX_ERR_TIMED_OUT || status == ZX_ERR_CANCELED) {
        prefer_inbox = !prefer_inbox;
        goto again;
    }
    if (status)
        return status == ZX_ERR_BAD_HANDLE ? -EBADF : -5;
    // Drain the primary socket on PEER_CLOSED as well; fall over to the other
    // incoming socket only when it is readable. A spurious wake re-waits.
    zx_signals_t secondary_pending = secondary ? items[1].pending : 0;
    zx_handle_t src = binder_wake_source(!!reply, items[0].pending, secondary_pending,
                                         secondary, primary);
    if (!src) {
        prefer_inbox = !prefer_inbox;
        goto again;
    }
    int abandoned;
    int ready = prepare_dequeue(src, p, io[3], r, &abandoned, &pending);
    if (ready == DEQUEUE_SHORT)
        return short_read_result(io);
    if (ready == DEQUEUE_PRESSURE) {
        // Leave the datagram on its socket. Waiting for that same readable
        // socket would spin under the gate, preventing BC_FREE_BUFFER.
        if (!interrupt.event) {
            int rc = fl_poll_begin(0, 0, 0, &interrupt.event);
            if (rc)
                return rc;
        }
        static unsigned stalls;
        unsigned n = ++stalls;
        if (!(n & (n - 1)))
            TRACE("FL_BINDER_PRESSURE tid=%u bytes=%zu n=%u\n", fl_signal_reader(), async_bytes, n);
        zx_wait_item_t waits[3] = {{interrupt.event, ZX_USER_SIGNAL_0, 0}};
        unsigned count = 1;
        if (async_event)
            waits[count++] = (zx_wait_item_t){async_event, ZX_USER_SIGNAL_0, 0};
        // Probe the other endpoint immediately on first contention only.
        // Both queues may be blocked by the same process-wide byte limit.
        if (secondary && pressure_ms == 1)
            waits[count++] = (zx_wait_item_t){src == primary ? secondary : primary, ZX_SOCKET_READABLE, 0};
        // Also retry allocation after transient malloc failures or a wake
        // consumed by another looper. Bound the delay for registry changes.
        zx_time_t deadline = zx_clock_get_monotonic() + pressure_ms * 1000000;
        guest_wait_unlock();
        status = zx_object_wait_many(waits, count, deadline);
        guest_wait_lock();
        // Like binder_wait_for_work, only a signal interrupts the pressure
        // wait; stale wakes and transient cancellation re-check the queue.
        if (status == ZX_ERR_BAD_HANDLE)
            return -EBADF;
        if ((waits[0].pending & ZX_USER_SIGNAL_0) && fl_poll_interrupted()) {
            interrupt.result = -EINTR;
            return interrupt.result;
        }
        if (pressure_ms < 64)
            pressure_ms *= 2;
        prefer_inbox = !prefer_inbox;
        goto again;
    }
    if (ready == DEQUEUE_RETRY || ready == DEQUEUE_CLOSED) {
        if (reply && ((items[0].pending | secondary_pending) & ZX_SOCKET_PEER_CLOSED))
            return consume_failure(io, DEAD_REPLY);
        if (ready == DEQUEUE_RETRY) {
            prefer_inbox = !prefer_inbox;
            goto again;
        }
        return reply ? consume_failure(io, DEAD_REPLY) : -EPIPE;
    }
    if (ready)
        return ready;
    size_t n;
    if (reply) {
        int closed = (items[0].pending | items[1].pending) & ZX_SOCKET_PEER_CLOSED;
        status = read_reply_packet(src, closed, p, sizeof *p, &n);
        if (status == ZX_ERR_PEER_CLOSED)
            return consume_failure(io, DEAD_REPLY);
    } else {
        status = zx_socket_read(src, 0, p, sizeof *p, &n);
    }
    if (status == ZX_ERR_SHOULD_WAIT) {
        if (r->target) {
            zx_handle_close(r->target);
            r->target = 0;
        }
        prefer_inbox = !prefer_inbox;
        goto again;
    }
    if (status)
        return reply ? consume_failure(io, FAILED_REPLY) : -EIO;
    packet_touch(scratch, n);
    if (reply && n == sizeof(unsigned)) {
        unsigned command;
        memcpy(&command, p, sizeof command);
        return consume_failure(io, command == DEAD_REPLY ? DEAD_REPLY : FAILED_REPLY);
    }
    if (n < offsetof(struct packet, body) || p->tx.size > sizeof p->body || p->tx.offset_size > sizeof p->body ||
        payload(&p->tx) > n - offsetof(struct packet, body))
        return reply ? consume_failure(io, FAILED_REPLY) : -EINVAL;
    int incoming = !reply || p->callback;
    if (!accept_ticket(src, p->ticket, abandoned || (incoming && !(p->tx.flags & 1) && !r->target),
                       &r->target, &r->channel)) {
        if (!incoming)
            return consume_failure(io, FAILED_REPLY);
        // A bad parcel belongs to its sender. Preserve a suspended reply
        // during a callback and keep unrelated service loopers alive.
        prefer_inbox = !prefer_inbox;
        goto again;
    }
    if (pending) {
        pressure_ms = 1;
        async_queue(&pending, p, &r->channel);
        goto again;
    }
received:
    // An idle looper can wait minutes before a request is even sent.
    // Measure transport through receipt separately, including gate/claim time.
    now = zx_clock_get_monotonic();
    zx_time_t waited_ms = (now - wait_started) / 1000000;
    zx_time_t transit_ms = (now - p->sent_at) / 1000000;
    if (transit_ms >= 500) {
        static _Atomic unsigned delayed;
        unsigned n = atomic_fetch_add(&delayed, 1) + 1;
        if (n <= 32 || !(n & (n - 1))) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            TRACE("FL_BINDER_TRANSIT pid=%u tid=%u reply=%u callback=%u code=%x ms=%llu wait_ms=%llu n=%u\n",
                  pid, (unsigned)fl_signal_reader(), !!reply, !!p->callback, p->tx.code,
                  (unsigned long long)transit_ms, (unsigned long long)waited_ms, n);
        }
    }
    if (waited_ms >= 2000) {
        static _Atomic unsigned slow_wakes;
        unsigned n = atomic_fetch_add(&slow_wakes, 1) + 1;
        if (n <= 32 || !(n & (n - 1))) {
            unsigned pid, uid, gid;
            guest_ids(&pid, &uid, &gid);
            TRACE("FL_BINDER_SLOW_WAKE pid=%u tid=%u reply=%u looper=%u src=%s waited_ms=%llu\n",
                  pid, (unsigned)fl_signal_reader(), !!reply, !!looper,
                  reply ? "reply" : src == manager ? "context" : "inbox",
                  (unsigned long long)waited_ms);
        }
    }
    return 0;
}
// Huawei 6.6 binder_transaction error exit. Once the driver has copied
// the command header, parcel/FD failures are terminal Binder work. A
// failing BC_REPLY completes at the server and fails the original caller.
static int reject_transaction(uint64_t *io, unsigned cmd, unsigned bytes) {
    if (cmd == 0x40406301 && reply_target && return_to) {
        signal_reply(reply_target, FAILED_REPLY);
        finish_request(0);
        return transaction_result(io, 0x7206 /* BR_TRANSACTION_COMPLETE */, bytes);
    }
    return transaction_result(io, FAILED_REPLY, bytes);
}
static long exchange(uint64_t *io, struct received *r) {
    struct packet_scratch *scratch __attribute__((cleanup(packet_return))) = packet_acquire();
    struct packet *p = scratch ? &scratch->wire : NULL;
    if (!p) {
        TRACE("FL_BINDER_PACKET allocation failed bytes=%zu\n", sizeof *p);
        return -12;
    }
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    // The wire PID identifies the sending task. Handles and routes use a
    // unique supervisor owner so a dead service handle cannot be redirected.
    unsigned owner = fl_session_binder_owner();
    if (!owner || owner > UINT16_MAX)
        return -28;
    if (io[0] > 65536 || io[1] > io[0] || io[4])
        return -22;
    if (transaction_error)
        return transaction_result(io, transaction_error, 0);
    while (io[1] < io[0]) {
        uintptr_t address = io[2] + io[1];
        unsigned cmd;
        if (io[0] - io[1] < 4 || read_guest(&cmd, address, 4))
            return -14;
        unsigned size = (cmd >> 16) & 0x3fff;
        if (io[0] - io[1] < size + 4)
            return -22;
        address += 4;
        if (cmd == 0x40406300 || cmd == 0x40406301) {
            memset(p, 0, offsetof(struct packet, body));
            if (read_guest(&p->tx, address, 64))
                return -14;
#ifdef FL_CORE_IMAGES
            if (display_owner && cmd == 0x40406300 && (p->tx.target >> 16) == display_owner &&
                (p->tx.code == 0xd || p->tx.code == 0x25 || p->tx.code == 0x35) &&
                display_samples < 10) {
                ++display_samples;
                display_code = p->tx.code;
                display_window = display_code == 0xd ? 96 : 0;
            }
#endif
            if (cmd == 0x40406300 && (((pid < 20 || pid == 30) && binder_trace_sample(0)) || strstr(exe_path, "render_service")))
                TRACE("FL_BINDER pid=%u cmd=%x target=%lx code=%x bytes=%lu offsets=%lu flags=%x\n",
                      pid, cmd, p->tx.target, p->tx.code, p->tx.size, p->tx.offset_size, p->tx.flags);
            if (p->tx.size > sizeof p->body || p->tx.offset_size > sizeof p->body ||
                payload(&p->tx) > sizeof p->body) {
                static unsigned oversize;
                if (oversize++ < 4)
                    TRACE("FL_BINDER_LIMIT pid=%u bytes=%lu offsets=%lu\n", pid, p->tx.size,
                          p->tx.offset_size);
                return reject_transaction(io, cmd, 4 + size);
            }
            p->tx.target = cmd == 0x40406300 ? (unsigned)p->tx.target : 0;
            // VOL binder.c rejects transactions sent to the calling process.
            // In particular samgr cannot wait for itself during registration.
            if (cmd == 0x40406300 && ((!p->tx.target && manager) ||
                (p->tx.target >> 16) == owner || !strong_import(p->tx.target)))
                return transaction_result(io, FAILED_REPLY, 4 + size);
            packet_touch(scratch, offsetof(struct packet, body) + payload(&p->tx));
            if (p->tx.size & 7)
                memset(p->body + p->tx.size, 0, 8 - (p->tx.size & 7));
            if (read_guest(p->body + ((p->tx.size + 7) & ~7UL), p->tx.offsets, p->tx.offset_size))
                return reject_transaction(io, cmd, 4 + size);
            if (read_guest(p->body, p->tx.data, p->tx.size))
                return reject_transaction(io, cmd, 4 + size);
            if (p->tx.offset_size && ensure_inbox(owner))
                return reject_transaction(io, cmd, 4 + size);
            struct fd_list list __attribute__((cleanup(release_fd_list))) = {0};
            int translated = translate(p, owner, 1, &list, NULL);
            if (translated) {
                if (cmd == 0x40406300)
                    rs_commit_trace(p, pid, 1, "translate", translated, 0);
                return reject_transaction(io, cmd, 4 + size);
            }
            if (list.count && (cmd == 0x40406301 ? !(return_flags & 0x10)
                                                 : !accepts_fds(p->tx.target))) {
                if (cmd == 0x40406300)
                    rs_commit_trace(p, pid, 1, "fd-denied", -EPERM, 0);
                return reject_transaction(io, cmd, 4 + size);
            }
            p->ticket = 0;
            if (cmd == 0x40406300 && !p->tx.target && p->tx.code == 12 && p->tx.size >= 8) {
                static unsigned seen;
                unsigned sid;
                memcpy(&sid, p->body + p->tx.size - 8, 4);
                if (seen++ < 16)
                    TRACE("FL_QUERY pid=%u id=%u size=%lu\n", pid, sid, p->tx.size);
            }
            if (cmd == 0x40406300 && !p->tx.target && (p->tx.code == 3 || p->tx.code == 4)) {
                static unsigned mod_samples;
                unsigned a0 = 0, a1 = 0, a2 = 0, a3 = 0;
                if (p->tx.size >= 64) {
                    memcpy(&a0, p->body + 48, 4);
                    memcpy(&a1, p->body + 52, 4);
                    memcpy(&a2, p->body + 56, 4);
                    memcpy(&a3, p->body + 60, 4);
                }
                if (mod_samples++ < 200)
                    TRACE("FL_SA_MOD pid=%u code=%u sz=%lu w48=%u w52=%u w56=%u w60=%u\n",
                          pid, p->tx.code, p->tx.size, a0, a1, a2, a3);
            }
            if (cmd == 0x40406300 && !p->tx.target && p->tx.size >= 64 &&
                (p->tx.code == 3 || p->tx.code == 2 || p->tx.code == 12)) {
                static unsigned last[16], repeats[16];
                unsigned sid;
                memcpy(&sid, p->body + 60, 4);
                if (p->tx.code == 3 && (sid == 401 || sid == 4606 || sid == 3701))
                    TRACE("FL_SA_PUBLISH pid=%u id=%u ms=%llu\n", pid, sid,
                          (unsigned long long)(zx_clock_get_monotonic() / 1000000));
                if (last[p->tx.code] != sid) {
                    last[p->tx.code] = sid;
                    repeats[p->tx.code] = 0;
                }
                // Keep publications and the first queries for each SA.
                // Interleaved callers otherwise defeat last-id suppression.
                static unsigned queries[2][8192];
                if (repeats[p->tx.code]++ < 2) {
                    unsigned n = p->tx.code == 3 || sid >= 8192 ? 1 :
                                 ++queries[p->tx.code == 12][sid];
                    if (n <= 2 || !(n & (n - 1)))
                        TRACE("FL_SA pid=%u op=%u id=%u\n", pid, p->tx.code, sid);
                }
            }
            p->tx.data = p->tx.offsets = p->tx.cookie = 0;
            p->owner = owner;
            char endpoint[64];
            if (cmd == 0x40406300) {
                int32_t type, error;
                if (!p->tx.code && p->tx.size == 76 && !strcmp(guest_domain(), "u:r:av_codec_service:s0") &&
                    codec_wire_error(p->tx.code, p->body, p->tx.size, p->tx.offset_size, &type, &error)) {
                    static atomic_uint errors;
                    unsigned n = atomic_fetch_add_explicit(&errors, 1, memory_order_relaxed) + 1;
                    if (n && n <= 12) {
                        codec_error_pending = n;
                        TRACE("FL_CODEC_ERROR ms=%ld n=%u type=%d error=%d\n",
                              (long)(zx_clock_get_monotonic() / 1000000), n, type, error);
                    }
                }
                if (!(p->tx.flags & 1)) {
                    if (reply_peer)
                        return -16;
                    if (ancestors.count >= ROUTE_DEPTH)
                        return reject_transaction(io, cmd, 4 + size);
                    if (!reply) {
                        int err = -EEXIST;
                        for (unsigned n = 0; n < 3 && err == -EEXIST; ++n) {
                            zx_cprng_draw(&reply_id, sizeof reply_id);
                            if (reply_id)
                                err = hub_binder_reply(reply_id, 0, &reply);
                        }
                        if (err) {
                            // Huawei binder_transaction and Starnix distinguish failure to
                            // allocate a transaction from death of an existing target.
                            static unsigned failures;
                            unsigned samples = ++failures;
                            if (samples <= 16 || !(samples & (samples - 1)))
                                TRACE("FL_BINDER_REPLY_OPEN pid=%u code=%x rc=%d samples=%u\n",
                                      pid, p->tx.code, err, samples);
                            return transaction_result(io, FAILED_REPLY, 4 + size);
                        }
                    }
                    install_started[depth] = !strcmp(guest_domain(), "u:r:foundation:s0") &&
                        install_active() ? zx_clock_get_monotonic() : 0;
                    static unsigned next_install_seq;
                    client_seq[depth] = 0;
                    client_ready[depth] = client_locked[depth] = 0;
                    if (install_started[depth] && install_trace_code(p->tx.code))
                        p->install_seq = client_seq[depth] = ++next_install_seq;
                    p->sender = reply_id;
                    request_flags = p->tx.flags;
                    request_code = p->tx.code;
                    settings_pending[depth] = !strcmp(guest_domain(), "u:r:sceneboard_hap:s0") ?
                        settings_request(request_code, p->body, p->tx.size) : (struct settings_sample){0};
                    request_player[depth] = (!strcmp(guest_domain(), "u:r:hwstartupguide_hap:s0") ||
                                             !strcmp(guest_domain(), "u:r:media_service:s0") ||
                                             !strcmp(guest_domain(), "u:r:av_codec_service:s0")) ?
                        player_wire_type(p->body, p->tx.size) : PLAYER_UNKNOWN;
                    if (request_player[depth] == PLAYER_SERVICE && p->tx.code == 0x11)
                        player_reset_pending = 1;
#if defined(FL_CORE_IMAGES) && defined(FL_CHILD)
                    el5_request(depth, request_code, p->tx.target, p->body, p->tx.size,
                                p->tx.offset_size, p->tx.flags);
#endif
                    request_sa[depth] = 0;
                    mod_sid[depth] = 0;
                    if (!p->tx.target && (p->tx.code == 3 || p->tx.code == 4) && p->tx.size >= 64)
                        memcpy(&mod_sid[depth], p->body + 60, 4);
                    query_sid[depth] = 0;
                    if (!p->tx.target && p->tx.code == 2 && p->tx.size >= 64) {
                        unsigned qs = 0;
                        memcpy(&qs, p->body + 60, 4);
                        if (qs == 200 || qs == 401 || qs == 1301 || qs == 3510 || qs == 3701 || qs == 4802 || qs == 6201)
                            query_sid[depth] = qs;
                    }
                    request_user[depth] = !p->tx.code &&
                        !strcmp(guest_domain(), "u:r:accountmgr:s0") &&
                        install_create_user(p->body, p->tx.size, p->tx.offset_size, p->tx.flags);
                    request_ams[depth] = desktop_ams_request(p->tx.code, p->body, p->tx.size, p->tx.flags);
                    if (!p->tx.target && p->tx.code == 3 && p->tx.size >= 64) {
                        unsigned sid;
                        memcpy(&sid, p->body + 60, 4);
                        // Match registration replies by call depth, including
                        // on-demand abilities with IDs wider than 16 bits.
                        request_sa[depth] = sid;
                    }
                    request_desktop[depth] = p->tx.target &&
                        !strcmp(guest_domain(), "u:r:foundation:s0") ?
                        desktop_marker(p->body, p->tx.size) : 0;
                    if (extend_route(&p->route, &ancestors, owner, reply_id)) {
                        close_reply_pair(&reply, &reply_peer);
                        return reject_transaction(io, cmd, 4 + size);
                    }
                    p->callback = callback_endpoint(&ancestors, p->tx.target >> 16);
                }
                if (p->tx.target)
                    snprintf(endpoint, sizeof endpoint, "binder.%lu", p->tx.target >> 16);
                else
                    strcpy(endpoint, "binder.context");
            } else {
                if (!return_to || !reply_target) {
                    TRACE("FL_BINDER no return route\n");
                    return reject_transaction(io, cmd, 4 + size);
                }
            }
            zx_handle_t dst = 0;
            unsigned missing = 0;
            if (cmd == 0x40406301) {
                dst = reply_target;
            } else if (p->callback) {
                int rc = hub_binder_reply(p->callback, 1, &dst);
                if (rc)
                    missing = rc == -ENOENT ? DEAD_REPLY : FAILED_REPLY;
            } else {
                missing = transaction_destination(endpoint, p->tx.target, 0, 1,
                    !p->tx.target && !strcmp(exe_path, "/system/bin/samgr"), &dst);
            }
            if (dst && (list.count || list.ref_count)) {
                int rc = stage_fds(p, &list, dst);
                if (rc) {
                    static unsigned failures;
                    unsigned n = ++failures;
                    if (!(n & (n - 1)))
                        TRACE("FL_BINDER_FD_EXPORT pid=%u code=%x rc=%d samples=%u\n", pid, p->tx.code, rc, n);
                    if (cmd == 0x40406300) {
                        zx_handle_close(dst);
                        if (!(p->tx.flags & 1))
                            close_reply_pair(&reply, &reply_peer);
                    }
                    if (cmd == 0x40406300)
                        rs_commit_trace(p, pid, 1, "fd-stage", rc, 0);
                    return reject_transaction(io, cmd, 4 + size);
                }
            }
            snprintf(p->domain, sizeof p->domain, "%s", guest_domain());
            stamp_sender(&p->tx, &p->identity);
            p->sender_generation = (p->tx.flags & 1) && rs_pid_code(p->tx.code) ?
                                    async_sender_generation(p->tx.pid) : 0;
            if (cmd == 0x40406301) {
                p->account_seq = account_spans[depth];
            } else if (!(p->tx.flags & 1) && !strcmp(p->domain, "u:r:accountmgr:s0")) {
                static unsigned next_seq;
                p->account_seq = ++next_seq;
            }
            p->dispatch_tid = fl_signal_reader();
            if (cmd == 0x40406300 && p->tx.code == 7 && fl_appmgr_probe &&
                !strcmp(p->domain, "u:r:foundation:s0") &&
                desktop_interface(p->body, p->tx.size, "ohos.appexecfwk.AppScheduler",
                                  sizeof "ohos.appexecfwk.AppScheduler"))
                fl_appmgr_probe(p->dispatch_tid, 1);
            p->sent_at = zx_clock_get_monotonic();
            p->app_dispatch_at = 0;
            if (cmd == 0x40406301) {
                p->app_dispatch_at = app_service[depth];
            } else if (!(p->tx.flags & 1)) {
                app_client[depth] = app_launched && p->dispatch_tid == pid ? p->sent_at : 0;
                p->app_dispatch_at = app_client[depth];
            }
            size_t sent;
            int status =
                dst ? zx_socket_write(dst, 0, p, offsetof(struct packet, body) + payload(&p->tx),
                                      &sent)
                    : ZX_ERR_PEER_CLOSED;
            if (cmd == 0x40406300)
                rs_commit_trace(p, pid, 1, "queue", status, missing);
            if (p->account_seq)
                account_span(cmd == 0x40406301 ? "sent" : "call", p->account_seq, pid, p->tx.code, status);
            if (cmd == 0x40406300 && !p->tx.code && !strcmp(p->domain, "u:r:foundation:s0"))
                desktop_callback_trace(p, pid, 1, status);
            if (status && p->ticket)
                hub_cancel(dst, p->ticket);
            if (!status && list.count) {
                static unsigned dma_sent;
                unsigned n = ++dma_sent;
                if (n <= 32 || !(n & 255))
                    TRACE("FL_BINDER_DMA pid=%u count=%u code=%x n=%u\n", pid, list.count, p->tx.code, n);
            }
            if (!status && cmd == 0x40406300 && !(p->tx.flags & 1))
                reply_peer = dst;
            else if (dst && cmd != 0x40406301)
                zx_handle_close(dst);
            // Linux binder.c commits BC_REPLY even when the caller has already died.
            if (status && cmd == 0x40406300) {
                if (!(p->tx.flags & 1))
                    close_reply_pair(&reply, &reply_peer);
                return transaction_result(io, transaction_failure(status, missing), 4 + size);
            }
            if (status && status != ZX_ERR_PEER_CLOSED)
                signal_reply(reply_target, FAILED_REPLY);
            if (!status)
                published(p, owner);
            io[1] += 4 + size;
            if (cmd == 0x40406301 || (p->tx.flags & 1)) {
                if (cmd == 0x40406301) {
                    install_account_status(return_to, p->body, p->tx.size, p->tx.offset_size,
                                           p->tx.flags, !status);
                    el5_finish(depth, pid, p->body, p->tx.size, p->tx.offset_size,
                               p->tx.flags, !status);
                    finish_request(!status);
                }
                ++completions;
                if (!io[3])
                    return 0;
                r->completion = 1;
                return emit_notices(io, 1, &r->notices);
            }
            break;
        }
        if (cmd == 0x40106308 || cmd == 0x40106309) {
            int rc = confirm_notice(cmd, address);
            if (rc)
                return rc;
        } else if (cmd == 0x400c630e || cmd == 0x400c630f || cmd == 0x40086310) {
            unsigned prior = watch_limit;
            int rc = watch_change(cmd, address);
            if (watch_limit > prior && (!(watch_limit % 512) || watch_limit == 1025))
                TRACE("FL_BINDER_WATCH pid=%u slots=%u capacity=%u ms=%ld\n",
                      pid, watch_limit, watch_capacity, (long)(zx_clock_get_monotonic() / 1000000));
            if (rc)
                return rc;
        } else if (cmd >= 0x40046304 && cmd <= 0x40046307) {
            uint32_t handle;
            if (read_guest(&handle, address, 4))
                return -14;
            // Linux consumes a stale ref command without losing later
            // BC_FREE_BUFFER or reply work in the same write stream.
            int changed = change_import(cmd, handle);
            if (changed) {
                static unsigned failures;
                unsigned n = ++failures;
                if (!(n & (n - 1)))
                    TRACE("FL_BINDER_REF pid=%u cmd=%x rc=%d samples=%u\n", pid, cmd, changed, n);
            }
        } else if (cmd == 0x40086303) {
            uintptr_t ptr;
            if (read_guest(&ptr, address, 8))
                return -14;
            free_arena_buffer(ptr, pid);
        } else if (cmd == 0x630b || cmd == 0x630c) {
            if (cmd == 0x630b && !looper && requested) {
                registered++;
                requested = 0;
            }
            looper = cmd;
        } else if (cmd == 0x630d) {
            if ((unsigned)fl_signal_reader() == pid)
                TRACE("FL_MAIN_LOOPER_EXIT pid=%u watches=%u ms=%ld\n", pid, watch_limit,
                      (long)(zx_clock_get_monotonic() / 1000000));
            if (looper == 0x630b && registered)
                registered--;
            looper = 0;
        } else {
            TRACE("FL_BINDER unsupported cmd=%x\n", cmd);
            return -95;
        }
        io[1] += 4 + size;
    }
    if (!io[3])
        return 0;
    if (notice_count || completions) {
        r->completion = !!completions;
        return emit_notices(io, r->completion, &r->notices);
    }
    if (!inbox && !reply)
        ensure_inbox(owner);
    // A thread with an incoming synchronous request cannot take another
    // process-queue transaction until that request has been replied to.
    if (reply_target && !reply) {
        static unsigned pending;
        if (pending++ < 32)
            TRACE("FL_BINDER_PENDING pid=%u depth=%u req=%x return_to=%u looper=%u read=%lu\n",
                  pid, depth, request_code, return_to, looper, io[3]);
        return -EAGAIN;
    }
    int rc = receive(reply ? reply : manager ? manager : inbox, scratch, io, r);
    if (rc == 1)
        return 0;
    if (rc)
        return rc;
    if (p->callback) {
        if (!reply || reply_id != p->callback || depth >= ROUTE_DEPTH ||
            (p->tx.target >> 16) != owner || (p->tx.flags & 1) ||
            !valid_route(&p->route, p->owner, p->sender)) {
            signal_reply(r->target, FAILED_REPLY);
            return -22;
        }
        int delivered = deliver(p, 0x80407202, io, r);
        display_queue_trace(p, r, p->tx.code, 0, delivered);
        desktop_ams_call(p, delivered, pid, 0);
        user_storage_trace(p->domain, guest_domain(), p->tx.code, 0, NULL, 0, 0, 0, delivered);
        if (delivered) {
            signal_reply(r->target, FAILED_REPLY);
            return delivered;
        }
        if (!strcmp(guest_domain(), "u:r:foundation:s0") &&
            !strncmp(p->domain, "u:r:installs:s0", sizeof p->domain))
            install_reverse(p->tx.code, 1, p->body, p->tx.size);
        previous[depth++] = (struct suspended){request_code, return_to, reply_id,
                                               request_flags, return_flags, reply, reply_peer, reply_target, ancestors};
        reply = reply_peer = 0;
        r->incoming = 1;
        reply_target = r->target;
        r->target = 0;
        return_flags = p->tx.flags;
        return_to = p->sender;
        ancestors = p->route;
        app_service[depth] = p->app_dispatch_at ? zx_clock_get_monotonic() : 0;
        account_spans[depth] = p->account_seq;
        account_span("dispatch", p->account_seq, pid, p->tx.code, delivered);
        el5_begin(depth, p->domain, guest_domain(), p->tx.code);
        static unsigned logged;
        if (logged++ < 6)
            TRACE("FL_CALLBACK pid=%u from=%u depth=%u code=%x\n", pid, p->tx.pid, depth, p->tx.code);
        return 0;
    }
    if (reply) {
        close_reply_pair(&reply, &reply_peer);
        int value = 0;
        if (p->tx.size == 4)
            memcpy(&value, p->body, 4);
        static unsigned account_replies;
        if (((pid < 20 || p->tx.pid < 20) && binder_trace_sample(1)) || strstr(exe_path, "render_service") ||
            (!strcmp(guest_domain(), "u:r:accountmgr:s0") &&
             !strncmp(p->domain, "u:r:foundation:s0", sizeof p->domain) && account_replies++ < 128))
            TRACE("FL_BINDER reply pid=%u from=%u bytes=%lu value=%d code=%x\n", pid, p->tx.pid,
                  p->tx.size, value, request_code);
#if defined(FL_CORE_IMAGES) && defined(FL_CHILD)
        p->tx.size = el5_existing(depth, p->tx.pid, p->owner, p->domain, request_code, p->body,
                                  p->tx.size, p->tx.offset_size, p->tx.flags, p->ticket);
#endif
        int delivered = deliver(p, 0x80407203, io, r);
        if (request_code == 0x14 && !strncmp(p->domain,"u:r:foundation:s0",sizeof p->domain)) {
            static unsigned count;
            if (count++ < 32) {
                int status = 0;
                if (p->tx.size >= 4)
                    memcpy(&status,p->body,4);
                TRACE("FL_WEB_RPC pid=%u from=%u code=%x bytes=%lu status=%d delivery=%d\n",
                      pid,p->tx.pid,request_code,p->tx.size,status,delivered);
            }
        }
        if (app_client[depth]) {
            zx_time_t begin = app_client[depth], end = zx_clock_get_monotonic();
            app_client[depth] = 0;
            static unsigned slow_app_calls;
            if (end - begin >= 50000000 && slow_app_calls++ < 96)
                TRACE("FL_APP_RPC pid=%u peer=%u tid=%u code=%x start=%ld dispatch=%ld sent=%ld ready=%ld locked=%ld end=%ld rc=%d\n",
                      pid, p->tx.pid, p->dispatch_tid, request_code, (long)(begin / 1000000),
                      (long)(p->app_dispatch_at / 1000000), (long)(p->sent_at / 1000000),
                      (long)(client_ready[depth] / 1000000), (long)(client_locked[depth] / 1000000),
                      (long)(end / 1000000), delivered);
        }
        player_trace(p, r, pid, request_code, 1, delivered);
        if (settings_pending[depth].n) {
            struct settings_sample sample = settings_pending[depth];
            settings_pending[depth].n = 0;
            int32_t status = 0;
            int valid = settings_status(request_code, p->body, sizeof p->body, p->tx.size, p->tx.offset_size,
                                        p->tx.flags, delivered, &status);
            TRACE("FL_SCENE_DATA pid=%u tid=%u peer=%u code=%u key=%u n=%u rc=%d valid=%d status=%d ms=%ld bytes=%lu offsets=%lu\n",
                  pid, fl_signal_reader(), p->tx.pid, request_code, sample.key, sample.n,
                  delivered, valid, status, (long)(zx_clock_get_monotonic() / 1000000),
                  p->tx.size, p->tx.offset_size);
        }
        display_queue_trace(p, r, request_code, 1, delivered);
        if (!strcmp(guest_domain(), "u:r:render_service:s0") && display_host(p->domain)) {
            static unsigned replies;
            zx_time_t received = zx_clock_get_monotonic();
            unsigned sample = ++replies;
            if (sample <= 40 || !(sample & (sample - 1)) || delivered)
                TRACE("FL_DISPLAY_REPLY pid=%u from=%u tid=%u code=%x delivery=%d rx_ms=%ld sent_ms=%ld\n",
                      pid, p->tx.pid, fl_signal_reader(), request_code, delivered,
                      (long)(received / 1000000), (long)(p->sent_at / 1000000));
        }
        account_span("reply", p->account_seq, pid, request_code, delivered);
        static unsigned ams_returns;
        if (request_ams[depth] && !strncmp(p->domain, "u:r:foundation:s0", sizeof p->domain) &&
            ams_returns++ < 1024) {
            if ((request_code == 2 || request_code == 4) && ams_returns <= 32)
                TRACE("FL_ABILITY_IPC pid=%u code=%u hits=%u queries=%u ms=%llu\n",
                      pid, request_code, destination_hits, destination_queries,
                      (unsigned long long)(zx_clock_get_monotonic() / 1000000));
            // StartUser returns a single int. The session setter is void.
            int valid = (request_code == 46 || request_code == 1034 || request_code == 1003) && p->tx.size == 4 && !p->tx.offset_size &&
                        !(p->tx.flags & 8);
            TRACE("FL_AMS_REPLY pid=%u from=%u code=%u delivery=%d valid=%d status=%d ms=%llu api=%u tid=%u\n",
                  pid, p->tx.pid, request_code, delivered, valid, valid ? value : 0,
                  (unsigned long long)(zx_clock_get_monotonic() / 1000000), request_ams[depth], fl_signal_reader());
        }
        user_storage_trace(guest_domain(), p->domain, request_code, 1, p->body,
                           p->tx.size, p->tx.offset_size, p->tx.flags, delivered);
        el5_sample(depth, pid, p->tx.pid, el5_stage(guest_domain(), p->domain, request_code),
                   request_code, p->body, p->tx.size, p->tx.offset_size, p->tx.flags, delivered);
        if (!strcmp(guest_domain(), "u:r:foundation:s0") &&
            !strncmp(p->domain, "u:r:accesstoken_service:s0", sizeof p->domain))
            hap_reply_sample(request_code, request_desktop[depth] & 1, p->body, p->tx.size,
                             p->tx.flags, p->tx.offset_size, delivered);
        if (mod_sid[depth]) {
            static unsigned mr;
            if (mr++ < 200)
                TRACE("FL_SA_MOD_REP pid=%u req=%u bytes=%lu val=%d sid=%u\n",
                      pid, request_code, p->tx.size, value, mod_sid[depth]);
        }
        if (query_sid[depth]) {
            static unsigned tot;
            if (tot++ < 120)
                TRACE("FL_SA_GET pid=%u sid=%u bytes=%lu val=%d ms=%llu tid=%u delivery=%d\n",
                      pid, query_sid[depth], p->tx.size, value,
                      (unsigned long long)(zx_clock_get_monotonic() / 1000000), fl_signal_reader(), delivered);
        }
        r->sa = request_sa[depth];
        r->create_user = request_user[depth] &&
            !strncmp(p->domain, "u:r:foundation:s0", sizeof p->domain);
        r->client_pid = pid;
        r->server_pid = p->tx.pid;
        r->valid_result = p->tx.size == 4 && !p->tx.offset_size && !(p->tx.flags & 8);
        r->status = r->valid_result ? value : 0;
        r->delivery = delivered;
        if (!strcmp(guest_domain(), "u:r:foundation:s0") &&
            !strncmp(p->domain, "u:r:installs:s0", sizeof p->domain)) {
            int status = 0;
            if (p->tx.size >= 4)
                memcpy(&status, p->body, 4);
            if (!delivered)
                ++install_replies;
            if (client_seq[depth])
                TRACE("FL_INSTALL_CLIENT seq=%u tid=%u code=%x start=%ld ready=%ld locked=%ld end=%ld status=%d delivery=%d bytes=%lu\n",
                      client_seq[depth], fl_signal_reader(), request_code,
                      (long)(install_started[depth] / 1000000), (long)(client_ready[depth] / 1000000),
                      (long)(client_locked[depth] / 1000000), (long)(zx_clock_get_monotonic() / 1000000),
                      status, delivered, p->tx.size);
            if (install_started[depth])
                install_latency(fl_signal_reader(), request_code, install_replies, binder_install_sequence(),
                                install_started[depth], zx_clock_get_monotonic(), delivered);
            install_result(request_code, request_desktop[depth], p->body, p->tx.size, status,
                           delivered);
            install_sample(request_code, 1, request_desktop[depth] & 1, p->tx.size, status,
                           delivered);
        }
        // Log delivery, not parcel contents or authentication results.
        int bin_check = request_code == 8 && !strcmp(guest_domain(), "u:r:installs:s0") &&
                        !strncmp(p->domain, "u:r:code_protect:s0", sizeof p->domain);
        int token_check = (request_code == 0x10 || request_code == 0x14) && !strcmp(guest_domain(), "u:r:code_protect:s0") &&
                          !strncmp(p->domain, "u:r:accesstoken_service:s0", sizeof p->domain);
        if (bin_check || token_check) {
            int status = 0, present = 0;
            if (p->tx.size >= 4)
                memcpy(&status, p->body, 4);
            if (token_check && request_code == 0x14 && p->tx.size >= 8)
                memcpy(&present, p->body + 4, 4);
            TRACE("FL_BIN_REPLY code=%x bytes=%lu status=%d present=%d delivery=%d\n",
                  request_code, p->tx.size, status, !!present, delivered);
        }
        static _Atomic unsigned pin_returns;
        if (!strncmp(p->domain, "u:r:pin_auth_host:s0", sizeof p->domain) &&
            atomic_fetch_add(&pin_returns, 1) < 64)
            TRACE("FL_PIN_REPLY pid=%u from=%u code=%x bytes=%lu objects=%lu delivery=%d\n",
                  pid, p->tx.pid, request_code, p->tx.size, p->tx.offset_size / 8, delivered);
        static unsigned user_returns;
        if (!strcmp(guest_domain(), "u:r:accountmgr:s0") &&
            !strncmp(p->domain, "u:r:foundation:s0", sizeof p->domain) && user_returns++ < 128)
            TRACE("FL_ACCOUNT_REPLY pid=%u from=%u code=%x bytes=%lu objects=%lu rc=%d\n",
                  pid, p->tx.pid, request_code, p->tx.size, p->tx.offset_size / 8, delivered);
        if (delivered) {
            // A consumed BR_REPLY cannot be retried. Return terminal work
            // and let cleanup revoke every partially imported descriptor.
            return transaction_result(io, FAILED_REPLY, 0);
        }
        return 0;
    }
    if (!strcmp(guest_domain(), "u:r:installs:s0") &&
        !strncmp(p->domain, "u:r:foundation:s0", sizeof p->domain))
        install_sample(p->tx.code, 0, scene_marker(p->body, p->tx.size), 0, 0, 0);
    if (!strcmp(guest_domain(), "u:r:accesstoken_service:s0") &&
        !strncmp(p->domain, "u:r:foundation:s0", sizeof p->domain) &&
        (p->tx.code == 10 || p->tx.code == 18))
        hap_call_sample(p->tx.code, (uint32_t)p->identity.self, p->body, p->tx.size,
                        scene_marker(p->body, p->tx.size));
    static unsigned user_calls;
    if (!strcmp(guest_domain(), "u:r:foundation:s0") &&
        !strncmp(p->domain, "u:r:accountmgr:s0", sizeof p->domain) && user_calls++ < 128)
        TRACE("FL_ACCOUNT_CALL pid=%u from=%u code=%x bytes=%lu objects=%lu\n",
              pid, p->tx.pid, p->tx.code, p->tx.size, p->tx.offset_size / 8);
    // Boot animation can exhaust the host sample quota before RenderService connects.
    static unsigned display_calls[2];
    unsigned renderer = !strncmp(p->domain, "u:r:render_service:s0", sizeof p->domain);
    if ((p->tx.pid < 20 || p->tx.pid == 30) && binder_trace_sample(2))
        TRACE("FL_BINDER receive pid=%u from=%u code=%x\n", pid, p->tx.pid, p->tx.code);
    int delivered = deliver(p, 0x80407202, io, r);
    unsigned queued = 0;
    if ((p->tx.flags & 1) && (p->tx.target & 65535) <= local_count) {
        unsigned id = p->tx.target & 65535;
        queued = async_node(id)->busy;
        async_dispatch(id, delivered ? 0 : r->allocation);
    }
    player_trace(p, r, pid, p->tx.code, 0, delivered);
    rs_commit_trace(p, pid, 0, "dispatch", delivered, 0);
    if (!delivered && (p->tx.flags & 1) && !p->tx.code && rs_render_target(guest_domain()) &&
        !strncmp(p->domain, "u:r:hishell_hap:s0", sizeof p->domain)) {
        static _Atomic unsigned rs_pid_samples;
        if (atomic_fetch_add_explicit(&rs_pid_samples, 1, memory_order_relaxed) < 128)
            TRACE("FL_RS_SENDER pid=%u from=%u delivered_pid=%llu bytes=%lu abi40=%u ms=%ld\n",
                  pid, p->tx.pid, (unsigned long long)r->sender.value.pid, p->tx.size,
                  atomic_load_explicit(&sender_info_owner, memory_order_relaxed) == owner,
                  (long)(zx_clock_get_monotonic() / 1000000));
    }
    if (display_host(guest_domain()) && display_calls[renderer]++ < 40)
        TRACE("FL_DISPLAY_CALL pid=%u from=%u code=%x bytes=%lu offsets=%lu tid=%u delivery=%d sent_ms=%ld rx_ms=%ld\n",
              pid, p->tx.pid, p->tx.code, p->tx.size, p->tx.offset_size, fl_signal_reader(), delivered,
              (long)(p->sent_at / 1000000), (long)(zx_clock_get_monotonic() / 1000000));
    display_queue_trace(p, r, p->tx.code, 0, delivered);
    desktop_ams_call(p, delivered, pid, queued);
    user_storage_trace(p->domain, guest_domain(), p->tx.code, 0, NULL, 0, 0, 0, delivered);
    if (delivered) {
        signal_reply(r->target, FAILED_REPLY);
    } else if (!(p->tx.flags & 1)) {
        ancestors = p->route;
        return_flags = p->tx.flags;
        return_to = p->sender;
        r->incoming = 1;
        reply_target = r->target;
        r->target = 0;
        app_service[depth] = p->app_dispatch_at ? zx_clock_get_monotonic() : 0;
        account_spans[depth] = p->account_seq;
        account_span("dispatch", p->account_seq, pid, p->tx.code, delivered);
        el5_begin(depth, p->domain, guest_domain(), p->tx.code);
        if (install_trace_code(p->tx.code) &&
            !strcmp(guest_domain(), "u:r:installs:s0") &&
            !strncmp(p->domain, "u:r:foundation:s0", sizeof p->domain)) {
            install_service[depth] = p->tx.code;
            service_seq[depth] = p->install_seq;
            TRACE("FL_INSTALL_SERVICE phase=dispatch tid=%u code=%x ms=%llu seq=%u\n",
                  fl_signal_reader(), p->tx.code,
                  (unsigned long long)(zx_clock_get_monotonic() / 1000000), p->install_seq);
        }
    }
    if (p->tx.code == 8 && !strcmp(guest_domain(), "u:r:code_protect:s0") &&
        !strncmp(p->domain, "u:r:installs:s0", sizeof p->domain))
        TRACE("FL_BIN_CALL native=%u delivery=%d\n", ((uint32_t)p->identity.self >> 27 & 3) == 1u,
              delivered);
    static _Atomic unsigned pin_calls;
    if (!strcmp(guest_domain(), "u:r:pin_auth_host:s0") && atomic_fetch_add(&pin_calls, 1) < 64)
        TRACE("FL_PIN_CALL pid=%u from=%u code=%x bytes=%lu objects=%lu delivery=%d\n",
              pid, p->tx.pid, p->tx.code, p->tx.size, p->tx.offset_size / 8, delivered);
    if (!delivered && !strcmp(guest_domain(), "u:r:foundation:s0")) {
        if (!(p->tx.flags & 1) && !p->tx.code &&
            !strncmp(p->domain, "u:r:accountmgr:s0", sizeof p->domain)) {
            int matched = install_create_user(p->body, p->tx.size, p->tx.offset_size, p->tx.flags);
            TRACE("FL_ACCOUNT_DISPATCH pid=%u tid=%u create_user=%d\n", pid, fl_signal_reader(), matched);
            if (matched)
                install_begin(return_to, p->account_seq);
        }
        if (!strncmp(p->domain, "u:r:installs:s0", sizeof p->domain))
            install_reverse(p->tx.code, 0, p->body, p->tx.size);
    }
    return delivered;
}
// Called under the same guest gate as exchange(). Do not tear down a
// process-wide endpoint when just one of its loopers leaves. Reclaim only
// arena extents and oneway slots delivered to the exiting tid; buffers
// held by other threads stay live until their own BC_FREE_BUFFER.
void binder_thread_exit(void) {
    transaction_error = 0;
    install_replies = 0;
    if (looper == 0x630b && registered)
        registered--;
    looper = 0;
    discard_notices();
    completions = 0;
    for (;;) {
        signal_reply(reply_target, DEAD_REPLY);
        close_reply_pair(&reply, &reply_peer);
        if (!depth)
            break;
        finish_request(0);
    }
    finish_request(0);
    release_thread_buffers(fl_signal_reader());
    reply_id = request_flags = request_code = 0;
    last_sender = (struct binder_sender){0};
}

long binder_ioctl(unsigned long req, uintptr_t arg) {
    if (req == 0x40046208UL) {
        binder_thread_exit();
        return 0;
    }
    uint64_t fields[5];
    size_t bytes = sender_ioctl(req, fields);
    if (bytes) {
        if (__arch_copy_to_user((void *)arg, fields, bytes))
            return -14;
        if (req == 0xc0286220UL && rs_render_target(guest_domain()))
            sender_info_received(req, fl_session_binder_owner());
        return 0;
    }
    if (req == 0xc0046209UL) {
        const int protocol = 8;
        return __arch_copy_to_user((void *)arg, &protocol, 4) ? -14 : 0;
    }
    if (req == 0x40046205UL)
        return read_guest(&max_threads, arg, 4) ? -14 : 0;
    if (req == 0x40046207UL || req == 0x4018620dUL) {
        if (strcmp(exe_path, "/system/bin/samgr"))
            return -1;
        if (manager)
            return -16;
        if (req == 0x4018620dUL) {
            struct flat node;
            if (read_guest(&node, arg, sizeof node))
                return -14;
            secctx = !!(node.flags & 0x1000);
        }
        TRACE("FL_BINDER secctx=%d\n", secctx);
        manager = hub_endpoint("binder.context", 1);
        TRACE("FL_BINDER context=%u\n", !!manager);
        return manager ? 0 : -16;
    }
    if (req == 0xc0306201UL) {
        uint64_t io[6];
        if (read_guest(io, arg, sizeof io))
            return -14;
        struct received r __attribute__((cleanup(release_received))) = {0};
        staged_drop = 0;
        long status = exchange(io, &r);
        if (status) {
            unsigned pid, uid, gid, cmd = 0;
            guest_ids(&pid, &uid, &gid);
            if (io[1] + 4 <= io[0])
                read_guest(&cmd, io[2] + io[1], 4);
            static unsigned errors;
            if (looper && status != -EINTR) {
                static unsigned failures;
                unsigned n = ++failures;
                if (n <= 32 || !(n & (n - 1)))
                    TRACE("FL_LOOPER_ERR pid=%u tid=%u status=%ld cmd=%x watches=%u ms=%ld n=%u\n",
                          pid, fl_signal_reader(), status, cmd, watch_limit,
                          (long)(zx_clock_get_monotonic() / 1000000), n);
            }
            if (status != -EINTR && errors++ < 12)
                TRACE("FL_BINDER status=%ld pid=%u cmd=%x consumed=%lu/%lu\n", status, pid, cmd,
                      io[1], io[0]);
        }
        if (__arch_copy_to_user((void *)arg, io, sizeof io)) {
            report_receipt(&r, -EFAULT);
            // The receiver cannot observe read_consumed. Revoke the staged
            // descriptors (cleanup), free the arena extent, and unwind only
            // this incoming frame, preserving a suspended parent callback.
            if (r.allocation) {
                arena_free(&arena, r.allocation - 1);
                async_free((r.allocation - 1) / BINDER_UNIT);
            }
            if (r.spawned)
                requested = 0;
            if (r.incoming) {
                signal_reply(reply_target, FAILED_REPLY);
                finish_request(0);
            }
            return -14;
        }
        report_receipt(&r, 0);
        if (!status) {
            if (staged_drop) {
                static unsigned drops;
                unsigned count = ++drops;
                if (!(count & (count - 1))) {
                    unsigned pid, uid, gid;
                    guest_ids(&pid, &uid, &gid);
                    TRACE("FL_BINDER_DROP pid=%u mask=%u n=%u\n", pid, staged_drop, count);
                }
            }
            commit_drop();
            commit_notices(r.notices);
            completions -= r.completion;
        }
        if (!status && r.allocation) {
            unsigned unit = (r.allocation - 1) / BINDER_UNIT;
            buffer_leases[unit] = r.lease;
            buffer_owners[unit] = fl_signal_reader();
            r.lease = NULL;
            commit_sender(&r.sender);
#ifdef FL_QOS_ROUTING
            if (r.incoming)
                qos_caller_pid[depth] = r.sender.value.pid;
#endif
            r.installed = 0;
        }
        return status;
    }
    return -25;
}
