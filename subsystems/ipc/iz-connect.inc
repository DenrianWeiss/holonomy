// SPDX-License-Identifier: GPL-2.0-only
// Only the initial registry owns the broker. Child requests carry the
// supervisor's current credentials, never a guest-specified role mask.
#include "../../izirconee/include/volume.h"
#include <zircon/processargs.h>
enum { HUB_IZ_CONNECT = -93 };
static zx_handle_t iz_broker;
static zx_handle_t iz_endpoint(unsigned roles) {
    zx_handle_t local, remote;
    if (zx_channel_create(0, &local, &remote))
        return 0;
    if (zx_channel_write(iz_broker, 0, &roles, sizeof roles, &remote, 1)) {
        zx_handle_close(local);
        return 0;
    }
    return local;
}
static void iz_reply(zx_handle_t server, struct directory_peer *client, const struct request *msg) {
    const struct peer_info *p = &msg->peer;
    zx_handle_t ch = 0;
    if (p->ids[0] > 1 && p->ids[0] < FL_PID_LIMIT && !p->domain[127]) {
        unsigned roles = 64;
        if (p->ids[1] == 1113 && !strcmp(p->domain, "u:r:pin_auth_host:s0"))
            roles |= 8;
        if (p->ids[1] == 6668 && !strcmp(p->domain, "u:r:teecd:s0"))
            roles |= IZ_ROLE_REGISTER;
        if (p->ids[1] == 6668 && !strcmp(p->domain, "u:r:cadaemon:s0"))
            roles |= 16 | IZ_ROLE_REGISTER;
        for (unsigned domain = 1; domain <= 3; domain++) {
            if (!service_identity(p, domain))
                continue;
            zx_koid_t publisher;
            mtx_lock(&gate);
            int permitted = !service_begin(server, client, p, domain, &publisher);
            mtx_unlock(&gate);
            if (permitted && service_current(client, p, domain, publisher))
                roles |= domain == 1 ? 2 : domain == 2 ? 4 : 32;
        }
        ch = iz_endpoint(roles);
        char line[128];
        int n = snprintf(line, sizeof line, "FL_IZ_CONNECT pid=%u uid=%u roles=%x ok=%u\n",
                         p->ids[0], p->ids[1], roles, !!ch);
        if (n > 0 && (size_t)n < sizeof line)
            zx_debug_write(line, n);
    }
    zx_channel_write(server, 0, &msg->txid, sizeof msg->txid, &ch, !!ch);
}
static zx_handle_t iz_connect(void) {
    if (iz_broker)
        return iz_endpoint(IZ_ROLE_FBEX);
    if (!registry)
        return 0;
    struct request msg = {.bind = HUB_IZ_CONNECT};
    guest_ids(&msg.peer.ids[0], &msg.peer.ids[1], &msg.peer.ids[2]);
    const char *domain = guest_domain();
    if (!domain || strlen(domain) >= sizeof msg.peer.domain)
        return 0;
    strcpy(msg.peer.domain, domain);
    if (guest_real_uid() != msg.peer.ids[1])
        return 0;
    for (unsigned d = 1; d <= 3; d++)
        if (service_identity(&msg.peer, d) && !service_client(&msg.peer, d))
            return 0;
    zx_handle_t ch = 0;
    unsigned tx, bytes, nh;
    zx_channel_call_args_t a = {.wr_bytes = &msg,
                                .wr_num_bytes = sizeof msg,
                                .rd_bytes = &tx,
                                .rd_num_bytes = sizeof tx,
                                .rd_handles = &ch,
                                .rd_num_handles = 1};
    if (zx_channel_call(registry, 0, zx_deadline_after(8000000000LL), &a, &bytes, &nh))
        return 0;
    return ch;
}
bool fl_iz_active(void) { return true; }
int fl_iz_bind(void) {
    iz_broker = zx_take_startup_handle(PA_HND(PA_USER0, IZ_HUB_SLOT));
    return iz_bind_lazy(iz_connect);
}
