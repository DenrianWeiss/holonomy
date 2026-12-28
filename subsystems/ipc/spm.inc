// SPDX-License-Identifier: GPL-2.0-only
#include "../access-token/spm-store.h"

enum { HUB_SPM = -65 };
struct spm_message { struct request req; struct spm_call call; };
struct spm_response { unsigned txid; int status; struct spm_call call; };
static struct spm_store spm_registry;

// OH AppSpawn rebuilds mount flags from GetPermissionsFromKernel after
// validating an SPM identity. Keep the active, revocable HAP bitmap as
// authority. A staged SPM record alone never grants a permission.
static int spm_spawn_permissions(const struct peer_info *peer, struct fl_permission_data *row) {
    if (peer->domain[sizeof peer->domain - 1] ||
        spm_role_of(peer->ids[0], peer->ids[1], peer->domain) <= SPM_SPAWN_BASE ||
        fl_is_boot_token(row->token))
        return -EACCES;
    mtx_lock(&gate);
    int rc = *spm_slot(&spm_registry, row->token)
                 ? fl_hap_record(&hap_permissions, row, 0, 0, 0) : -EACCES;
    mtx_unlock(&gate);
    return rc;
}

// The initial registry is owned by the boot's init runner. Its lifetime
// survives AccessTokenService/Spawn restarts but does not cross reboots.
static int spm_execute(const struct peer_info *p, struct spm_call *c) {
    if (p->domain[sizeof p->domain - 1])
        return -EACCES;
    unsigned role = spm_role_of(p->ids[0], p->ids[1], p->domain);
    mtx_lock(&gate);
    int rc = spm_apply(&spm_registry, role, c);
    mtx_unlock(&gate);
    return rc;
}
static void reply_spm(zx_handle_t server, struct spm_message *msg, unsigned bytes) {
    unsigned base = offsetof(struct spm_message, call.data);
    int write = msg->call.cmd == FL_SPM_ADD || msg->call.cmd == FL_SPM_SET;
    int n = write ? spm_layout(&msg->call.f) : 0;
    int rc = -EINVAL;
    if (n >= 0 && bytes == base + (unsigned)n)
        rc = spm_execute(&msg->req.peer, &msg->call);
    // Reuse the single request buffer. No guest-provided address is sent.
    unsigned txid = msg->req.txid;
    unsigned payload = 0;
    if (!rc) {
        payload = offsetof(struct spm_call, data);
        if (msg->call.cmd == FL_SPM_GET)
            payload += (unsigned)spm_layout(&msg->call.f);
    }
    unsigned off = offsetof(struct spm_response, call);
    unsigned char *buf = (unsigned char *)msg;
    memmove(buf + off, &msg->call, payload);
    memcpy(buf, &txid, sizeof txid);
    memcpy(buf + sizeof txid, &rc, sizeof rc);
    zx_channel_write(server, 0, buf, off + payload, NULL, 0);
}

int hub_spm(struct spm_call *c) {
    if (!registry)
        return -ENODEV;
    struct peer_info peer = {0};
    guest_ids(&peer.ids[0], &peer.ids[1], &peer.ids[2]);
    const char *domain = guest_domain();
    if (!domain || strlen(domain) >= sizeof peer.domain)
        return -EACCES;
    strcpy(peer.domain, domain);
    if (registry_owner && peer.ids[0] == 1)
        return spm_execute(&peer, c);
    int write = c->cmd == FL_SPM_ADD || c->cmd == FL_SPM_SET;
    int n = write ? spm_layout(&c->f) : 0;
    if (n < 0)
        return n;
    union { struct spm_message msg; struct spm_response reply; } *wire = malloc(sizeof *wire);
    if (!wire)
        return -ENOMEM;
    wire->msg.req = (struct request){.peer = peer, .bind = HUB_SPM};
    memcpy(&wire->msg.call, c, offsetof(struct spm_call, data) + n);
    zx_channel_call_args_t call = {.wr_bytes = &wire->msg,
        .wr_num_bytes = (unsigned)offsetof(struct spm_message, call.data) + (unsigned)n,
        .rd_bytes = &wire->reply, .rd_num_bytes = sizeof wire->reply};
    unsigned bytes = 0, handles = 0;
    int status = zx_channel_call(registry, 0, zx_deadline_after(2000000000LL), &call, &bytes, &handles);
    int rc = status == ZX_ERR_TIMED_OUT ? -ETIMEDOUT : -EIO;
    if (!status && !handles && bytes >= offsetof(struct spm_response, call)) {
        struct spm_response *r = &wire->reply;
        if (r->status < 0 && r->status >= -4095 && bytes == offsetof(struct spm_response, call))
            rc = r->status;
        else if (!r->status && bytes >= offsetof(struct spm_response, call.data) && r->call.cmd == c->cmd) {
            n = c->cmd == FL_SPM_GET ? spm_layout(&r->call.f) : 0;
            if (n >= 0 && bytes == offsetof(struct spm_response, call.data) + n) {
                memcpy(c, &r->call, offsetof(struct spm_call, data) + n);
                rc = 0;
            }
        }
    }
    free(wire);
    return rc;
}
