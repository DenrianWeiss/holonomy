// SPDX-License-Identifier: GPL-2.0-only
// A single liblinux kthread owns both directions of the NIC. Only Ethernet
// frames cross this boundary. Linux owns addressing, routing and sockets.
#include "../virtio-block/net.h"
#include <errno.h>
#include "dhcp-frame.h"
static struct {
    int (*create)(const uint8_t *);
    int (*link)(int, int);
    int (*up)(int, int);
    int (*receive)(int, const void *, unsigned);
    int (*dequeue)(int, void *, unsigned);
    void (*destroy)(int);
    zx_handle_t event;
    uint8_t mac[6];
    int initial;
    atomic_int result;
} eth;

static void eth_trace(const char *stage, int rc, unsigned rx, unsigned tx, unsigned dropped) {
    char line[132];
    int n = snprintf(line, sizeof line, "FL_ETH %s rc=%d rx=%u tx=%u dropped=%u\n",
                     stage, rc, rx, tx, dropped);
    if (n > 0 && (size_t)n < sizeof line)
        zx_debug_write(line, n);
}

// Count only Ethernet protocol families, never addresses or payloads.
static void eth_counts(const char *dir, unsigned counts[4], const uint8_t *frame, size_t n) {
    if (n < 14)
        return;
    unsigned type = (unsigned)frame[12] << 8 | frame[13];
    unsigned slot = type == 0x806 ? 0 : type == 0x800 ? 1 : type == 0x86dd ? 2 : 3;
    unsigned count = ++counts[slot];
    if (!(count & (count - 1))) {
        char line[128];
        int len = snprintf(line, sizeof line, "FL_ETH_PROTO %s arp=%u ipv4=%u ipv6=%u other=%u\n",
                           dir, counts[0], counts[1], counts[2], counts[3]);
        if (len > 0 && (size_t)len < sizeof line)
            zx_debug_write(line, len);
    }
}

static int eth_worker(void *unused) {
    (void)unused;
    unsigned received[4] = {0}, sent_frames[4] = {0};
    unsigned rx = 0, tx = 0, dropped = 0, pending = 0, dhcp = 0;
    int id = eth.create(eth.mac), link = eth.initial;
    int rc = id > 0 ? eth.link(id, link) : id ? id : -ENODEV;
    if (!rc)
        rc = eth.up(id, 1);
    eth_trace("register", rc ? rc : id, 0, 0, 0);
    atomic_store(&eth.result, rc ? rc : id);
    zx_object_signal(eth.event, 0, ZX_USER_SIGNAL_0);
    uint8_t input[FL_VNET_MAX], output[FL_VNET_MAX];
    zx_time_t check = 0;
    while (!rc) {
        zx_time_t now = zx_clock_get_monotonic();
        if (now >= check) {
            uint8_t mac[6];
            int status = fl_vnet_info(mac);
            if (status < 0 || memcmp(mac, eth.mac, sizeof mac)) {
                rc = status < 0 ? status : -ENODEV;
                break;
            }
            if (status != link) {
                if (!status && pending) {
                    pending = 0;
                    ++dropped;
                }
                link = status;
                rc = eth.link(id, link);
                eth_trace("link", rc ? rc : link, rx, tx, dropped);
                if (rc)
                    break;
            }
            check = now + 250000000;
        }
        unsigned budget = 64;
        while (link && budget) {
            int n = fl_vnet_rx(input, sizeof input);
            if (n == -EMSGSIZE || n == -EPROTO)
                ++dropped;
            else if (n < 0) {
                rc = n;
                break;
            } else if (n && eth.receive(id, input, n))
                ++dropped;
            else if (n) {
                ++rx;
                eth_counts("in", received, input, n);
                unsigned options, kind = fl_dhcp_options(input, n, &options);
                if (kind && dhcp < 32) {
                    eth_trace("dhcp-in", kind, rx, tx, dropped);
                    if (kind == 2 || kind == 5) {
                        char line[96];
                        int len = snprintf(line, sizeof line,
                            "FL_DHCP_OPTIONS kind=%u mask=%d router=%d dns=%d routes=%d\n",
                            kind, !!(options & FL_DHCP_MASK), !!(options & FL_DHCP_ROUTER),
                            !!(options & FL_DHCP_DNS), !!(options & FL_DHCP_ROUTES));
                        if (len > 0 && (size_t)len < sizeof line)
                            zx_debug_write(line, len);
                    }
                    ++dhcp;
                }
                if (!(rx & (rx - 1)))
                    eth_trace("receive", 0, rx, tx, dropped);
            }
            if (!pending) {
                int len = eth.dequeue(id, output, sizeof output);
                if (len > 0)
                    pending = len;
                else if (len < 0 && len != -EAGAIN) {
                    rc = len;
                    break;
                }
            }
            int sent = pending ? fl_vnet_tx(output, pending) : 0;
            if (sent < 0 || (sent && (unsigned)sent != pending)) {
                rc = sent < 0 ? sent : -EIO;
                break;
            }
            if (sent) {
                pending = 0;
                ++tx;
                eth_counts("out", sent_frames, output, sent);
                unsigned kind = fl_dhcp_kind(output, sent);
                if (kind && dhcp < 32) {
                    eth_trace("dhcp-out", kind, rx, tx, dropped);
                    ++dhcp;
                }
                if (!(tx & (tx - 1)))
                    eth_trace("transmit", 0, rx, tx, dropped);
            }
            if (!n && !sent)
                break;
            --budget;
        }
        zx_duration_t idle = !link ? 100000000 : budget == 64 ? 2000000 : budget ? 100000 : 0;
        if (zx_object_wait_one(eth.event, ZX_USER_SIGNAL_1, zx_deadline_after(idle), NULL)
            != ZX_ERR_TIMED_OUT)
            break;
    }
    if (id > 0)
        eth.destroy(id);
    // The virtio trace socket is destroyed immediately after the join.
    // Put this last record on the synchronous console before releasing DMA.
#ifdef FL_TRACE_PORT_ENABLED
    extern zx_status_t __real_zx_debug_write(const char *, size_t);
    char line[132];
    int n = snprintf(line, sizeof line, "FL_ETH stop rc=%d rx=%u tx=%u dropped=%u\n", rc, rx, tx, dropped);
    if (n > 0 && (size_t)n < sizeof line)
        __real_zx_debug_write(line, n);
#else
    eth_trace("stop", rc, rx, tx, dropped);
#endif
    zx_object_signal(eth.event, 0, ZX_USER_SIGNAL_2);
    return 0;
}

// Do not release pinned device memory on a failed join.
int fl_ethernet_stop(void) {
    if (!eth.event)
        return 0;
    zx_object_signal(eth.event, 0, ZX_USER_SIGNAL_1);
    int rc = zx_object_wait_one(eth.event, ZX_USER_SIGNAL_2, zx_deadline_after(3000000000LL), NULL);
    if (!rc) {
        zx_handle_close(eth.event);
        eth.event = 0;
    }
    return rc;
}

static int eth_start(void *core) {
    eth.initial = fl_vnet_info(eth.mac);
    if (eth.initial < 0)
        return eth.initial == -ENODEV ? 0 : eth.initial;
    eth.create = dlsym(core, "fl_eth_register");
    eth.link = dlsym(core, "fl_eth_link");
    eth.up = dlsym(core, "fl_eth_up");
    eth.receive = dlsym(core, "fl_eth_rx");
    eth.dequeue = dlsym(core, "fl_eth_tx");
    eth.destroy = dlsym(core, "fl_eth_unregister");
    if (!eth.create || !eth.link || !eth.up || !eth.receive || !eth.dequeue || !eth.destroy)
        return -ENOSYS;
    if (zx_event_create(0, &eth.event))
        return -ENOMEM;
    int pid = k.kernel_thread(eth_worker, NULL, "fl-eth", 0);
    if (pid <= 0) {
        zx_handle_close(eth.event);
        eth.event = 0;
        return -EAGAIN;
    }
    int rc = zx_object_wait_one(eth.event, ZX_USER_SIGNAL_0, zx_deadline_after(5000000000LL), NULL);
    if (rc)
        zx_object_signal(eth.event, 0, ZX_USER_SIGNAL_1);
    int result = atomic_load(&eth.result);
    return rc ? rc : result > 0 ? 0 : result;
}
