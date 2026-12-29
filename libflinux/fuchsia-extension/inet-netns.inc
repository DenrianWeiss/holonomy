// SPDX-License-Identifier: GPL-2.0-only
// Namespace IDs are session generations, unique for the lifetime of this VM.
// A kernel socket does not hold a normal userspace reference to its net.
// Retain the namespace even between opens and across SCM_RIGHTS/fork aliases.
struct inet_netns {
    struct inet_netns *next;
    unsigned id;
    void *net;
};
static struct inet_netns *inet_domains;
static pthread_mutex_t inet_domain_lock = PTHREAD_MUTEX_INITIALIZER;

static int inet_socket_net(unsigned id, void **out) {
    *out = NULL;
    if (!id) {
        *out = k.init_net;
        return 0;
    }
    // Missing NET_NS support must never attach a private socket to eth0.
    if (!k.copy_net_ns || !k.init_user_ns)
        return -INET_ENOSYS;
    pthread_mutex_lock(&inet_domain_lock);
    for (struct inet_netns *d = inet_domains; d; d = d->next) {
        if (d->id == id) {
            *out = d->net;
            pthread_mutex_unlock(&inet_domain_lock);
            return 0;
        }
    }
    struct inet_netns *d = malloc(sizeof *d);
    int rc = -INET_ENOMEM;
    if (d) {
        // Linux creates only a down lo. Neither the virtio device nor
        // the host's addresses, routes or netlink groups are inherited.
        void *net = k.copy_net_ns(0x40000000UL, k.init_user_ns, k.init_net);
        if (net && !is_err_ptr(net) && net != k.init_net) {
            *d = (struct inet_netns){inet_domains, id, net};
            inet_domains = d;
            *out = net;
            rc = 0;
        } else {
            if (is_err_ptr(net))
                rc = (int)(intptr_t)net;
            else if (net)
                rc = -INET_ENOSYS;
            free(d);
        }
    }
    pthread_mutex_unlock(&inet_domain_lock);
    char line[80];
    int n = snprintf(line, sizeof line, "FL_INET_NETNS id=%u rc=%d\n", id, rc);
    if (n > 0 && (size_t)n < sizeof line)
        zx_debug_write(line, n);
    return rc;
}
