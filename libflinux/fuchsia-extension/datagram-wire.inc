// SPDX-License-Identifier: GPL-2.0-only
// Private Zircon wire, used only by datagram_io in supervisors in the
// same boot. Keep the guest payload contiguous for HiLog. AF_UNIX sender
// address follows it, including sa_family_t and the pathname terminator.
// Abstract names carry embedded NULs. Unnamed records have no address.
struct datagram {
    uint32_t pid, uid, gid, addrlen;
    char data[];
};
_Static_assert(sizeof(struct datagram) == 16, "hub credential header");
enum { FL_UNIX_PATH_MAX = 108, FL_UNIX_ADDR_MAX = 2 + FL_UNIX_PATH_MAX + 1 };
static unsigned datagram_address_size(const void *source, unsigned n) {
    return n ? 2 + n + (*(const unsigned char *)source != 0) : 0;
}
static void datagram_append_address(struct datagram *packet, size_t bytes,
                                    const void *source, unsigned n) {
    packet->addrlen = datagram_address_size(source, n);
    if (!n)
        return;
    unsigned char *p = (unsigned char *)packet->data + bytes;
    p[0] = 1;
    p[1] = 0;
    memcpy(p + 2, source, n);
    if (p[2])
        p[2 + n] = 0;
}
static int datagram_payload(const struct datagram *packet, size_t size, size_t *bytes) {
    if (size < sizeof *packet || packet->addrlen > size - sizeof *packet ||
        packet->addrlen > FL_UNIX_ADDR_MAX)
        return -EIO;
    size_t n = size - sizeof *packet - packet->addrlen;
    if (packet->addrlen) {
        const char *p = packet->data + n;
        if (packet->addrlen < 3 || p[0] != 1 || p[1] ||
            (p[2] ? p[packet->addrlen - 1] != 0 : packet->addrlen > FL_UNIX_ADDR_MAX - 1))
            return -EIO;
    }
    *bytes = n;
    return 0;
}
