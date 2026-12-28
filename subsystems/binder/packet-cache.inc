// SPDX-License-Identifier: GPL-2.0-only
// One exchange owns the packet until all its send and receive paths finish.
// The process gate serializes checkout and return, but not the intervening
// wait. Never keep a pointer to an in-flight packet on the free list.
struct packet_scratch {
    struct packet wire;
    size_t touched;
};
static struct packet_scratch *idle_packets[2];
static unsigned packet_count;

static struct packet_scratch *packet_acquire(void) {
    struct packet_scratch *s = packet_count ? idle_packets[--packet_count] : malloc(sizeof *s);
    if (s)
        s->touched = offsetof(struct packet, body);
    return s;
}

static void packet_touch(struct packet_scratch *s, size_t size) {
    if (size > sizeof s->wire)
        size = sizeof s->wire;
    if (size > s->touched)
        s->touched = size;
}

static void packet_return(struct packet_scratch **ptr) {
    struct packet_scratch *s = *ptr;
    if (!s)
        return;
    // Includes partial copy faults, abandoned calls and earlier, larger
    // commands in a batch. Do not fault in the unused tail of a 240 KiB packet.
    memset(&s->wire, 0, s->touched);
    if (packet_count < sizeof idle_packets / sizeof idle_packets[0])
        idle_packets[packet_count++] = s;
    else
        free(s);
}
