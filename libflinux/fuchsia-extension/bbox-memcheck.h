// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <stddef.h>

// VOL_AL00 include/platform/linux/memcheck.h. The ioctl encodes no size.
#define BBOX_CMD_INFO 0xaf07u
#define BBOX_MEM_MAGIC 0x5377fefau
#define FL_VOLUME_BBOX 42u
#define BBOX_REPLY 64u
struct bbox_command {
    uint32_t magic, pid, command, type, limit, hard;
    int32_t copied;
    uint32_t pad;
    uint64_t offset, size, timestamp;
};
_Static_assert(sizeof(struct bbox_command) == 56 && offsetof(struct bbox_command, size) == 40,
               "arm64 cmd_info");
enum { BBOX_SET = 1, BBOX_GET, BBOX_DETAIL };
enum { BBOX_DMA = 16, BBOX_SLAB = 8192, BBOX_BUDDY = 16384, BBOX_RAB = 0x200001 };
// Neither a PID nor a pointer crosses this channel. There is no generic
// guest-to-kernel ioctl tunnel. Only system totals and global controls.
static inline int bbox_volume_valid(uint64_t id, uint64_t off, uint64_t len) {
    if (len != BBOX_REPLY)
        return 0;
    if (id == BBOX_SLAB || id == BBOX_BUDDY)
        return !off;
    return (id == BBOX_DMA || id == BBOX_RAB) && off <= UINT32_MAX;
}
static inline int bbox_authorized(unsigned uid, const char *domain, int set) {
    if (!uid)
        return 1;
    return domain && ((uid == 1201 && !strcmp(domain, "u:r:hiview:s0")) ||
                      (uid == 1111 && !strcmp(domain, "u:r:memmgrservice:s0")) ||
                      (!set && uid == 5528 && !strcmp(domain, "u:r:powermgr:s0")));
}
static inline int bbox_command_check(const struct bbox_command *c) {
    if (c->magic != BBOX_MEM_MAGIC || c->size <= sizeof *c || c->size > (10u << 20) ||
        !c->command || c->command > BBOX_DETAIL ||
        !(c->type & 0x0130f673u)) // VOL_AL00 process_get_cmd_info allowed type mask
        return -EINVAL;
    if (c->command == BBOX_GET && (c->type == BBOX_SLAB || c->type == BBOX_BUDDY))
        return 0;
    if (c->command == BBOX_SET && !c->hard &&
        ((c->type == BBOX_DMA && !c->pid) || c->type == BBOX_RAB))
        return 0;
    // Process detail, kill streams and hard thresholds require a guest
    // producer. Never interpret a guest PID as a DevHost process number.
    return -EOPNOTSUPP;
}
int hub_bbox_memcheck(unsigned type, unsigned limit, char reply[BBOX_REPLY]);
