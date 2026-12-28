#pragma once
#include <stdint.h>
#include <stddef.h>
#include <zircon/types.h>
#define DISKS 4
#define CHUNK (128u * 1024)
int disks_start(void);
int disk_read(unsigned disk, uint64_t offset, void *dst, size_t count);
uint64_t disk_size(unsigned disk);
int pager_start(zx_handle_t *);
#ifdef FL_CORE_LAUNCH
void pager_package_range(unsigned shard, uint64_t start, uint64_t length);
zx_handle_t pager_audit_event(void);
void pager_pressure(uint64_t free_bytes);
void pager_age(unsigned tick);
#endif

#ifdef FL_TEE_PORT
// Launcher thread only. Single request at a time, no framing or retries.
int tee_port_call(const void *tx, size_t txlen, void *rx, size_t rxlen);
int tee_port_stop(void);
#endif

static inline uint64_t disk_limit(unsigned disk) {
    return disk == DISKS - 1 ? (1UL << 34) : (1UL << 32);
}

#ifdef FL_VIRTGPU
// Valid only until the single queue owner submits another request.
int disk_read_view(unsigned disk, uint64_t offset, const void **data, size_t count);
int disks_stop(void);
int pager_stop(void);
uint64_t pager_committed_bytes(void);
int fl_virtgpu_stop(void);
#endif
