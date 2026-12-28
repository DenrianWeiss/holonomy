#pragma once
#include <zircon/types.h>
typedef struct {
    zx_koid_t koid;
    zx_rights_t rights;
} zx_info_handle_basic_t;
typedef struct {
    const void *wr_bytes;
    uint32_t wr_num_bytes;
    const zx_handle_t *wr_handles;
    uint32_t wr_num_handles;
    void *rd_bytes;
    uint32_t rd_num_bytes;
    zx_handle_t *rd_handles;
    uint32_t rd_num_handles;
} zx_channel_call_args_t;
zx_handle_t zx_vmar_root_self(void);
zx_time_t zx_clock_get_monotonic(void);
zx_time_t zx_deadline_after(zx_time_t duration);
zx_status_t zx_vmo_create(uint64_t size, uint32_t options, zx_handle_t *out);
zx_status_t zx_vmo_get_size(zx_handle_t handle, uint64_t *size);
zx_status_t zx_object_get_info(zx_handle_t handle, uint32_t topic, void *buffer,
                               size_t buffer_size, size_t *actual, size_t *avail);
zx_status_t zx_handle_duplicate(zx_handle_t handle, zx_rights_t rights, zx_handle_t *out);
zx_status_t zx_handle_close(zx_handle_t handle);
static inline void zx_handle_close_many(const zx_handle_t *handles, uint32_t count) {
    for (uint32_t i = 0; i < count; ++i)
        if (handles[i])
            zx_handle_close(handles[i]);
}
zx_status_t zx_event_create(uint32_t options, zx_handle_t *out);
zx_status_t zx_object_signal(zx_handle_t handle, zx_signals_t clear, zx_signals_t set);
zx_status_t zx_object_wait_one(zx_handle_t handle, zx_signals_t signals,
                               zx_time_t deadline, zx_signals_t *observed);
zx_status_t zx_vmar_map(zx_handle_t vmar, zx_vm_option_t options, uint64_t vmar_offset,
                        zx_handle_t vmo, uint64_t vmo_offset, uint64_t length, uintptr_t *address);
zx_status_t zx_vmar_unmap(zx_handle_t vmar, uintptr_t address, uint64_t length);
zx_status_t zx_channel_call(zx_handle_t channel, uint32_t options, zx_time_t deadline,
                            const zx_channel_call_args_t *args, uint32_t *actual_bytes,
                            uint32_t *actual_handles);
