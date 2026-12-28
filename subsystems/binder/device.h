#pragma once
#include <stddef.h>
#include <stdint.h>
long binder_ioctl(unsigned long request, uintptr_t arg);
// Consumes the VMO handle. Pass (0,0,0) when the receiver VMA closes.
void binder_mapping(uint32_t, uintptr_t, size_t);
void binder_thread_exit(void);
#ifdef FL_QOS_ROUTING
unsigned binder_qos_caller(unsigned *owner);
#endif
unsigned binder_install_sequence(void);
unsigned binder_install_replies(void);
const char *binder_take_hap_lookup(void);
unsigned binder_take_player_reset(void);
unsigned binder_take_codec_error(void);
#ifdef FL_CORE_IMAGES
unsigned binder_display_sample(int ioctl_call);
#endif
