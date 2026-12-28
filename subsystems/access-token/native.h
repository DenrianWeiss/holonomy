#pragma once
#include <stdint.h>
long native_ioctl(unsigned cmd, uintptr_t arg);
uint64_t native_id(void);
uint64_t native_first_id(void);
int native_inherit(uint64_t id, uint64_t first, int spawner);
int native_spawner(void);
int native_hap_transition(void);
void native_finish_transition(void);
