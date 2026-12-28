// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
// Linux 6.6 devfreq and Huawei dpu_res ddr_freq ABI used by composer_host DVFS
// and vendor init scripts. A real board may override the whole class; the
// software model keeps governor frequency votes in shared task slots.
long fl_board_devfreq_attr(const char *, int, char *, size_t) __attribute__((weak));
#define FL_DEVFREQ_PATHS(D,R,W,RW) \
    D("/sys/class/devfreq") \
    D("/sys/class/devfreq/ddrfreq") \
    D("/sys/class/devfreq/ddrfreq_latency") \
    D("/sys/class/devfreq/ddrfreq_up_threshold") \
    D("/sys/class/devfreq/l3c_devfreq") \
    D("/sys/class/devfreq/gpufreq") \
    D("/sys/class/devfreq/gpufreq/gpu_scene_aware") \
    D("/sys/class/graphics/dpu_res") \
    RW("/sys/class/graphics/dpu_res/ddr_freq") \
    R("/sys/class/devfreq/ddrfreq/ddr_bandwidth") \
    R("/sys/class/devfreq/ddrfreq/cur_freq") \
    R("/sys/class/devfreq/ddrfreq/available_frequencies") \
    RW("/sys/class/devfreq/ddrfreq/min_freq") \
    RW("/sys/class/devfreq/ddrfreq/max_freq") \
    RW("/sys/class/devfreq/ddrfreq_latency/min_freq") \
    RW("/sys/class/devfreq/ddrfreq_latency/max_freq") \
    RW("/sys/class/devfreq/ddrfreq_latency/perf_scen_select") \
    RW("/sys/class/devfreq/ddrfreq_latency/perf_scen_notify") \
    RW("/sys/class/devfreq/ddrfreq_up_threshold/min_freq") \
    RW("/sys/class/devfreq/ddrfreq_up_threshold/max_freq") \
    RW("/sys/class/devfreq/l3c_devfreq/max_freq") \
    RW("/sys/class/devfreq/l3c_devfreq/min_freq") \
    R("/sys/class/devfreq/l3c_devfreq/cur_freq") \
    RW("/sys/class/devfreq/gpufreq/max_freq") \
    RW("/sys/class/devfreq/gpufreq/min_freq") \
    R("/sys/class/devfreq/gpufreq/cur_freq") \
    R("/sys/class/devfreq/gpufreq/available_frequencies") \
    RW("/sys/class/devfreq/gpufreq/gpu_scene_aware/user_set_freq") \
    RW("/sys/class/devfreq/gpufreq/gpu_scene_aware/scene") \
    RW("/sys/class/devfreq/gpufreq/gpu_scene_aware/vfreq_enable") \
    W("/sys/class/devfreq/gpufreq/gpu_scene_aware/scene_para")
