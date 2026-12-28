// SPDX-License-Identifier: GPL-2.0-only
// Wire layouts from VOL_AL00 dkmd_hiace_info.h.
// Copyright (c) Huawei Technologies Co., Ltd. 2023-2023. All rights reserved.
#pragma once
#include <stddef.h>
#include <stdint.h>

#define FL_DISP_SET_HIACE_HIST_CONFIG 0x400c4416u
#define FL_DISP_GET_HIACE_HIST 0x8b504417u
#define FL_DISP_SET_HIACE_LUT 0x47044418u
#define FL_DISP_WAKE_HIACE_HIST 0x40044419u

enum {
    HIACE_ENABLE = 0, HIACE_DISABLE = 1, HIACE_SINGLE = 2,
    HIACE_CAP_LOCAL = 1, HIACE_CAP_GLOBAL = 2, HIACE_CAP_FNA = 4,
    HIACE_VALID_LOCAL = 1, HIACE_VALID_GLOBAL = 4,
    HIACE_LUT_LOCAL_GAMMA = 1u << 0, HIACE_LUT_DETAIL_WEIGHT = 1u << 1,
    HIACE_LUT_LOG_LUMA = 1u << 2, HIACE_LUT_LUMA_GAMMA = 1u << 3,
    HIACE_LUT_MASK = HIACE_LUT_LOCAL_GAMMA | HIACE_LUT_DETAIL_WEIGHT | HIACE_LUT_LOG_LUMA | HIACE_LUT_LUMA_GAMMA,
    HIACE_BLOCKS = 6, HIACE_LOCAL_BINS = 16, HIACE_GLOBAL_BINS = 32,
    HIACE_DEFAULT_FOLD = 8,
};
struct fl_hiace_config { uint32_t status, caps, local_width; };
struct fl_hiace_hist {
    uint32_t local[36][16], global[32], saturation[32], fna[36], skin[36];
    uint32_t sum_saturation, valid, local_shift, local_width;
    uint32_t half_width, half_height, folding_mode, frame_index;
    uint32_t left, top, right, bottom;
};
struct fl_hiace_lut {
    uint32_t detail_weight[33], log_luma[63], luma_gamma[63], gamma[288];
    uint32_t update, enable;
};
_Static_assert(sizeof(struct fl_hiace_config) == 12 && sizeof(struct fl_hiace_hist) == 2896 &&
               offsetof(struct fl_hiace_hist, valid) == 2852 &&
               offsetof(struct fl_hiace_hist, frame_index) == 2876 &&
               sizeof(struct fl_hiace_lut) == 1796 && offsetof(struct fl_hiace_lut, log_luma) == 132 &&
               offsetof(struct fl_hiace_lut, luma_gamma) == 384 && offsetof(struct fl_hiace_lut, gamma) == 636 &&
               offsetof(struct fl_hiace_lut, update) == 1788 && offsetof(struct fl_hiace_lut, enable) == 1792,
               "DKMD HIACE ABI");
