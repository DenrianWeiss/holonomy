// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stdatomic.h>
#include <stdint.h>
// Keep this structure pointer-free. It is shared by every supervisor in
// one boot. All-zero pages select a virtual battery at 80% on a 5 V DCP.
enum { FL_POWER_CLIENTS = 20, FL_SOC_CLIENTS = 10, FL_INPUT_SENSORS = 16 };
struct fl_sample_state {
    _Atomic uint32_t enabled, delay_ms, test;
    _Atomic uint64_t vector, correction, next_ms, pending;
};
struct fl_power_state {
    _Atomic uint64_t reservoir;
    _Atomic uint32_t offline, hiz, suspend, voltage, regulation, thermal_in, thermal_charge;
    _Atomic uint32_t test_in, test_charge, input, voltage_drop, ratio, ui_soh, heavy_soc, heavy_volt;
    _Atomic uint32_t strategy, decimal, current_cap, water, heating, icon;
    _Atomic uint32_t color[2], flicker[2], kk_on;
    _Atomic uint32_t disable_votes, in_votes[FL_POWER_CLIENTS], charge_votes[FL_POWER_CLIENTS];
    _Atomic uint32_t soc_votes[FL_SOC_CLIENTS];
    struct fl_sample_state sensor[FL_INPUT_SENSORS];
};
