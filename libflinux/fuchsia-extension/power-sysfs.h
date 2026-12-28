// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <stddef.h>
// Each optional provider owns its full class. Its input on store is a
// NUL-terminated copy with the exact sysfs count. show gets a page and
// returns the number of bytes filled. Negative Linux errno is preserved.
long fl_board_power_attr(const char *, int, char *, size_t) __attribute__((weak));
long fl_board_sensor_attr(const char *, int, char *, size_t) __attribute__((weak));
#define FL_SENSOR_PATHS(D,R,W,s,b) \
    D("/sys/class/sensors/" s "_sensor") \
    W("/sys/class/sensors/" s "_sensor/enable") W("/sys/class/sensors/" s "_sensor/set_delay") \
    R("/sys/class/sensors/" s "_sensor/info") W("/sys/class/sensors/" s "_sensor/get_data") \
    W("/sys/class/sensors/" s "_sensor/self_test") R("/sys/class/sensors/" s "_sensor/self_test_timeout") \
    W("/sys/class/sensors/" s "_sensor/calibrate") R("/sys/class/sensors/" s "_sensor/calibrate_timeout") \
    R("/sys/class/sensors/" s "_sensor/get_sensor_id") \
    R("/sys/class/sensors/" s "_sensor/" b "_sensorlist_info") \
    W("/sys/devices/platform/huawei_sensor/" s "_enable") \
    W("/sys/devices/platform/huawei_sensor/" s "_setdelay") \
    R("/sys/devices/platform/huawei_sensor/" s "_info") \
    W("/sys/devices/platform/huawei_sensor/" s "_selfTest") \
    W("/sys/devices/platform/huawei_sensor/" s "_calibrate")
#define FL_PSU_SOURCE(D,R,W,s) \
    D("/sys/class/power_supply/" s) R("/sys/class/power_supply/" s "/type") \
    R("/sys/class/power_supply/" s "/online") R("/sys/class/power_supply/" s "/voltage_now") \
    R("/sys/class/power_supply/" s "/current_now") R("/sys/class/power_supply/" s "/voltage_max") \
    R("/sys/class/power_supply/" s "/current_max") W("/sys/class/power_supply/" s "/uevent")
// A board build may define FL_BOARD_POWER_PATHS(D,R,W) in its
// platform header to register extra chip-specific attributes.
#ifndef FL_BOARD_POWER_PATHS
#define FL_BOARD_POWER_PATHS(D,R,W)
#endif
#define FL_COLOR_PATHS(D,R,W,cls,prefix) \
    D("/sys/class/" cls) D("/sys/class/" cls "/color_sensor") \
    R("/sys/class/" cls "/color_sensor/" prefix "color_name") \
    R("/sys/class/" cls "/color_sensor/" prefix "color_algo") \
    R("/sys/class/" cls "/color_sensor/" prefix "report_type") \
    W("/sys/class/" cls "/color_sensor/" prefix "color_enable") \
    R("/sys/class/" cls "/color_sensor/" prefix "color_data_len") \
    R("/sys/class/" cls "/color_sensor/" prefix "color_data") \
    W("/sys/class/" cls "/color_sensor/" prefix "flicker_enable") \
    R("/sys/class/" cls "/color_sensor/" prefix "flicker_data_len") \
    R("/sys/class/" cls "/color_sensor/" prefix "flicker_data_host") \
    R("/sys/class/" cls "/color_sensor/" prefix "flicker_data")
#define FL_POWER_PATHS(D,R,W) \
    FL_BOARD_POWER_PATHS(D,R,W) \
    FL_COLOR_PATHS(D,R,W,"ap_sensor","") FL_COLOR_PATHS(D,R,W,"kk_sensor","kk_") \
    W("/sys/class/kk_sensor/color_sensor/kk_power_on") R("/sys/class/kk_sensor/color_sensor/kk_flk_freq") \
    D("/sys/devices") D("/sys/devices/platform") D("/sys/devices/virtual") \
    D("/sys/devices/platform/huawei_sensor") D("/sys/class/sensors") \
    FL_SENSOR_PATHS(D,R,W,"acc","acc") FL_SENSOR_PATHS(D,R,W,"acc1","acc1") \
    FL_SENSOR_PATHS(D,R,W,"acc2","acc2") FL_SENSOR_PATHS(D,R,W,"gyro","gyro") \
    FL_SENSOR_PATHS(D,R,W,"gyro1","gyro1") FL_SENSOR_PATHS(D,R,W,"gyro2","gyro2") \
    FL_SENSOR_PATHS(D,R,W,"mag","mag") FL_SENSOR_PATHS(D,R,W,"mag1","mag") \
    FL_SENSOR_PATHS(D,R,W,"als","als") FL_SENSOR_PATHS(D,R,W,"als1","als") \
    FL_SENSOR_PATHS(D,R,W,"ps","ps") FL_SENSOR_PATHS(D,R,W,"ps1","ps") \
    FL_SENSOR_PATHS(D,R,W,"airpress","airpress") \
    FL_SENSOR_PATHS(D,R,W,"cap_prox","cap_prox") FL_SENSOR_PATHS(D,R,W,"cap_prox1","cap_prox") \
    R("/sys/class/sensors/airpress_sensor/read_airpress") R("/sys/devices/platform/huawei_sensor/read_airpress") \
    R("/sys/class/sensors/mag_sensor/calibrate_method") R("/sys/class/sensors/mag1_sensor/calibrate_method") \
    D("/sys/class/power_supply") FL_PSU_SOURCE(D,R,W,"AC") FL_PSU_SOURCE(D,R,W,"USB") \
    FL_PSU_SOURCE(D,R,W,"Wireless") D("/sys/class/power_supply/Battery") \
    R("/sys/class/power_supply/Battery/type") W("/sys/class/power_supply/Battery/uevent") \
    R("/sys/class/power_supply/Battery/status") R("/sys/class/power_supply/Battery/health") \
    R("/sys/class/power_supply/Battery/present") R("/sys/class/power_supply/Battery/technology") \
    R("/sys/class/power_supply/Battery/capacity") R("/sys/class/power_supply/Battery/capacity_level") \
    R("/sys/class/power_supply/Battery/voltage_now") R("/sys/class/power_supply/Battery/voltage_avg") \
    R("/sys/class/power_supply/Battery/voltage_max_design") R("/sys/class/power_supply/Battery/voltage_min_design") \
    R("/sys/class/power_supply/Battery/current_now") R("/sys/class/power_supply/Battery/current_avg") \
    R("/sys/class/power_supply/Battery/charge_counter") R("/sys/class/power_supply/Battery/charge_now") \
    R("/sys/class/power_supply/Battery/charge_full_design") R("/sys/class/power_supply/Battery/charge_full") \
    R("/sys/class/power_supply/Battery/temp") R("/sys/class/power_supply/Battery/model_name") \
    R("/sys/class/power_supply/Battery/time_to_empty_now") R("/sys/class/power_supply/Battery/time_to_full_now") \
    R("/sys/class/power_supply/Battery/power_now") W("/sys/class/power_supply/Battery/input_current_limit") \
    D("/sys/class/hw_power") D("/sys/class/hw_power/interface") \
    W("/sys/class/hw_power/interface/enable_charger") W("/sys/class/hw_power/interface/iin_limit") \
    W("/sys/class/hw_power/interface/ichg_limit") W("/sys/class/hw_power/interface/ichg_ratio") \
    W("/sys/class/hw_power/interface/iin_thermal") W("/sys/class/hw_power/interface/iin_thermal_all") \
    W("/sys/class/hw_power/interface/ichg_thermal") W("/sys/class/hw_power/interface/adap_volt") \
    W("/sys/class/hw_power/interface/vterm_dec") R("/sys/class/hw_power/interface/ibus") \
    R("/sys/class/hw_power/interface/vbus") D("/sys/class/hw_power/soc_control") \
    W("/sys/class/hw_power/soc_control/control") W("/sys/class/hw_power/soc_control/strategy") \
    D("/sys/class/hw_power/charger") D("/sys/class/hw_power/charger/charge_data") \
    W("/sys/class/hw_power/charger/charge_data/iin_thermal") W("/sys/class/hw_power/charger/charge_data/ichg_thermal") \
    W("/sys/class/hw_power/charger/charge_data/iin_runningtest") W("/sys/class/hw_power/charger/charge_data/ichg_runningtest") \
    W("/sys/class/hw_power/charger/charge_data/adaptor_voltage") W("/sys/class/hw_power/charger/charge_data/inputcurrent") \
    W("/sys/class/hw_power/charger/charge_data/regulation_voltage") W("/sys/class/hw_power/charger/charge_data/enable_hiz") \
    W("/sys/class/hw_power/charger/charge_data/enable_charger") R("/sys/class/hw_power/charger/charge_data/charger_online") \
    R("/sys/class/hw_power/charger/charge_data/voltage_sys") R("/sys/class/hw_power/charger/charge_data/charge_done_status") \
    R("/sys/class/hw_power/charger/charge_data/ibus") R("/sys/class/hw_power/charger/charge_data/vbus") \
    D("/sys/class/hw_power/power_ui") R("/sys/class/hw_power/power_ui/cable_type") \
    R("/sys/class/hw_power/power_ui/max_power") R("/sys/class/hw_power/power_ui/display_max_power") \
    R("/sys/class/hw_power/power_ui/inner_max_power") W("/sys/class/hw_power/power_ui/water_status") \
    W("/sys/class/hw_power/power_ui/heating_status") W("/sys/class/hw_power/power_ui/icon_type") \
    D("/sys/class/hw_power/soc_decimal") W("/sys/class/hw_power/soc_decimal/start") \
    R("/sys/class/hw_power/soc_decimal/soc") R("/sys/class/hw_power/soc_decimal/level") \
    D("/sys/class/hw_power/battery") D("/sys/class/hw_power/battery/battery_info_storage") \
    R("/sys/class/hw_power/battery/battery_info_storage/batt_num") \
    R("/sys/class/hw_power/battery/battery_info_storage/real_soh") W("/sys/class/hw_power/battery/battery_info_storage/ui_soh") \
    W("/sys/class/hw_power/battery/battery_info_storage/hvy_usr_ssoc_rec") \
    W("/sys/class/hw_power/battery/battery_info_storage/hvy_usr_vbat_rec") \
    D("/sys/devices/virtual/hw_power") D("/sys/devices/virtual/hw_power/vbus") \
    R("/sys/devices/virtual/hw_power/vbus/connect_state") D("/sys/devices/virtual/hw_power/bq_bci") \
    W("/sys/devices/virtual/hw_power/bq_bci/capacity_dec_start_event") \
    D("/sys/class/flinux_power") W("/sys/class/flinux_power/online") W("/sys/class/flinux_power/capacity")
