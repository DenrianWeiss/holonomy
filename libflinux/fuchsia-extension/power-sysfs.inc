// SPDX-License-Identifier: GPL-2.0-only
// Huawei VOL_AL00 7.0, Linux 6.6 drivers/hwpower/{cc_common_module,
// cc_hardware_monitor,cc_charger} and huawei_platform/inputhub/default.
// No host battery, serial numbers, identity, calibration certificates or
// host sensors are exposed to the guest.
#include "power-sysfs.h"
#include "power-state.h"
#include <errno.h>

#define FL_PREFIX(p,s) (!strncmp((p), (s), sizeof(s)-1))
static int fl_sensor_path(const char *p) {
    return FL_PREFIX(p, "/sys/class/ap_sensor/") || FL_PREFIX(p, "/sys/class/kk_sensor/") ||
           FL_PREFIX(p, "/sys/class/sar_sensor/") || FL_PREFIX(p, "/sys/class/sensors/") || FL_PREFIX(p, "/sys/devices/platform/huawei_sensor/");
}
static int power_attr_path(const char *p) {
    return fl_sensor_path(p) || FL_PREFIX(p, "/sys/class/hw_power/") ||
           FL_PREFIX(p, "/sys/class/power_supply/") || FL_PREFIX(p, "/sys/class/flinux_power/") ||
           FL_PREFIX(p, "/sys/devices/virtual/hw_power/") || FL_PREFIX(p, "/sys/devices/platform/huawei_batt_info/");
}
static int fl_power_words(char *s, char **words, int limit) {
    int n = 0;
    while (*s) {
        s += strspn(s, " \t\r\n");
        if (!*s)
            break;
        if (n == limit)
            return -EINVAL;
        words[n++] = s;
        s += strcspn(s, " \t\r\n");
        if (*s)
            *s++ = 0;
    }
    return n;
}
static int fl_power_num(const char *s, int min, int max, int *v) {
    char *end;
    long n = strtol(s, &end, 10);
    if (end == s || *end || n < min || n > max)
        return -EINVAL;
    *v = (int)n;
    return 0;
}

// Milliampere-seconds and monotonic seconds form one atomic snapshot.
// There is no poll thread. A sample accounts for elapsed charge before a
// configuration change. Repeated queries within a second don't lose time.
enum { FL_CELL_MAS = 5000 * 3600, FL_CHARGE_HOLD = 1u << 30 };
struct fl_meter {
    int online, charge, percent, mv, ma, vbus, ibus, max_input, max_charge;
    int low, high, enabled, temp;
};
static int fl_power_min(int a, unsigned limit) {
    return limit && limit < (unsigned)a ? (int)limit : a;
}
static int fl_power_vote(_Atomic uint32_t *v) {
    int result = 0;
    for (int i = 0; i < FL_POWER_CLIENTS; ++i) {
        unsigned x = atomic_load(v + i);
        if (x && (!result || x < (unsigned)result))
            result = (int)x;
    }
    return result;
}
static struct fl_meter fl_power_sample(struct fl_power_state *s, int set_pct) {
    struct fl_meter m = {.online = !s->offline, .low = 100, .high = 100};
    for (int i = 0; i < FL_SOC_CLIENTS; ++i) {
        uint32_t vote = atomic_load(&s->soc_votes[i]);
        if (vote) {
            m.enabled = 1;
            if ((int)(vote & 255) < m.low)
                m.low = vote & 255;
            if ((int)(vote >> 8) < m.high)
                m.high = vote >> 8;
        }
    }
    if (!m.enabled)
        m.low = 0;
    m.vbus = m.online ? (s->voltage == 9 ? 9000 : 5000) : 0;
    m.max_input = fl_power_min(2000, fl_power_vote(s->in_votes));
    m.max_input = fl_power_min(m.max_input, s->thermal_in);
    m.max_input = fl_power_min(m.max_input, s->test_in);
    m.max_input = fl_power_min(m.max_input, s->input);
    m.max_input = fl_power_min(m.max_input, s->current_cap);
    m.max_charge = fl_power_min(2000, fl_power_vote(s->charge_votes));
    m.max_charge = fl_power_min(m.max_charge, s->thermal_charge);
    m.max_charge = fl_power_min(m.max_charge, s->test_charge);
    m.max_charge = m.max_charge * (1000 - (int)s->ratio) / 1000;
    int load = 350;
    for (int i = 0; i < FL_INPUT_SENSORS; ++i)
        if (s->sensor[i].enabled)
            load += 2;
    for (int i = 0; i < 2; ++i)
        if (!i || s->kk_on)
            load += (s->color[i] ? 2 : 0) + (s->flicker[i] ? 4 : 0);
    int supplied = m.online && !s->hiz && !s->water;
    int vmax = fl_power_min(4200, s->regulation) - (int)s->voltage_drop;
    int capacity = vmax < 3300 ? 0 : (vmax - 3300) * (FL_CELL_MAS / 900);
    int target = m.high * (FL_CELL_MAS / 100);
    if (target > capacity)
        target = capacity;
    int at = m.max_input * m.vbus / 5000 - load;
    if (at > m.max_charge)
        at = m.max_charge;
    if (!supplied)
        at = -load;
    else if (at > 0 && (s->suspend || s->disable_votes))
        at = 0;
    uint64_t prev = atomic_load(&s->reservoir);
    for (;;) {
        uint32_t now = 1u + (uint32_t)(zx_clock_get_monotonic() / 1000000000);
        uint32_t elapsed = prev ? now - (uint32_t)(prev >> 32) : 0;
        int charge = prev ? (int)(prev & (FL_CHARGE_HOLD - 1)) : FL_CELL_MAS * 4 / 5;
        int hold = m.enabled && (prev & FL_CHARGE_HOLD) && charge > m.low * (FL_CELL_MAS / 100);
        int rate = at;
        if (rate > 0 && (hold || charge >= target))
            rate = m.enabled && !s->strategy && m.high < 100 ? -load : 0;
        int64_t next = charge + (int64_t)rate * elapsed;
        if (set_pct >= 0)
            next = set_pct * (FL_CELL_MAS / 100);
        else if (rate > 0 && next > target)
            next = target;
        if (next < 0)
            next = 0;
        m.charge = (int)next;
        if (m.charge <= m.low * (FL_CELL_MAS / 100))
            hold = 0;
        if (m.enabled && m.charge >= target)
            hold = 1;
        m.ma = at;
        if (at > 0 && (hold || m.charge >= target))
            m.ma = m.enabled && !s->strategy && m.high < 100 ? -load : 0;
        if (!m.charge && m.ma < 0)
            m.ma = 0;
        uint64_t stamp = ((uint64_t)now << 32) | m.charge | (hold ? FL_CHARGE_HOLD : 0);
        if (stamp == prev || atomic_compare_exchange_weak(&s->reservoir, &prev, stamp))
            break;
    }
    m.percent = m.charge / (FL_CELL_MAS / 100);
    m.mv = 3300 + m.charge / (FL_CELL_MAS / 900);
    m.temp = 250 + (m.ma > 0 ? m.ma / 100 : 0) + (s->heating ? 10 : 0);
    m.ibus = supplied ? (load + m.ma) * 5000 / m.vbus : 0;
    return m;
}
static long fl_power_supply(const char *path, const char *key, const struct fl_meter *m, char *buf) {
    const char *state = m->ma < 0 ? "Discharging" : m->ma > 0 ? "Charging" :
                        m->percent == 100 ? "Full" : "Not charging";
    if (!FL_PREFIX(path, "/sys/class/power_supply/Battery/")) {
        int ac = FL_PREFIX(path, "/sys/class/power_supply/AC/");
        const char *type = ac ? "Mains" : FL_PREFIX(path, "/sys/class/power_supply/USB/") ? "USB" : "Wireless";
        if (!strcmp(key, "type"))
            return snprintf(buf, 4096, "%s\n", type);
        if (!strcmp(key, "uevent"))
            return snprintf(buf, 4096, "POWER_SUPPLY_NAME=%s\nPOWER_SUPPLY_TYPE=%s\nPOWER_SUPPLY_ONLINE=%d\n"
                            "POWER_SUPPLY_VOLTAGE_NOW=%d\nPOWER_SUPPLY_CURRENT_NOW=%d\n",
                            ac ? "AC" : type, type, ac && m->online, ac ? m->vbus*1000 : 0, ac ? m->ibus*1000 : 0);
        int x = !strcmp(key, "online") ? m->online : !strcmp(key, "current_now") ? m->ibus*1000 :
                !strcmp(key, "voltage_now") ? m->vbus*1000 : !strcmp(key, "current_max") ? 2000000 : 9000000;
        return snprintf(buf, 4096, "%d\n", ac ? x : 0);
    }
    if (!strcmp(key, "uevent"))
        return snprintf(buf, 4096, "POWER_SUPPLY_NAME=Battery\nPOWER_SUPPLY_TYPE=Battery\n"
                        "POWER_SUPPLY_STATUS=%s\nPOWER_SUPPLY_HEALTH=Good\nPOWER_SUPPLY_PRESENT=1\n"
                        "POWER_SUPPLY_TECHNOLOGY=Li-ion\nPOWER_SUPPLY_CAPACITY=%d\nPOWER_SUPPLY_TEMP=%d\n"
                        "POWER_SUPPLY_VOLTAGE_NOW=%d\nPOWER_SUPPLY_CURRENT_NOW=%d\n"
                        "POWER_SUPPLY_CHARGE_COUNTER=%d\nPOWER_SUPPLY_CHARGE_FULL=5000000\n",
                        state, m->percent, m->temp, m->mv*1000, m->ma*1000, m->charge*5/18);
    const char *text = !strcmp(key, "status") ? state : !strcmp(key, "type") ? "Battery" :
        !strcmp(key, "health") ? "Good" : !strcmp(key, "model_name") ? "Zircon virtual cell" :
        !strcmp(key, "technology") ? "Li-ion" : !strcmp(key, "capacity_level") ?
        (m->percent == 100 ? "Full" : m->percent <= 5 ? "Critical" : m->percent <= 15 ? "Low" :
         m->percent >= 80 ? "High" : "Normal") : NULL;
    if (text)
        return snprintf(buf, 4096, "%s\n", text);
    int v;
    if (!strcmp(key, "present")) v = 1;
    else if (!strcmp(key, "temp")) v = m->temp;
    else if (!strcmp(key, "capacity")) v = m->percent;
    else if (!strcmp(key, "charge_now") || !strcmp(key, "charge_counter")) v = m->charge*5/18;
    else if (!strcmp(key, "charge_full") || !strcmp(key, "charge_full_design")) v = 5000000;
    else if (!strcmp(key, "voltage_now") || !strcmp(key, "voltage_avg")) v = m->mv*1000;
    else if (!strcmp(key, "current_now") || !strcmp(key, "current_avg")) v = m->ma*1000;
    else if (!strcmp(key, "input_current_limit")) v = m->max_input*1000;
    else if (!strcmp(key, "power_now")) v = m->ma*m->mv;
    else if (!strcmp(key, "voltage_max_design")) v = 4200000;
    else if (!strcmp(key, "voltage_min_design")) v = 3300000;
    else if (!strcmp(key, "time_to_empty_now") && m->ma < 0) v = m->charge / -m->ma;
    else if (!strcmp(key, "time_to_full_now") && m->ma > 0) v = (FL_CELL_MAS-m->charge) / m->ma;
    else return -ENODATA;
    return snprintf(buf, 4096, "%d\n", v);
}

static int fl_power_user(const char *name, int soc) {
    static const char *const clients[FL_POWER_CLIENTS] = {
        "default", "rc", "hidl", "healthd", "bms_limit", "charge_monitor", "atcmd", "thermal",
        "running", "fwk", "app", "shell", "kernel", "bsoh", "bms_heating", "bms_auth", "batt_ct",
        "rf", "game", "livecast"
    };
    static const char *const voters[FL_SOC_CLIENTS] = {
        "default", "rc", "hidl", "bms_soc", "shell", "cust", "demo", "bsoh", "batt_ct", "car"
    };
    for (int i = 0; i < (soc ? FL_SOC_CLIENTS : FL_POWER_CLIENTS); ++i)
        if (!strcmp(name, soc ? voters[i] : clients[i]))
            return i;
    return -1;
}
static int fl_power_store(struct fl_power_state *s, const char *path, const char *key, char *buf) {
    char *word[4];
    int n = fl_power_words(buf, word, 4), x;
    if (n < 1)
        return -EINVAL;
    fl_power_sample(s, -1);
    if (FL_PREFIX(path, "/sys/class/hw_power/soc_control/")) {
        int index = fl_power_user(word[0], 1);
        if (index < 0)
            return -EINVAL;
        if (!strcmp(key, "strategy")) {
            if (n != 2 || fl_power_num(word[1], 0, 2, &x))
                return -EINVAL;
            s->strategy = x;
        } else {
            int lo, hi;
            if (n != 4 || fl_power_num(word[1], 0, 1, &x) || fl_power_num(word[2], 0, 100, &lo) ||
                fl_power_num(word[3], 0, 100, &hi) || lo + 5 > hi)
                return -EINVAL;
            s->soc_votes[index] = x ? (hi << 8) | lo : 0;
        }
        return 0;
    }
    int iface = FL_PREFIX(path, "/sys/class/hw_power/interface/");
    int who = 0;
    if (iface) {
        if (n != 3 || (who = fl_power_user(word[0], 0)) < 0)
            return -EINVAL;
        if (strcmp(word[1], "all") && strcmp(word[1], "dcp"))
            return -ENODEV;
    } else if (n != 1)
        return -EINVAL;
    if (fl_power_num(word[n-1], 0, 2000000, &x))
        return -EINVAL;
    if (!strcmp(key, "capacity") && x <= 100) fl_power_sample(s, x);
    else if (!strcmp(key, "online") && x <= 1) s->offline = !x;
    else if (!strcmp(key, "input_current_limit") && x % 1000 == 0) s->current_cap = x / 1000;
    else if (!strcmp(key, "enable_charger") && x <= 1) {
        if (!iface) s->suspend = !x;
        else if (x) atomic_fetch_and(&s->disable_votes, ~(1u << who));
        else atomic_fetch_or(&s->disable_votes, 1u << who);
    } else if (!strcmp(key, "iin_limit") && x <= 2000) s->in_votes[who] = x;
    else if (!strcmp(key, "ichg_limit") && x <= 2000) s->charge_votes[who] = x;
    else if (!strcmp(key, "ichg_ratio") && x <= 1000) s->ratio = 1000-x;
    else if (!strcmp(key, "vterm_dec") && x <= 900) s->voltage_drop = x;
    else if (!strcmp(key, "enable_hiz") && x <= 1) s->hiz = x;
    else if ((!strcmp(key, "iin_thermal") || !strcmp(key, "iin_thermal_all")) && x <= 2000) s->thermal_in = x;
    else if (!strcmp(key, "ichg_thermal") && x <= 2000) s->thermal_charge = x;
    else if (!strcmp(key, "iin_runningtest") && x <= 2000) s->test_in = x;
    else if (!strcmp(key, "ichg_runningtest") && x <= 2000) s->test_charge = x;
    else if (!strcmp(key, "inputcurrent") && x <= 2000) s->input = x;
    else if (!strcmp(key, "regulation_voltage") && x >= 3300 && x <= 4200) s->regulation = x;
    else if ((!strcmp(key, "adaptor_voltage") || !strcmp(key, "adap_volt")) && (x == 5 || x == 9)) s->voltage = x;
    else if (!strcmp(key, "icon_type") && x <= 255) s->icon = x;
    else if (!strcmp(key, "water_status") && x <= 1) s->water = x;
    else if (!strcmp(key, "heating_status") && x <= 1) s->heating = x;
    else if (!strcmp(key, "ui_soh") && x <= 100) s->ui_soh = 100-x;
    else if (!strcmp(key, "hvy_usr_ssoc_rec") && x <= 100) s->heavy_soc = x;
    else if (!strcmp(key, "hvy_usr_vbat_rec") && x <= 5000) s->heavy_volt = x;
    else if ((!strcmp(key, "start") || !strcmp(key, "capacity_dec_start_event")) && x <= 1) s->decimal = x;
    else return -EINVAL;
    return 0;
}
static long fl_power_show(struct fl_power_state *s, const char *path, const char *key, char *buf) {
    struct fl_meter m = fl_power_sample(s, -1);
    if (FL_PREFIX(path, "/sys/class/power_supply/"))
        return fl_power_supply(path, key, &m, buf);
    int x;
    if (!strcmp(key, "control"))
        return snprintf(buf, 4096, "enable=%d, min_soc=%d, max_soc=%d\n", m.enabled, m.low, m.high);
    if (!strcmp(key, "strategy")) x = s->strategy;
    else if (!strcmp(key, "capacity")) x = m.percent;
    else if (!strcmp(key, "online") || !strcmp(key, "charger_online") ||
             !strcmp(key, "connect_state") || !strcmp(key, "cable_type")) x = m.online;
    else if (!strcmp(key, "enable_charger")) x = !s->disable_votes && !s->suspend;
    else if (!strcmp(key, "iin_limit")) x = fl_power_vote(s->in_votes);
    else if (!strcmp(key, "ichg_limit")) x = fl_power_vote(s->charge_votes);
    else if (!strcmp(key, "ichg_ratio")) x = 1000 - s->ratio;
    else if (!strcmp(key, "vterm_dec")) x = s->voltage_drop;
    else if (!strcmp(key, "ibus")) x = m.ibus;
    else if (!strcmp(key, "vbus")) x = m.vbus;
    else if (!strcmp(key, "voltage_sys")) x = m.mv*1000;
    else if (!strcmp(key, "charge_done_status")) x = m.percent == 100;
    else if (!strcmp(key, "enable_hiz")) x = s->hiz;
    else if (!strcmp(key, "iin_thermal") || !strcmp(key, "iin_thermal_all")) x = s->thermal_in;
    else if (!strcmp(key, "ichg_thermal")) x = s->thermal_charge;
    else if (!strcmp(key, "iin_runningtest")) x = s->test_in;
    else if (!strcmp(key, "ichg_runningtest")) x = s->test_charge;
    else if (!strcmp(key, "inputcurrent")) x = s->input;
    else if (!strcmp(key, "regulation_voltage")) x = fl_power_min(4200,s->regulation);
    else if (!strcmp(key, "adaptor_voltage") || !strcmp(key, "adap_volt")) x = s->voltage == 9 ? 9 : 5;
    else if (!strcmp(key, "icon_type")) x = s->icon;
    else if (!strcmp(key, "water_status")) x = s->water;
    else if (!strcmp(key, "heating_status")) x = s->heating;
    else if (!strcmp(key, "max_power") || !strcmp(key, "inner_max_power") ||
             !strcmp(key, "display_max_power")) x = m.vbus*2;
    else if (!strcmp(key, "batt_num")) x = 1;
    else if (!strcmp(key, "real_soh")) x = 100;
    else if (!strcmp(key, "ui_soh")) x = 100 - s->ui_soh;
    else if (!strcmp(key, "hvy_usr_ssoc_rec")) x = s->heavy_soc;
    else if (!strcmp(key, "hvy_usr_vbat_rec")) x = s->heavy_volt;
    else if (!strcmp(key, "start") || !strcmp(key, "capacity_dec_start_event")) x = s->decimal;
    else if (!strcmp(key, "soc")) x = s->decimal ? m.charge / (FL_CELL_MAS/10000) : m.percent*100;
    else if (!strcmp(key, "level")) x = s->decimal ? 0 : -1;
    else return -EOPNOTSUPP;
    return snprintf(buf, 4096, FL_PREFIX(path, "/sys/class/hw_power/interface/") ? "dcp %d\n" : "%d\n", x);
}

// sensor_feima.c emits tab-separated decimal values from get_data and a
// binary sensor_detect.h sensorlist_info. The profile is a stationary
// device face-up at sea level. get_data accepts injected raw MCU units.
struct fl_sensor_spec {
    const char *name;
    int count, range, rest[3], divisor;
};
static const struct fl_sensor_spec fl_sensors[] = {
    {"acc",3,16000,{0,0,1000},1000}, {"acc1",3,16000,{0,0,1000},1000},
    {"acc2",3,16000,{0,0,1000},1000}, {"gyro",3,2000,{0},1},
    {"gyro1",3,2000,{0},1}, {"gyro2",3,2000,{0},1},
    {"mag",3,2000,{0,25,-40},1}, {"mag1",3,2000,{0,25,-40},1},
    {"als",1,200000,{300},10}, {"als1",1,200000,{300},10},
    {"ps",1,100,{5},1}, {"ps1",1,100,{5},1}, {"airpress",1,120000,{101325},1},
    {"cap_prox",1,65535,{0},1}, {"cap_prox1",1,65535,{0},1}
};
_Static_assert(sizeof fl_sensors / sizeof *fl_sensors <= FL_INPUT_SENSORS, "sensor state slots");
struct fl_sensor_info {
    char name[50], vendor[50];
    int32_t version, range, resolution, power, min_delay, fifo_reserved, fifo_max, max_delay;
    uint32_t flags;
};
_Static_assert(sizeof(struct fl_sensor_info) == 136, "Huawei sensorlist_info");
static uint64_t fl_sample_pack(const int v[3]) {
    uint64_t result = 1ULL << 63;
    for (unsigned j = 0; j < 3; ++j)
        result |= (uint64_t)(v[j] & 0xfffff) << (j*20);
    return result;
}
static int fl_sample_axis(uint64_t v, int axis) {
    return (int)(((v >> (axis*20)) & 0xfffff) ^ 0x80000) - 0x80000;
}
// color_sensor.c exposes a fixed 14-word packet. Word zero is the
// active channel count. The virtual light is neutral, with no IR or
// modulation. An ALS injection affects both the color and flicker views.
static uint64_t fl_sensor_sample(struct fl_sample_state *a, int index, uint64_t now) {
    unsigned delay = atomic_load(&a->delay_ms);
    if (now >= atomic_load(&a->next_ms)) {
        uint64_t pending = atomic_exchange(&a->pending, 0);
        if (pending) {
            atomic_store(&a->vector, pending);
            atomic_store(&a->next_ms, now + (delay ? delay : 20));
        }
    }
    uint64_t raw = atomic_load(&a->vector);
    return raw ? raw : fl_sample_pack(fl_sensors[index].rest);
}
static long fl_color_attr(struct fl_power_state *s, int kk, const char *key, int write, char *buf) {
    if (kk && !strncmp(key,"kk_",3))
        key += 3;
    if (write) {
        char *args[1];
        int v;
        if (fl_power_words(buf, args, 1) != 1 || fl_power_num(args[0], 0, 1, &v))
            return -EINVAL;
        fl_power_sample(s, -1);
        if (!strcmp(key,"power_on") && kk) {
            s->kk_on = v;
            if (!v) {
                s->color[kk] = 0;
                s->flicker[kk] = 0;
            }
        } else if (!strcmp(key,"color_enable") || !strcmp(key,"flicker_enable")) {
            if (v && kk)
                s->kk_on = 1;
            atomic_store(!strcmp(key,"color_enable") ? &s->color[kk] : &s->flicker[kk], v);
        } else return -EINVAL;
        return 0;
    }
    if (!strcmp(key,"power_on"))
        return snprintf(buf,4096,"%u\n",atomic_load(&s->kk_on));
    if (!strcmp(key,"color_enable"))
        return snprintf(buf,4096,"%u\n",atomic_load(&s->color[kk]));
    if (!strcmp(key,"flicker_enable"))
        return snprintf(buf,4096,"%u\n",atomic_load(&s->flicker[kk]));
    if (!strcmp(key,"color_name"))
        return snprintf(buf,4096,"virtual-rgbir\n");
    if (!strcmp(key,"color_algo"))
        return snprintf(buf,4096,"linear\n");
    if (!strcmp(key,"report_type"))
        return snprintf(buf,4096,"1\n");
    if (!strcmp(key,"color_data_len"))
        return snprintf(buf,4096,"4");
    if (!strcmp(key,"flicker_data_len"))
        return snprintf(buf,4096,"256");
    if (!strcmp(key,"flicker_data_host") || !strcmp(key,"flk_freq"))
        return snprintf(buf,4096,"0\n");
    struct fl_sample_state *als = &s->sensor[8 + kk];
    uint64_t raw = fl_sensor_sample(als, 8 + kk, zx_clock_get_monotonic() / 1000000);
    int lux = fl_sample_axis(raw,0) - fl_sample_axis(atomic_load(&als->correction),0);
    if (lux < 0)
        lux = 0;
    if (!strcmp(key, "color_data")) {
        if (!s->color[kk])
            return -EAGAIN;
        int32_t frame[14] = {4, lux, lux, lux, 0};
        memcpy(buf, frame, sizeof frame);
        return sizeof frame;
    }
    if (!strcmp(key, "flicker_data")) {
        if (!s->flicker[kk])
            return -EAGAIN;
        for (int j = 0; j < 256; ++j)
            memcpy(buf + j*sizeof(int), &lux, sizeof lux);
        return 256*sizeof(int);
    }
    return -EOPNOTSUPP;
}
static long fl_sensor_attr(struct fl_power_state *s, const char *path, int write, char *buf) {
    const char *suffix = strrchr(path, '/') + 1;
    if (FL_PREFIX(path, "/sys/class/ap_sensor/") || FL_PREFIX(path, "/sys/class/kk_sensor/"))
        return fl_color_attr(s, FL_PREFIX(path, "/sys/class/kk_sensor/"), suffix, write, buf);
    const char *name = FL_PREFIX(path, "/sys/class/sensors/") ?
        path + sizeof("/sys/class/sensors/") - 1 : suffix;
    if (!strcmp(name, "read_airpress"))
        name = "airpress_read_airpress";
    unsigned idx;
    for (idx = 0; idx < sizeof fl_sensors / sizeof *fl_sensors; ++idx) {
        size_t len = strlen(fl_sensors[idx].name);
        if (!strncmp(name, fl_sensors[idx].name, len) && name[len] == '_') {
            if (name == suffix)
                suffix += len + 1;
            break;
        }
    }
    if (idx == sizeof fl_sensors / sizeof *fl_sensors)
        return -ENODEV;
    const struct fl_sensor_spec *spec = &fl_sensors[idx];
    struct fl_sample_state *a = &s->sensor[idx];
    int delay_key = !strcmp(suffix, "set_delay") || !strcmp(suffix, "setdelay");
    int test_key = !strcmp(suffix, "selfTest") || !strcmp(suffix, "self_test");
    uint64_t now = zx_clock_get_monotonic() / 1000000;
    unsigned interval = atomic_load(&a->delay_ms);
    if (!interval)
        interval = 20;
    uint64_t vector = fl_sensor_sample(a, idx, now);
    uint64_t correction = atomic_load(&a->correction);
    if (write) {
        char *args[3];
        int n = fl_power_words(buf, args, 3);
        if (!strcmp(suffix, "get_data")) {
            int v[3] = {0};
            if (n != spec->count)
                return -EINVAL;
            for (int j = 0; j < n; ++j) {
                int bound = spec->range * spec->divisor;
                if (fl_power_num(args[j], n == 1 ? 0 : -bound, bound, v+j))
                    return -EINVAL;
                v[j] /= spec->divisor;
            }
            atomic_store(&a->pending, fl_sample_pack(v));
            return 0;
        }
        int x;
        if (n != 1 || fl_power_num(args[0], 0, 1000, &x))
            return -EINVAL;
        if (!strcmp(suffix, "enable") && x <= 1) {
            fl_power_sample(s, -1);
            a->enabled = x;
            a->next_ms = now;
        } else if (delay_key && x >= 1) {
            a->delay_ms = x;
            a->next_ms = now + x;
        } else if (test_key && x == 1) {
            // Validate every measured axis after calibration. Fail on
            // saturated channels or a missing gravity vector.
            int fail = 0;
            int64_t norm = 0;
            for (int j = 0; j < spec->count; ++j) {
                int v = fl_sample_axis(vector,j) - fl_sample_axis(correction,j);
                fail |= abs(v) >= spec->range;
                norm += (int64_t)v * v;
            }
            if (spec->divisor == 1000)
                fail |= norm < 750*750 || norm > 1250*1250;
            a->test = 1 + fail;
        } else if (!strcmp(suffix, "calibrate") && x <= 1) {
            int offset[3] = {0};
            for (int j = 0; j < spec->count; ++j)
                offset[j] = fl_sample_axis(vector,j) - spec->rest[j];
            a->correction = x ? fl_sample_pack(offset) : 0;
        } else return -EINVAL;
        return 0;
    }
    if (!strcmp(suffix, "enable"))
        return snprintf(buf, 4096, "%u\n", atomic_load(&a->enabled));
    if (delay_key)
        return snprintf(buf, 4096, "%u\n", interval);
    if (!strcmp(suffix, "info") || !strcmp(suffix, "get_sensor_id"))
        return snprintf(buf, 4096, "flinux,virtual-%s\n", spec->name);
    if (strstr(suffix, "_sensorlist_info")) {
        struct fl_sensor_info info = {.vendor="libflinux", .version=1, .range=spec->range,
                                      .resolution=1, .power=2, .min_delay=1000, .max_delay=1000000};
        snprintf(info.name, sizeof info.name, "Virtual %s", spec->name);
        memcpy(buf, &info, sizeof info);
        return sizeof info;
    }
    if (!strcmp(suffix, "read_airpress"))
        return snprintf(buf, 4096, "%d\n", fl_sample_axis(vector,0) - fl_sample_axis(correction,0));
    if (!strcmp(suffix, "get_data")) {
        if (!atomic_load(&a->enabled) && !atomic_load(&a->vector))
            return -EAGAIN;
        int n = 0;
        for (int j = 0; j < spec->count; ++j)
            n += snprintf(buf+n, 4096-n, "%d\t", fl_sample_axis(vector,j) - fl_sample_axis(correction,j));
        buf[n++] = '\n';
        return n;
    }
    if (test_key) {
        unsigned result = atomic_load(&a->test);
        if (!result)
            return -ENODATA;
        return snprintf(buf, 4096, "%u\n", result-1);
    }
    if (!strcmp(suffix, "calibrate"))
        return snprintf(buf, 4096, "%d\n", !correction);
    if (!strcmp(suffix, "calibrate_method"))
        return snprintf(buf, 4096, "0\n");
    if (!strcmp(suffix, "self_test_timeout") || !strcmp(suffix, "calibrate_timeout"))
        return snprintf(buf, 4096, "1000\n");
    return -EOPNOTSUPP;
}
#include "power-uevent.h"
static long fl_supply_store(const char *path, const char *buf, size_t bytes) {
#if defined(FL_CORE_IMAGES) || defined(FL_SUPPLY_EVENT_TEST)
    unsigned pid, uid, gid;
    guest_ids(&pid, &uid, &gid);
    if (!fl_supply_writer(pid, uid, guest_domain()))
        return -EACCES;
    int action = fl_supply_action(buf, bytes);
    if (action < 0)
        return action;
    for (unsigned i = 0; i < FL_SUPPLY_COUNT; ++i) {
        if (strcmp(path, fl_supply_paths[i]))
            continue;
        struct ue_state state;
        zx_handle_t none = 0;
        return hub_uevent((struct ue_command){UE_TRIGGER, i, (unsigned)action}, &none, &state);
    }
    return -ENODEV;
#else
    (void)path; (void)buf; (void)bytes;
    return -EOPNOTSUPP;
#endif
}
static long power_attr_io(const struct file *f, unsigned fd, long nr, uint64_t *x) {
    unsigned lead = description(fd), flags = handles[lead].flags;
    int write = nr == FL_write || nr == FL_pwrite64;
    int seq = nr == FL_read || nr == FL_write;
    size_t off = seq ? handles[lead].pos : x[3];
    if ((flags & 0x200000) || (write ? !(flags & 3) : (flags & 3) == 1))
        return -EBADF;
    if (!x[2])
        return 0;
    if ((long)off < 0)
        return -EINVAL;
    if (!tasks)
        return -ENODEV;
    const char *path = f->path, *key = strrchr(path,'/') + 1;
    int sensor = fl_sensor_path(path);
    long (*board)(const char *, int, char *, size_t) = sensor ? fl_board_sensor_attr : fl_board_power_attr;
    if (board && FL_PREFIX(path, "/sys/class/flinux_power/"))
        return -ENODEV;
    char buf[4096];
    if (write) {
        if (!(f->mode & 0222))
            return -EACCES;
        if (x[2] >= sizeof buf)
            return -E2BIG;
        if (__arch_copy_from_user(buf, (void *)x[1], x[2]))
            return -EFAULT;
        buf[x[2]] = 0;
        if (!board && !strcmp(key, "uevent") && FL_PREFIX(path, "/sys/class/power_supply/")) {
            long rc = fl_supply_store(path, buf, x[2]);
            if (rc)
                return rc;
            if (seq)
                handles[lead].pos += x[2];
            return (long)x[2];
        }
        if (!board && memchr(buf, 0, x[2]))
            return -EINVAL;
    }
    long n;
    if (board)
        n = board(path, write, buf, write ? x[2] : sizeof buf);
    else {
        struct fl_power_state *s = &tasks->power;
        n = sensor ? fl_sensor_attr(s, path, write, buf) :
            write ? fl_power_store(s,path,key,buf) : fl_power_show(s,path,key,buf);
        if (write && !n)
            n = (long)x[2];
    }
    if (n < 0)
        return n;
    if ((size_t)n > (write ? x[2] : sizeof buf))
        return -EIO;
    if (!write) {
        if (off >= (size_t)n)
            return 0;
        size_t left = (size_t)n - off;
        n = copyout(x[1], buf+off, x[2] < left ? x[2] : left);
    }
    if (seq && n > 0)
        handles[lead].pos += n;
    return n;
}
#undef FL_PREFIX

#if defined(FL_CORE_IMAGES) || defined(FL_SUPPLY_EVENT_TEST)
#include "power-uevent.inc"
#endif
