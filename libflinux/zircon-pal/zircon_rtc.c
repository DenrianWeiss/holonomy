// SPDX-License-Identifier: GPL-2.0-only
// Kbuild side of the Zircon bridge. Keep Linux structures on this side.
#include <linux/rtc.h>
#include <linux/time64.h>
#include "time.h"

extern int fl_rtc_sample(s64 *real, s64 *mono);
extern int fl_rtc_program(unsigned long seconds);

int liblinux_read_time_udata(struct liblinux_time_udata *data)
{
	s64 real, mono;
	int ret = fl_rtc_sample(&real, &mono);

	if (ret)
		return ret;
	*data = (struct liblinux_time_udata) {
		.real = real,
		.offs_real = real - mono,
		.mono_sec = mono / NSEC_PER_SEC,
		.mono_nsec = mono % NSEC_PER_SEC,
		.rtc_lastts = real / NSEC_PER_SEC,
	};
	return 0;
}

void pmu_rtc_readtime(struct rtc_time *tm)
{
	s64 real, mono;

	if (!tm)
		return;
	if (fl_rtc_sample(&real, &mono)) {
		*tm = (struct rtc_time) { .tm_mon = -1 };
		return;
	}
	rtc_time64_to_tm(real / NSEC_PER_SEC, tm);
}

void pmu_rtc_setalarmtime(unsigned long seconds)
{
	int ret = fl_rtc_program(seconds);

	if (ret)
		pr_err_ratelimited("Zircon RTC alarm failed %d\n", ret);
}
