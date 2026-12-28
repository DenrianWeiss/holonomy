// SPDX-License-Identifier: GPL-2.0-only
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/clockchips.h>
#include <linux/clocksource.h>
#include <linux/cpumask.h>
#include <linux/cpu.h>
#include <linux/irq.h>
#include <linux/hardirq.h>
#include <linux/time64.h>
#include <linux/module.h>
#include <liblinux/pal.h>
#include <asm/ptrace.h>
#include <linux/string.h>

extern int lnxbase_vtimer_init(void (*event)(void), void (*init)(void), uint32_t cpu_mask);
extern int lnxbase_vtimer_set_next_event(int expires_ns);
extern unsigned int fl_virtual_cpu(unsigned int limit);

struct zircon_tick_device {
	struct clock_event_device evt;
	volatile int enabled;
};

static DEFINE_PER_CPU(struct zircon_tick_device, zircon_tick_devices);

static u64 zircon_clocksource_read(struct clocksource *cs)
{
	return (u64)liblinux_pal_get_time_us() * 1000ULL;
}

static struct clocksource zircon_clocksource = {
	.name = "zircon-mono",
	.rating = 350,
	.read = zircon_clocksource_read,
	.mask = CLOCKSOURCE_MASK(64),
	.flags = CLOCK_SOURCE_IS_CONTINUOUS | CLOCK_SOURCE_SUSPEND_NONSTOP,
};

static int zircon_tick_set_next(unsigned long expires_ns, struct clock_event_device *evt)
{
	struct zircon_tick_device *zt = container_of(evt, struct zircon_tick_device, evt);
	unsigned long capped;

	zt->enabled = 1;
	if (!expires_ns)
		expires_ns = 1000000UL;
	capped = expires_ns > 0x7fffffffUL ? 0x7fffffffUL : expires_ns;
	return lnxbase_vtimer_set_next_event((int)capped);
}

static int zircon_tick_set_oneshot(struct clock_event_device *evt)
{
	struct zircon_tick_device *zt = container_of(evt, struct zircon_tick_device, evt);

	zt->enabled = 1;
	return 0;
}

static int zircon_tick_stop(struct clock_event_device *evt)
{
	struct zircon_tick_device *zt = container_of(evt, struct zircon_tick_device, evt);

	zt->enabled = 0;
	return lnxbase_vtimer_set_next_event(-1);
}

static void zircon_tick_event(void)
{
	unsigned int cpu = fl_virtual_cpu(64);
	struct zircon_tick_device *zt;
	struct pt_regs regs;
	struct pt_regs *old_regs;

	if (cpu >= 32)
		return;
	zt = &per_cpu(zircon_tick_devices, cpu);
	if (!zt->enabled || !zt->evt.event_handler)
		return;

	memset(&regs, 0, sizeof regs);
#ifdef PSR_MODE_EL1h
	regs.pstate = PSR_MODE_EL1h;
#else
	regs.pstate = 5;
#endif
	local_irq_disable();
	old_regs = set_irq_regs(&regs);
	irq_enter();
	zt->evt.event_handler(&zt->evt);
	irq_exit();
	set_irq_regs(old_regs);
	local_irq_enable();
}

static void zircon_tick_thread_init(void)
{
	unsigned int cpu = fl_virtual_cpu(64);
	struct zircon_tick_device *zt;

	if (cpu >= 32)
		return;
	zt = &per_cpu(zircon_tick_devices, cpu);
	if (!zt->evt.name)
		return;
	zt->enabled = 1;
	clockevents_config_and_register(&zt->evt, NSEC_PER_SEC, 1, INT_MAX);
}

static int __init zircon_tick_init(void)
{
	uint32_t mask = 0;
	int cpu, ret;

	ret = clocksource_register_hz(&zircon_clocksource, NSEC_PER_SEC);
	if (ret)
		pr_err("zircon-mono clocksource register failed: %d\n", ret);

	for_each_online_cpu(cpu) {
		struct zircon_tick_device *zt;
		struct clock_event_device *evt;

		if (cpu >= 32)
			continue;
		zt = &per_cpu(zircon_tick_devices, cpu);
		evt = &zt->evt;
		memset(evt, 0, sizeof *evt);
		evt->name = "zircon-kevt";
		evt->features = CLOCK_EVT_FEAT_ONESHOT;
		evt->set_next_event = zircon_tick_set_next;
		evt->set_state_oneshot = zircon_tick_set_oneshot;
		evt->set_state_oneshot_stopped = zircon_tick_stop;
		evt->set_state_shutdown = zircon_tick_stop;
		evt->rating = 400;
		evt->irq = -1;
		evt->bound_on = cpu;
		evt->cpumask = cpumask_of(cpu);
		zt->enabled = 1;
		mask |= 1U << cpu;
	}

	if (!mask)
		return -ENODEV;

	ret = lnxbase_vtimer_init(zircon_tick_event, zircon_tick_thread_init, mask);
	pr_info("zircon-kevt init mask=%x ret=%d\n", mask, ret);
	return ret < 0 ? ret : 0;
}

subsys_initcall(zircon_tick_init);
