#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Apply only in the disposable Linux 6.6 Kbuild tree.
# CONFIG_LIBLINUX_TIMER_BANDWIDTH collects expired timers off-wheel before
# invoking callbacks. As in the ordinary branch, publish the next expiry
# before expire_timers drops the lock. A budget yield can leave zero
# unhandled timers. Recompute from the actual queue after rewind/reinsert.
set -eu
src=kernel/time/timer.c
tmp=$src.zircon.tmp
trap 'rm -f "$tmp"' EXIT
awk '
/^static void reinsert_unhandled_timers\(/ { section=1 }
section && /^#else/ { section=0 }
section && /^static inline void __run_timers\(/ { section=2 }
section == 2 && /^[[:space:]]*base->clk\+\+;$/ {
    print
    print "\t\tbase->next_expiry = __next_timer_interrupt(base);"
    advance++
    next
}
section == 2 && /^[[:space:]]*__raise_softirq_irqoff\(TIMER_SOFTIRQ\);$/ {
    print "\t\t\tbase->next_expiry = __next_timer_interrupt(base);"
    retry++
}
section == 2 && /^[[:space:]]*base->next_expiry = __next_timer_interrupt\(base\);$/ {
    if (!retry) exit 1
    tail++
    next
}
{ print }
END { if (advance != 1 || retry != 1 || tail != 1) exit 1 }
' "$src" > "$tmp" || { echo "Unexpected liblinux timer wheel implementation" >&2; exit 1; }
mv "$tmp" "$src"
