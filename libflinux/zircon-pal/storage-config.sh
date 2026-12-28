#!/bin/sh
# Disposable Huawei Kbuild tree. Keep the normal MMC and SDHCI drivers.
set -eu
scripts/config --disable MMC_SDHCI_ZODIAC --disable MMC_SDHCI_MUX_SDSIM --disable ZODIAC_MMC

# The public MMC header already defines mmc_claim_host, and declares
# mmc_sd_reset externally. Use the upstream non-Zodiac reset body.
sed -i '/^static inline void mmc_claim_host(/,/^}/d' drivers/mmc/core/core.h
sed -i 's/^static int mmc_sd_reset(/int mmc_sd_reset(/' drivers/mmc/core/sd.c
# old_signal_voltage is declared alongside old_timing in this release.
grep -q 'old_timing, old_signal_voltage, old_clock' drivers/mmc/core/mmc.c
sed -i '/^[[:space:]]*unsigned int old_signal_voltage;$/d' drivers/mmc/core/mmc.c
# Match the guard on the declaration of the additional Zodiac timer.
sed -i '/timer_setup(.*mmc_error_handle_timeout_timer/{
i #ifdef CONFIG_ZODIAC_MMC
a #endif
}' drivers/mmc/host/sdhci.c
# The original burst code deliberately reuses a page-pointer array for
# addresses. The ARM64 static_assert in iofast.h checks both widths.
sed -i 's/unsigned long long \*pa_array = page_array;/unsigned long long *pa_array = (unsigned long long *)page_array;/' samples/ldk/iofast.c
mkdir -p include/lnxbase
cp /backend/include/lnxbase/iofast.h include/lnxbase/

# Do not enable the manufacturer's write cache or command queue options
# without its factory/battery policy provider. Keep normal SDHCI DT options.
sed -i '
/int runmode_normal;/d
/int batterystate_exist;/d
/runmode_normal = !runmode_is_factory();/,/if (of_find_property(np, "full-pwr-cycle"/{ /if (of_find_property(np, "full-pwr-cycle"/!d; }
/if (of_find_property(np, "caps2-mmc-cmd-queue"/,/if (of_find_property(np, "keep-power-in-suspend"/{ /if (of_find_property(np, "keep-power-in-suspend"/!d; }
' drivers/mmc/host/sdhci-pltfm.c

# Use the generic power sequence for non-Zodiac resume. Guard the cache
# enable block, retain the flush before suspend, and propagate init errors.
sed -i '
/if ((host->caps2 & MMC_CAP2_CACHE_CTRL) .*cache_size > 0)/i #ifdef CONFIG_ZODIAC_MMC
/cache_ctrl=%d/,/^\s*}$/ { /^\s*}$/a #endif
}
/err = mmc_suspend_zodiac_operation(host);/,/^#endif/ {
    /err = _mmc_flush_cache(host);/i #endif
    /^#endif/d
}
' drivers/mmc/core/mmc.c
sed -i '
/^static int _mmc_suspend(/,/^static int _mmc_resume(/ {
    /zodiac_mmc_power_off(host);/a #else\
        mmc_power_off(host);
}
/^static int _mmc_resume(/,/^}/ {
    /int sdcard_retry = 2;/d
    /if (!mmc_card_keep_power(host)) {/,/mmc_card_clr_suspended(host->card);/ {
        /if (!mmc_card_keep_power(host)) {/i #ifdef CONFIG_ZODIAC_MMC\
        int sdcard_retry = 2;
    }
    /^#ifdef CONFIG_ZODIAC_MMC$/d
    /err = mmc_card_awake(host);/,/^#endif/ {
        /^#endif/i #else\
    mmc_power_up(host, host->card->ocr);\
    err = mmc_init_card(host, host->card->ocr, host->card);\
    if (err) goto out;
    }
}' drivers/mmc/core/mmc.c
