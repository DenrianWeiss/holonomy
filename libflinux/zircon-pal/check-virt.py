"""Verify what was actually linked, independent of the Kconfig request."""
from pathlib import Path
import sys

def check(core):
    config = set((core / 'config').read_text().splitlines())
    required = {f'CONFIG_{key}=y' for key in
                ('CMA', 'DMA_SHARED_BUFFER', 'LIBLINUX', 'VIRTIO', 'DMA_OPS', 'IOMMU_API', 'VIRTIO_IOMMU')}
    required.add('# CONFIG_MM_IOMMU is not set')
    required.add('# CONFIG_DMABUF_HEAPS_SYSTEM_SUPPORT_CMAREUSE is not set')
    objects = set((core / 'vmlinux.objects').read_text().splitlines())
    needed = {'mm/cma.o', 'drivers/iommu/virtio-iommu.o', 'drivers/iommu/iommu.o',
              'drivers/virtio/virtio.o', 'drivers/virtio/virtio_ring.o'}
    imports = set((core / 'vmlinux.imports').read_text().splitlines())
    if not imports:
        raise ValueError('empty vmlinux import table')
    unwanted = {x for x in objects if x.startswith('drivers/iommu/arm/smmu/')}
    unwanted.update(x for x in imports if x.startswith('liblinux_smmu_'))
    unwanted.update(imports & {'free_pool_watermark_cma', 'g_has_cma_reuse',
                               'liblinux_get_sys_dmaheap_cmaallocfast_pages'})
    profile = 'sign-core' if core.name in ('next-sign-core', 'policy-sign-core', 'el5-sign-core') else core.name
    if core.name == 'el5-sign-core':
        needed.add('arch/liblinux/net/fl_ether.o')
        required.add('CONFIG_PACKET=y')
        required.update(f'CONFIG_{key}=y' for key in
                        ('FS_ENCRYPTION', 'FS_ENCRYPTION_ALGS', 'CRYPTO_SKCIPHER',
                         'CRYPTO_AES', 'CRYPTO_CBC', 'CRYPTO_CTS', 'CRYPTO_ECB',
                         'CRYPTO_XTS', 'CRYPTO_HMAC', 'CRYPTO_SHA512', 'CRYPTO_LIB_SHA256'))
        needed.update(f'fs/crypto/{obj}.o' for obj in
                      ('bio', 'crypto', 'fname', 'hkdf', 'hooks', 'keyring',
                       'keysetup', 'keysetup_v1', 'policy'))
        needed.update(f'crypto/{obj}.o' for obj in
                      ('aes_generic', 'cbc', 'cts', 'ecb', 'xts', 'hmac', 'sha512_generic', 'skcipher'))
        needed.update({'fs/ext4/crypto.o', 'fs/ext4/ioctl.o', 'security/keys/keyring.o',
                       'security/keys/user_defined.o', 'lib/crypto/sha256.o'})
        unwanted.update(x for x in imports if x.startswith('fscrypt_'))
    if profile == 'sign-core':
        required.update({'CONFIG_CRYPTO_ECC=y', 'CONFIG_CRYPTO_ECDSA=y'})
        needed.update({'crypto/ecc.o', 'crypto/ecdsa.o', 'crypto/ecdsasignature.asn1.o'})
        required.update({'CONFIG_SECURITY_CODE_SIGN=y', 'CONFIG_HCK=y',
                         'CONFIG_FS_VERITY_BUILTIN_SIGNATURES=y'})
        needed.update({'fs/code_sign/' + obj + '.o' for obj in
                       ('fl_hooks', 'code_sign_misc', 'verify_cert_chain', 'code_sign_ioctl',
                        'code_sign_elf', 'code_sign_ext')})
    if profile in ('verity-core', 'sign-core'):
        required.update(f'CONFIG_{key}=y' for key in
                        ('EXT4_FS', 'JBD2', 'FS_MBCACHE', 'QUOTA', 'FS_IOMAP'))
        needed.update({'fs/ext4/super.o', 'fs/ext4/verity.o', 'fs/ext4/inode.o',
                       'fs/jbd2/journal.o', 'fs/quota/dquot.o', 'fs/mbcache.o',
                       'fs/iomap/direct-io.o', 'fs/zircon_ext4.o'})
        unwanted.update(imports & {'fs_overflowuid', 'fs_overflowgid', '__cond_resched_lock',
                                   'buffer_migrate_folio_norefs', 'fiemap_fill_next_extent',
                                   'iomap_dio_rw', 'dquot_initialize'})
        required.update({'CONFIG_BOOT_DETECTOR_SINGLE_FRAME=y', 'CONFIG_DFX_EARLY_PANIC=y'})
        needed.update({'samples/ldk/zircon_boot_detector.o', 'samples/ldk/zircon_limits.o'})
        unwanted.update(imports & {'boot_detector_ioctl', 'boot_detector_device_init',
                                   'boot_detector_release', 'boot_detector_poll',
                                   'sysctl_max_threads', 'overcommit_policy_handler'})
        required.update({'CONFIG_STACKPROTECTOR_STRONG=y', 'CONFIG_SCSI=y',
                         'CONFIG_THERMAL=y', 'CONFIG_THERMAL_OF=y',
                         'CONFIG_THERMAL_GOV_USER_SPACE=y'})
        needed.update({'samples/ldk/netlog.o', 'samples/ldk/zircon_memcheck.o',
                       'drivers/huawei_platform/power/pid_socket/pid_socket.o'})
        unwanted.update(imports & {'__stack_chk_guard', 'boost_5v_enable', 'sub_pmic_reg_read',
                                   'sub_pmic_reg_write', 'pr_netlog', 'pr_hisysevent',
                                   'print_process_pid_name', 'sd_proxy_block_cmd'})
        required.update({'CONFIG_SECURITY_SELINUX=y', 'CONFIG_LIBLINUX_FILE_CAP=y',
                         'CONFIG_DFX_SYSLOAD_DETECTOR_KILL=y'})
        needed.update({'samples/ldk/zircon_dac.o', 'arch/liblinux/kernel/cred.o',
                       'arch/liblinux/security/security.o', 'drivers/kill_info_detector/kill_info_detector.o'})
        unwanted.update(imports & {'liblinux_get_cred_dac', 'liblinux_ext_cred_init',
                                   '__init_current_process_info', 'get_kill_info', 'set_kill_info',
                                   'sysload_report_kill_info_ex'})
        if not {'lnxbase_current_cnode_idx', 'lnxbase_get_dac'} <= imports:
            raise ValueError('missing LDK identity imports')
        required.update({'CONFIG_ARCH_HAS_SETUP_DMA_OPS=y', 'CONFIG_ARCH_HAS_TEARDOWN_DMA_OPS=y',
                         'CONFIG_SYSCTL=y'})
        needed.update({'arch/arm64/mm/dma-mapping.o', 'samples/ldk/zircon_dma_ops.o',
                       'samples/ldk/zircon_sysctl.o', 'samples/ldk/zircon_vip.o'})
        unwanted.update(imports & {'arch_teardown_dma_ops', 'bus_set_iommu_ops',
                                   'liblinux_set_vip_pri', 'sysctl_nr_open', 'sysctl_max_map_count',
                                   'drop_caches_sysctl_handler', 'overcommit_ratio_handler'})
        if 'liblinux_pal_thread_set_vip_prio' not in imports:
            raise ValueError('missing PAL worker priority binding')
        required.update({'CONFIG_PLATFORM_QOS=y', 'CONFIG_DEVFREQ_GOV_PLATFORM_QOS=y',
                         'CONFIG_DUMMY_CONSOLE=y', 'CONFIG_VT=y'})
        needed.update({'platform_source/cee/drivers/qos/platform_qos.o',
                       'drivers/video/console/dummycon.o', 'security/min_addr.o'})
        unwanted.update(imports & {'platform_qos_add_request', 'dummy_con',
                                   'dac_mmap_min_addr', 'mmap_min_addr_handler'})
        required.update({'CONFIG_RTC_ALARM_POWEROFF=y', 'CONFIG_RTC_DRV_PMIC_SPMI=y'})
        needed.update({'kernel/time/alarmtimer.o', 'drivers/rtc/lib.o',
                       'samples/ldk/time_sync.o', 'samples/ldk/zircon_rtc.o'})
        unwanted.update(imports & {'pmu_rtc_readtime', 'pmu_rtc_setalarmtime', 'pmu_rtc_synctime',
                                   'liblinux_time_sync_early_no_rtc', 'liblinux_get_time_us',
                                   'liblinux_read_time_udata', 'liblinux_clock_gettime_init'})
        if not {'fl_rtc_sample', 'fl_rtc_program'} <= imports:
            raise ValueError('missing Zircon RTC bindings')
        needed.update({'samples/ldk/zircon_arkts.o', 'drivers/hwzerohung/zrhung_config.o',
                       'drivers/hwzerohung/zrhung_ioctl.o'})
        unwanted.update(imports & {'xcollie_get_stack_arkts', 'xcollie_get_stack'})
        if 'save_cur_stack_trace_tsk' not in imports:
            raise ValueError('missing Zircon stack trace interface')
        required.update({'CONFIG_INPUT=y', 'CONFIG_POWERKEY_SPMI=y',
                         'CONFIG_VOLUMEKEY_COMBINATION=y', 'CONFIG_KEYBOARD_PMIC_VOLUME_KEY=y'})
        needed.update({'samples/ldk/input_keys.o', 'samples/ldk/keypad_pmic_event.o',
                       'samples/ldk/powerkey_event.o', 'drivers/input/input.o',
                       'drivers/hwzerohung/watchpoint/wp_screen.o'})
        unwanted.update(imports & {'keypad_pmic_register_notifier', 'powerkey_register_notifier',
                                   'pmic_gpio_key_vol_updown_press_get'})
        required.update({'# CONFIG_HISI_GPU is not set', 'CONFIG_DFX_MEMCHECK=y',
                         'CONFIG_DFX_MEMCHECK_STACK=y'})
        needed.update('drivers/hwmemcheck/memcheck_' + name + '.o'
                      for name in ('detail', 'mod', 'account', 'ioctl', 'stack'))
        unwanted.update(objects & {'drivers/hwmemcheck/memcheck_log_gpumem_hvgr.o'})
        unwanted.update(x for x in imports if x.startswith('hvgr_'))
        required.update({'# CONFIG_VENDOR_RPMB is not set', '# CONFIG_DFX_FIQ is not set'})
        needed.update({'samples/ldk/zircon_mm.o', 'arch/liblinux/kernel/smp.o'})
        unwanted.update(imports & {'vendor_rpmb_active', 'dfx_mntn_inform',
                                   '__get_mm_by_vskey', '__init_current_mm_info', 'liblinux_free_mm'})
        required.update('CONFIG_DMABUF_' + key + '=y' for key in
                        ('MM', 'HEAPS_SYSTEM', 'RECLAIM', 'SWAP', 'QUICKSCAN'))
        heap = 'platform_source/basicplatform/drivers/dma-buf/'
        required.update({'CONFIG_CMDLINE_PARSE=y', '# CONFIG_MEMORY_VLTMM is not set',
                         '# CONFIG_DMABUF_HEAPS_DMA_POOL is not set'})
        needed.update({'platform_source/basicplatform/drivers/cmdline/dfx_cmdline_parse.o',
                       'platform_source/basicplatform/drivers/secmem/mm_sec_alloc.o'})
        unwanted.update(imports & {'runmode_is_factory', 'mm_svc_secmem_info', 'set_svc_cma',
                                   'sec_alloc_init', 'smemheaps_init', 'smemheap_setup',
                                   'dma_pool_heap_register_dma_camera_cma'})
        needed.update(heap + unit + '.o' for unit in (
            'mm/of_mm_dma_heap', 'mm/mm_dmaheap_dump', 'mm/mm_dmaheap_alloc_debug',
            'heaps/mm_heap_helpers', 'heaps/mm_system_heap', 'page_pool', 'dma_heap_hisi',
            'dmabuf_quickscan/dmabuf_quickscan', 'dmabuf_reclaim/dmabuf_swap',
            'dmabuf_reclaim/dmabuf_reclaim', 'dmabuf_reclaim/dmabuf_map_info',
            'dmabuf_reclaim/dmabuf_diff_write', 'dmabuf_reclaim/dmabuf_reclaim_switch',
            'dmabuf_reclaim/dmabuf_reclaim_hisysevent', 'dmabuf_reclaim_dev/dmabuf_reclaim_fd',
            'dmabuf_reclaim_dev/dmabuf_reclaim_dev', 'dmabuf_reclaim_dev/dmabuf_reclaim_manage'))
        unwanted.update(imports & {'mm_dmaheap_report_leak_event', 'dma_heap_do_cache_op',
                                   'mm_dmabuf_free_ext', 'get_dmaheap_alloc_total_size',
                                   'mm_dmaheap_debug_node_init', 'dmabuf_process_threshold_set'})
        required.update({'# CONFIG_DPA_PROTO is not set', '# CONFIG_DPA_API is not set'})
        unwanted.update(x for x in imports if x.startswith(('pfa_', '__vh_hck_dpa_')))
        unwanted.update(imports & {'dpa_wlan_default_path_switch', '__vh_hck_acore_link_stat'})
        required.update({'# CONFIG_DOZE_FILTER is not set', '# CONFIG_MM_LB is not set',
                         'CONFIG_FREEZER=y', 'CONFIG_HCK_VENDOR_HOOKS=y', '# CONFIG_CHIP_USB_HOOK is not set'})
        needed.update({'samples/ldk/freezer.o', 'platform_source/basicplatform/drivers/hck/vendor_hooks.o'})
        unwanted.update(objects & {'arch/liblinux/drivers/usb_audio_hooks.o'})
        unwanted.update(x for x in imports if x.startswith(('__vh_hck_', '__lvh_', 'lb_')))
        unwanted.update(imports & {'get_filter_infoEx', 'freezing', 'set_freezable', 'try_to_freeze',
                                   'suspend_system_proc_freeze'})
        required.update({'CONFIG_MMC=y', 'CONFIG_MMC_SDHCI=y', 'CONFIG_MMC_SDHCI_PLTFM=y',
                         '# CONFIG_ZODIAC_MMC is not set', '# CONFIG_MMC_SDHCI_ZODIAC is not set'})
        needed.update({'samples/ldk/iofast.o', 'drivers/mmc/core/mmc.o',
                       'drivers/mmc/host/sdhci.o', 'drivers/mmc/host/sdhci-pltfm.o'})
        unwanted.update(x for x in imports if x.startswith(('zodiac_mmc_', 'sdhci_zodiac_', 'liblinux_iofast_')))
        unwanted.update(imports & {'config_sdsim_gpio_mode', 'mmc_screen_test_cache_enable',
                                   'mmc_suspend_zodiac_operation', 'mmc_error_handle_timeout_timer'})
        required.update('CONFIG_' + name + '=y' for name in (
            'USB_XHCI_HCD', 'USB_HID', 'USB_STORAGE', 'USB_GADGET', 'USB_CONFIGFS',
            'USB_CONFIGFS_UEVENT', 'INTERVAL_TREE'))
        required.update('# CONFIG_' + name + ' is not set' for name in (
            'USB_HIUSB', 'USB_HIUSBC', 'HW_GADGET', 'USB_DEVICE_READ_USE_TRYLOCK'))
        needed.update({'sound/usb/card.o', 'sound/usb/pcm.o', 'lib/interval_tree.o', 'mm/interval_tree.o', 'drivers/usb/gadget/configfs.o',
                       'drivers/usb/host/xhci.o', 'drivers/usb/core/hub.o'})
        unwanted.update(x for x in imports if x.startswith(('interval_tree_', 'chip_charger_type_',
                                                          'hiusb_', 'hw_usb_', 'usb_device_read_')))
        unwanted.update(imports & {'hw_ep0_handler', 'hw_pcinfo_create_device',
                                   'hw_rwswitch_create_device', 'ueb_set_enum_err_type',
                                   'usb_check_enum_dev_state', 'vendor_usb_urb_complete'})
        if 'fl_freezer_request' not in imports:
            raise ValueError('missing Zircon freezer notification')
        if 'fl_virtual_cpu' not in imports:
            raise ValueError('missing Zircon CPU lookup')
        required.add('CONFIG_HKIP_SELINUX_POLDB_SIZE_MB=12')
        required.add('CONFIG_HW_FL_PROTCOL=y')
        needed.update('drivers/hwnet/fltp/fltp_' + unit + '.o' for unit in (
            'interface', 'coord', 'recvbuffer', 'sendbuffer', 'stream', 'utils', 'tool', 'trans'))
        needed.add('samples/ldk/ldk_stat.o')
        unwanted.update(x for x in imports if x.startswith('fltp_'))
        unwanted.update(imports & {'htp_retrans_timer_ops', 'liblinux_get_system_free_pages',
                                   'liblinux_get_curr_ldk_buddy_step_wmark',
                                   'liblinux_get_sys_curr_reclaim_avail_buf'})
        required.add('CONFIG_IOMEM_LEDGER=y')
        needed.add('platform_source/basicplatform/mm/iomem_ledger.o')
        unwanted.update(imports & {'iomem_ledger_init', 'dmabuf_ledger_record',
                                   'dmabuf_ledger_remove', 'dmabuf_ledger_update_pid'})
        required.update(f'CONFIG_{key}=y' for key in ('KEYS', 'PROC_FS', 'FS_VERITY', 'FS_VERITY_BUILTIN_SIGNATURES'))
        needed.update(f'fs/verity/{obj}.o' for obj in
                      ('enable', 'hash_algs', 'init', 'measure', 'open', 'read_metadata', 'verify', 'signature'))
        needed.update({'security/keys/proc.o', 'security/keys/keyctl.o'})
    if profile in ('net-core', 'verity-core', 'sign-core'):
        required.update(f'CONFIG_{key}=y' for key in ('INET', 'IPV6', 'NETFILTER', 'BPF'))
        required.add('# CONFIG_HW_PACKET_FILTER_BYPASS is not set')
        unwanted.update(imports & {'hw_translate_hook_num', 'hw_bypass_skb', 'hw_hook_bypass_skb'})
    if required - config or needed - objects or unwanted:
        raise ValueError(f'missing {sorted((required - config) | (needed - objects))}, '
                         f'unexpected {sorted(unwanted)}')
    print('PASS VirtIO IOMMU linked, generic CMA retained without camera reuse or Huawei SMMU')

if __name__ == '__main__':
    check(Path(sys.argv[1]))
