"""Inventory ARM64 Kbuild objects against DevHost. Does not execute any guest code."""
import csv
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

out = Path(sys.argv[2]) if len(sys.argv) > 2 else Path('out/full')
devhost = Path(sys.argv[3]) if len(sys.argv)>3 else Path('out/devhost-build')
if len(sys.argv)>3 and (devhost/'config').read_bytes() != (out/'config').read_bytes():
    sys.exit('DevHost configuration does not match the selected kernel')
complete = (out/'vmlinux.objects').exists()
if not complete:
    print('Partial build only. Objects may be outside the final link selection.')
manifest = (out/('vmlinux.objects' if complete else 'partial.objects')).read_text().splitlines()
bundle = out/('kernel-objects.tar.gz' if complete else 'partial-objects.tar.gz')
if not manifest or len(manifest) != len(set(manifest)):
    sys.exit('Expected nonempty unique Kbuild object paths')
exports = {}
imports = {}
with tempfile.TemporaryDirectory() as tmp, tarfile.open(bundle, 'r|gz') as archive:
    paths = []
    for member in archive:
        if not member.isfile() or not member.name.endswith('.o') or member.size > 256 << 20:
            sys.exit(f'Unexpected archive entry {member.name}')
        path = Path(tmp)/f'{len(paths)}.o'
        with archive.extractfile(member) as src:
            path.write_bytes(src.read())
        paths.append(member.name)
    if paths != manifest:
        sys.exit('Kbuild archive and object list differ')
    for start in range(0, len(paths), 64):
        batch = [f'{i}.o' for i in range(start, min(start+64, len(paths)))]
        lines = subprocess.check_output([Path(sys.argv[1]).resolve()/'llvm-nm', '-A', '-g',
                                         *batch], text=True, cwd=tmp)
        for line in lines.splitlines():
            prefix, sep, entry = line.partition(':')
            if not sep or not entry.strip():
                continue
            symbol = entry.split()[-1]
            fields = entry.split()
            if len(fields) < 2:
                continue
            if fields[-2] in ('w','v'):
                continue
            table = imports if fields[-2] == 'U' else exports
            table.setdefault(symbol, set()).add(paths[int(prefix.split('.')[0])])
provided = set()
if (out/'liblinux.so').is_file():
    def dynamic(file, arg):
        lines = subprocess.check_output([Path(sys.argv[1])/'llvm-nm', '-D', arg, file], text=True)
        return {f[-1] for line in lines.splitlines() if len(f := line.split()) >= 2
                and f[-2] not in ('w', 'v')}
    needed = dynamic(out/'liblinux.so', '-u')
    provider = Path('out/libdh-lnxbase.so.1')
    provided = dynamic(provider, '--defined-only') if provider.is_file() else set()
    if out.name in ('verity-core', 'sign-core', 'next-sign-core'):
        for symbol, source, consumer in [
                ('pr_netlog', 'samples/ldk/netlog.o', 'arch/liblinux/net/drop_monitor.o'),
                ('pr_hisysevent', 'samples/ldk/netlog.o', 'arch/liblinux/net/drop_monitor.o'),
                ('print_process_pid_name', 'drivers/huawei_platform/power/pid_socket/pid_socket.o',
                 'net/ipv4/tcp_output.o')]:
            if exports.get(symbol) != {source} or consumer not in imports.get(symbol, set()) or symbol in needed:
                sys.exit(f'Missing native network diagnostic binding for {symbol}')
        for symbol in ('__stack_chk_guard', '__stack_chk_fail'):
            if 'arch/liblinux/kernel/printk.o' not in imports.get(symbol, set()):
                sys.exit(f'Missing instrumentation for {symbol}')
        if 'arch/liblinux/kernel/setup.o' not in imports.get('liblinux_pal_get_random_u64', set()):
            sys.exit('Missing guard initialization')
        if 'liblinux_send_memcheck_signal' not in needed & provided:
            sys.exit('Missing memory diagnostic signal binding')
        print('PASS network logging, kernel stack instrumentation and memory signal bindings')
        for symbol, consumer in [
                ('rdr_ap_early_init', 'init/main.o'),
                ('emergency_restart', 'drivers/staging/blackbox/blackbox_common.o'),
                ('liblinux_pal_fw_acquire_contents', 'arch/liblinux/drivers/firmware.o'),
                ('liblinux_pal_query_process_detail_info', 'samples/ldk/zircon_memcheck.o'),
                ('liblinux_pal_query_kill_report_detail_info', 'samples/ldk/zircon_memcheck.o'),
                ('liblinux_pal_set_memleak_ctrl_threshold', 'samples/ldk/zircon_memcheck.o')]:
            if symbol not in (needed & provided) or consumer not in imports.get(symbol, set()):
                sys.exit(f'Missing PAL binding for {symbol}')
        for source, consumer, symbols in [
                ('samples/ldk/zircon_boot_detector.o', 'drivers/staging/hievent/hievent_driver.o',
                 ('boot_detector_device_init', 'boot_detector_ioctl', 'boot_detector_poll',
                  'boot_detector_release')),
                ('samples/ldk/zircon_limits.o', 'kernel/sysctl.o',
                 ('sysctl_max_threads', 'overcommit_policy_handler'))]:
            for symbol in symbols:
                if (exports.get(symbol) != {source} or symbol in (needed | provided) or
                        consumer not in imports.get(symbol, set())):
                    sys.exit(f'Invalid Kbuild binding for {symbol}')
        print('PASS boot detector, thread and VM controls, recorder, firmware and memory bindings')
        log = 'liblinux_get_hm_log_buffer'
        if log not in (needed & provided) or 'arch/liblinux/kernel/printk.o' not in imports.get(log, set()):
            sys.exit('Missing LDK printk history provider')
        dac = 'samples/ldk/zircon_dac.o'
        detector = 'drivers/kill_info_detector/kill_info_detector.o'
        for symbol, source in [('liblinux_get_cred_dac', dac),
                               ('__init_current_process_info', 'arch/liblinux/kernel/cred.o'),
                               ('liblinux_ext_cred_init', 'arch/liblinux/security/security.o'),
                               ('get_kill_info', detector), ('set_kill_info', detector),
                               ('sysload_report_kill_info_ex', detector)]:
            if exports.get(symbol) != {source} or not imports.get(symbol) or symbol in needed:
                sys.exit(f'Missing internal binding for {symbol}')
            if symbol in ('__init_current_process_info', 'liblinux_ext_cred_init') and dac not in imports[symbol]:
                sys.exit(f'Missing credential reference to {symbol}')
        for symbol in ('lnxbase_current_cnode_idx', 'lnxbase_get_dac'):
            if symbol not in (needed & provided) or dac not in imports.get(symbol, set()):
                sys.exit(f'Missing supervisor DAC provider for {symbol}')
        print('PASS LDK process credentials, Zircon identity transport and exit events')
        dma = 'samples/ldk/zircon_dma_ops.o'
        vip = 'samples/ldk/zircon_vip.o'
        knobs = 'samples/ldk/zircon_sysctl.o'
        sysctl = {
            'drop_caches_sysctl_handler', 'mmap_rnd_bits_max', 'mmap_rnd_bits_min',
            'mmap_rnd_compat_bits_max', 'mmap_rnd_compat_bits_min', 'overcommit_kbytes_handler',
            'overcommit_ratio_handler', 'panic_print', 'panic_timeout', 'pid_max_max', 'pid_max_min',
            'print_fatal_signals', 'sysctl_admin_reserve_kbytes', 'sysctl_drop_caches',
            'sysctl_max_map_count', 'sysctl_nr_open', 'sysctl_nr_open_max', 'sysctl_nr_open_min',
            'sysctl_overcommit_kbytes', 'sysctl_overcommit_ratio', 'sysctl_user_reserve_kbytes',
            'vm_swappiness'}
        bindings = {
            'arch_teardown_dma_ops': (dma, {'drivers/amba/bus.o', 'drivers/base/dd.o',
                                             'drivers/base/platform.o', 'drivers/pci/pci-driver.o'}),
            'bus_set_iommu_ops': (dma, {'drivers/iommu/iommu.o'}),
            'liblinux_set_vip_pri': (vip, {'arch/liblinux/kernel/workqueue.o',
                                          'arch/liblinux/mm/native_gfp.o'})}
        for name in sysctl:
            consumer = 'fs/file_table.o' if name.startswith('sysctl_nr_open') else 'kernel/sysctl.o'
            bindings[name] = (knobs, {consumer})
        for name, (source, targets) in bindings.items():
            if (exports.get(name) != {source} or targets - imports.get(name, set())
                    or name in (needed | provided)):
                sys.exit(f'Wrong provider or references for {name}')
        if exports.get('arch_setup_dma_ops') != {'arch/arm64/mm/dma-mapping.o'}:
            sys.exit('Original ARM64 DMA setup missing')
        priority = 'liblinux_pal_thread_set_vip_prio'
        if priority not in (needed & provided) or imports.get(priority) != {vip}:
            sys.exit('Missing Zircon VIP worker binding')
        print('PASS ARM64 DMA setup and teardown, bus operations, 22 sysctl and worker bindings')
        for symbol, source, target in [
                ('platform_qos_add_request', 'platform_source/cee/drivers/qos/platform_qos.o',
                 'arch/liblinux/pm/qos.o'),
                ('dummy_con', 'drivers/video/console/dummycon.o', 'drivers/tty/vt/vt.o'),
                ('dac_mmap_min_addr', 'security/min_addr.o', 'kernel/sysctl.o'),
                ('mmap_min_addr_handler', 'security/min_addr.o', 'kernel/sysctl.o')]:
            if (exports.get(symbol) != {source} or target not in imports.get(symbol, set())
                    or symbol in (needed | provided)):
                sys.exit(f'Incorrect built-in provider or consumer for {symbol}')
        print('PASS platform QoS, VT console and mmap minimum address providers')
        time_sync = 'samples/ldk/time_sync.o'
        rtc = 'samples/ldk/zircon_rtc.o'
        for symbol, source, target in [
                ('liblinux_get_time_us', time_sync, 'samples/ldk/iofast.o'),
                ('liblinux_time_sync_early_no_rtc', time_sync, 'init/main.o'),
                ('liblinux_read_time_udata', rtc, time_sync),
                ('pmu_rtc_readtime', rtc, 'kernel/time/alarmtimer.o'),
                ('pmu_rtc_setalarmtime', rtc, 'kernel/time/alarmtimer.o'),
                ('rtc_time64_to_tm', 'drivers/rtc/lib.o', rtc)]:
            if (exports.get(symbol) != {source} or target not in imports.get(symbol, set())
                    or symbol in (provided | needed)):
                sys.exit(f'Wrong provider, missing call or shadowed time symbol {symbol}')
        for symbol in ('fl_rtc_sample', 'fl_rtc_program'):
            if symbol not in (needed & provided) or imports.get(symbol) != {rtc}:
                sys.exit(f'Missing RTC transport {symbol}')
        print('PASS Huawei timekeeper, RTC conversion and Zircon clock bindings')
        arkts = {'samples/ldk/zircon_arkts.o'}
        if (exports.get('xcollie_get_stack_arkts') != arkts or
                exports.get('xcollie_get_stack') != {'drivers/hwzerohung/zrhung_config.o'} or
                imports.get('save_cur_stack_trace_tsk') != arkts or
                'save_cur_stack_trace_tsk' not in (needed & provided)):
            sys.exit('Incorrect xcollie provider or missing stack trace backend')
        print('PASS native and ArkTS xcollie providers and Zircon stack trace export')
        keys = {'pmic_gpio_key_vol_updown_press_get', 'powerkey_register_notifier',
                'keypad_pmic_register_notifier', 'call_powerkey_notifiers', 'keypad_pmic_call_notifiers'}
        if keys - exports.keys() or keys & (provided | needed):
            sys.exit('Missing or shadowed native input notifiers')
        bridge = 'samples/ldk/input_keys.o'
        consumer = 'drivers/hwzerohung/watchpoint/wp_screen.o'
        for symbol, source, target in [
                ('powerkey_register_notifier', 'samples/ldk/powerkey_event.o', consumer),
                ('keypad_pmic_register_notifier', 'samples/ldk/keypad_pmic_event.o', consumer),
                ('call_powerkey_notifiers', 'samples/ldk/powerkey_event.o', bridge),
                ('keypad_pmic_call_notifiers', 'samples/ldk/keypad_pmic_event.o', bridge),
                ('pmic_gpio_key_vol_updown_press_get', bridge, consumer),
                ('input_register_handler', 'drivers/input/input.o', bridge)]:
            if exports.get(symbol) != {source} or target not in imports.get(symbol, set()):
                sys.exit(f'Unexpected input routing for {symbol}')
        print('PASS native power and volume key notifiers and state')
        timing = {'boot_record', 'do_boottime_initcall', 'dfx_getcurtime', 'set_boot_time_keypoint'}
        if timing - (needed & provided):
            sys.exit('Missing boot timing interfaces')
        print('PASS native initcall timing bindings')
        teek = {'TEEK_' + name for name in ('InitializeContext', 'FinalizeContext', 'OpenSession',
                                            'CloseSession', 'InvokeCommand')}
        if teek - needed or teek - provided or teek & exports.keys():
            sys.exit('Missing TEEK binding or shadowed TEEK implementation')
        print('PASS TEEK client imports and backend exports')
        wake = {'liblinux_pal_' + op + '_wakeup_trad' for op in ('append', 'sync')}
        if wake - (needed & provided):
            sys.exit('Missing socket wakeup imports or PAL definitions')
        print('PASS native socket wakeup bindings')
        hooks = {'__trace' + kind + '_hck_vh_usb_audio_' + op
                 for kind in ('point', 'iter') for op in (
                     'check_auto_suspend', 'connect', 'ctrl_wake_up', 'disconnect', 'set_chip')}
        if hooks - exports.keys() or hooks & needed:
            sys.exit('Missing original USB audio hooks in generic USB configuration')
        print('PASS Huawei USB audio tracepoints and iterators')
        ledger = {f'liblinux_pal_{kind}_memcg_{op}' for kind in ('gpu', 'dmabuf')
                  for op in ('charge', 'uncharge')}
        core_funcs = {'iomem_ledger_init', 'dmabuf_ledger_update_pid',
                      'dmabuf_ledger_record', 'dmabuf_ledger_remove'}
        if ledger - provided or ledger - needed or core_funcs - exports.keys() or core_funcs & needed:
            sys.exit('Incomplete DMA-BUF ledger or PAL accounting bindings')
        print('PASS vendor DMA-BUF ledger and PAL accounting symbols')
        heap = {'dma_heap_do_cache_op', 'is_dma_heap_dmabuf', 'mm_dmaheap_report_leak_event'}
        if heap - exports.keys() or heap & (needed | provided):
            sys.exit('Missing or shadowed Huawei DMA heap implementation')
        swap = {'liblinux_pal_mem_swap_' + suffix for suffix in (
            'space_init', 'space_deinit', 'alloc_extentid', 'alloc_extentid_all',
            'free_extentid', 'free_extentid_all', 'in_range', 'out_range')}
        swap.update('liblinux_pal_ldk_dmabuf_' + suffix for suffix in
                    ('process_thread_get', 'process_thread_set', 'quickscan'))
        swap.update({'liblinux_pal_get_task_sched_time', 'liblinux_pal_thread_set_vip_prio_by_tid'})
        if swap - (provided & needed):
            sys.exit(f'Incomplete DMA-BUF reclaim bindings: {swap - (provided & needed)}')
        print('PASS DMA-BUF swap, pressure and resume PAL bindings')
        power = {'liblinux_pal_' + suffix for suffix in (
            'sub_shrinker_register', 'sub_shrinker_unregister', 'suspend_cnt_read',
            'get_cpu_idle_time', 'cpufreq_quick_get', 'cpufreq_quick_get_max',
            'cpufreq_quick_get_hw_max', 'get_freq_privileged_user')}
        if power - (provided & needed):
            sys.exit(f'Incomplete reclaim or power bindings: {power - (provided & needed)}')
        print('PASS native buddy shrinker and power PAL bindings')
        threads = {'liblinux_pal_' + name for name in (
            'thread_create_task_init', 'thread_exit_ex', 'thread_join_ex',
            'thread_sched_cref', 'is_thread_ctx', 'thread_setaffinity', 'sched_setaffinity', 'irq_set_affinity_hint',
            'set_user_nice', 'thread_setscheduler', 'thread_set_slv',
            'thread_set_task_boost', 'thread_dump')}
        threads.add('hm_actv_local_thread_vpid_of')
        if threads - provided or threads - needed:
            sys.exit(f'Incomplete kernel thread bindings: {threads - (provided & needed)}')
        print('PASS kernel thread lifecycle and affinity symbols')
        metadata = {'liblinux_pal_vmemmap_init', 'liblinux_pal_iofast_page_info_init',
                    'liblinux_pal_page_alloc_unpopulate', 'liblinux_vmemmap_pg_populate',
                    'liblinux_vmemmap_pg_unpopulate'}
        if metadata - (provided & needed):
            sys.exit(f'Incomplete vmemmap bindings: {metadata - (provided & needed)}')
        print('PASS page metadata symbols')
        mmc = {'get_bootdevice_type', 'set_bootdevice_cid',
               'set_bootdevice_manfid', 'set_bootdevice_product_name'}
        if mmc - (provided & needed):
            sys.exit(f'Incomplete MMC bindings: {mmc - (provided & needed)}')
        print('PASS MMC boot device symbols')
        ram = {'liblinux_pal_page_alloc_init', 'liblinux_pal_page_allocator_get',
               'lnxbase_iofast_alloc_pfn_v', 'lnxbase_iofast_free_pfn_v', 'liblinux_va_to_pa'}
        ram.update({'lnxbase_iofast_compound_alloc', 'lnxbase_iofast_update_dev_reserve',
                    'lnxbase_iofast_compact_pfn_v', 'liblinux_pal_get_time_us'})
        upstream = {'liblinux_iofast_alloc_page', 'liblinux_iofast_free_pages',
                    'liblinux_iofast_alloc_pfn_v', 'liblinux_iofast_free_pfn_v',
                    'liblinux_iofast_compact_pfn_v', 'liblinux_iofast_stat_move'}
        if upstream - exports.keys() or upstream & provided:
            sys.exit('Missing or shadowed Huawei IOFAST functions')
        freezer = {'fl_freezer_request', 'liblinux_pal_thread_set_freezable',
                   'liblinux_pal_thread_try_to_freeze', 'liblinux_pal_thread_freezing',
                   'liblinux_pal_thread_freezer_count'}
        missing = (ram | freezer) - (provided & needed)
        if missing:
            sys.exit(f'Incomplete RAM or freezer bindings: {missing}')
        print('PASS guest RAM and LDK freezer bindings')
        mapping = {'liblinux_pal_change_secpage_range', 'liblinux_pal_change_secpage_range_batch',
                   'liblinux_pal_flush_cache_range', 'lock_guest', 'unlock_guest',
                   'liblinux_pal_vfs_ioctl', 'liblinux_pal_ksys_sync'}
        mapping.update({'liblinux_pal_' + name for name in (
            'gdentry', 'ipermission', 'thread_get_qos', 'thread_sched_trans',
            'capable', 'cred_capable', 'get_cred_ext', 'set_iowait', 'clr_iowait',
            'cma_area_init', 'cma_alloc', 'cma_release', 'charge_mlock', 'uncharge_mlock',
            'module_alloc_init', 'module_alloc_prepare', 'module_alloc_prepare_hkip',
            'module_alloc_release', 'set_pageattr', 'set_pageattr_ex')})
        mapping.update({'liblinux_pal_proxy_register', 'liblinux_pal_copy_from_caller',
                        'liblinux_pal_copy_to_caller', 'liblinux_pal_fpu_save', 'liblinux_pal_fpu_restore',
                        'liblinux_pal_current_mm', 'liblinux_process_pid', 'current_thread_name_fill',
                        'liblinux_pal_query_main_thread'})
        mapping.update({'liblinux_populate_bss', '__liblinux_assign_vma_info',
                        'liblinux_pal_snapshot_revoked', 'liblinux_pal_find_vma_by_mm'})
        mapping.update('liblinux_pal_usermap_' + name for name in
                       ('alloc_va', 'prepare', 'finish', 'munmap'))
        if 'devhost_backend_register_umap_ops' not in provided:
            sys.exit('Missing DevHost VMA close registration')
        mapping.update('liblinux_pal_' + name for name in ('calloc', 'free', 'mutex_lock', 'mutex_unlock', 'get_log_usertype'))
        mm = {'__get_mm_by_vskey', '__init_current_mm_info', 'liblinux_free_mm', '__liblinux_mm_release'}
        if mm - exports.keys() or mm & (provided | needed):
            sys.exit('Missing or shadowed native LDK address space implementation')
        stats = {'liblinux_set_ldk_stat_registered', 'liblinux_get_ldk_stat_size',
                 'liblinux_get_ldk_stat_common', 'liblinux_get_system_free_pages'}
        if stats - dynamic(out/'liblinux.so', '--defined-only') or stats & provided:
            sys.exit('Missing or shadowed LDK statistics entry points')
        print('PASS original LDK statistics interface')
        if mapping - (provided & needed):
            sys.exit(f'Incomplete mapping or VFS bindings: {mapping - (provided & needed)}')
        print('PASS linear mapping, cache and VFS gate symbols')
    with (out/'dynamic-deps.tsv').open('w') as report:
        print('symbol', 'lnxbase', 'referencing_objects', sep='\t', file=report)
        for symbol in sorted(needed):
            print(symbol, int(symbol in provided), ','.join(sorted(imports.get(symbol, ()))),
                  sep='\t', file=report)
    print(len(needed), 'strong DSO imports,', len(needed & provided), 'lnxbase name matches')
with (devhost/'deps.tsv').open() as f:
    rows = list(csv.DictReader(f, delimiter='\t'))
missing = {r['symbol'] for r in rows if r['origin']=='module' and r['partial_link']=='undefined'}
with (out/'devhost-candidates.tsv').open('w') as f:
    print('symbol', 'global_definitions', sep='\t', file=f)
    for symbol in sorted(missing):
        print(symbol, ','.join(sorted(exports.get(symbol, ()))), sep='\t', file=f)
print(len(paths), 'objects,', len(exports), 'distinct globals')
print(len(missing & exports.keys()), 'of', len(missing), 'remaining direct imports have name matches')
print('Inventory only. No final link, ABI or module export checks.')

# Check the actual link after Huawei's override pass. Import counts on the
# resulting relocatable file include transitive core and PAL dependencies.
if (out/'vmlinux.o').is_file():
    import re
    llvm = Path(sys.argv[1])
    module = devhost/'devhost.o'
    combined = out/'devhost-core.o'
    subprocess.run([llvm/'ld.lld', '-r', out/'vmlinux.o', module, 'out/zircon-pal.a',
                    '-o', combined], check=True)
    text = subprocess.check_output([llvm/'llvm-nm', '-u', combined], text=True)
    undefined = set(re.findall(r'^\s*U (\S+)$', text, re.M))
    direct = {r['symbol'] for r in rows if r['origin']=='module'}
    if out.name in ('sign-core', 'next-sign-core'):
        timers = {'lnxbase_vtimer_init', 'lnxbase_vtimer_set_next_event'}
        if not timers <= direct or timers & undefined or not timers <= provided:
            sys.exit('DevHost virtual timer bindings missing from module, PAL or partial link')
        print('PASS DevHost virtual timer imports resolved by Zircon PAL')
    for name, symbols in [('combined.imports', undefined), ('devhost-missing', direct & undefined)]:
        (out/name).write_text(''.join(s+'\n' for s in sorted(symbols)))
    print('ARM64 partial link resolved', len(direct-undefined), 'of', len(direct),
          'direct DevHost imports, remaining', len(direct & undefined))
    print('Combined strong imports', len(undefined), 'PAL',
          sum(s.startswith('liblinux_pal_') for s in undefined))
