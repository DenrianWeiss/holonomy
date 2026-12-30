"""Run an isolated ARM64 Fuchsia userboot test without attaching host disks."""
from pathlib import Path
from contextlib import nullcontext
from qemu_network import network_args
from accelerator import backend
from boot_watch import BootFailure, run_serial
import subprocess, sys, os, re, time, struct, tempfile, hashlib
out = Path(__file__).resolve().parents[1] / 'out'
base = out
ota = '--ota' in sys.argv
if ota:
    out = Path(os.environ.get('OTA_RUN', base/'redownload/run')).resolve()
name = sys.argv[1]
from hilog import hilog_config
try:
    hilog_selection = hilog_config(sys.argv)
except ValueError as error:
    sys.exit(str(error))
dev_ca = None
if '--dev-verity-ca' in sys.argv:
    i = sys.argv.index('--dev-verity-ca')
    if (sys.argv.count('--dev-verity-ca') != 1 or i + 1 >= len(sys.argv)
            or not {'--integrated', '--ota'} <= set(sys.argv)
            or not {'--sign-core', '--policy-sign-core'}.intersection(sys.argv)):
        sys.exit('--dev-verity-ca FILE requires integrated OTA sign-core')
    from verity_ca import public_root
    try:
        dev_ca = public_root(sys.argv[i + 1])
    except (OSError, ValueError) as error:
        sys.exit(f'Invalid development root ({error})')
    del sys.argv[i:i + 2]
pci_conflict = '--pci-conflict' in sys.argv
if pci_conflict and (name != 'fl-core' or set(sys.argv[2:]) != {
        '--pci-conflict', '--policy-sign-core', '--ext4-probe'}):
    sys.exit('PCI conflict injection requires the isolated policy ext4 probe')
assert name in ('fl-dac','fl-ops','fl-rtc','fl-module','fl-xeg','fl-dma-ipc','fl-dma-vfs','fl-dma','fl-test','fl-init','fl-ldk','fl-core')
fscrypt_probe = '--fscrypt-probe' in sys.argv
if fscrypt_probe:
    if sys.argv[1:] != ['fl-core', '--el5-sign-core', '--fscrypt-probe']:
        sys.exit('fscrypt requires the isolated EL5 test kernel and its own disk')
    sys.argv[-1] = '--ext4-probe'
elif '--el5-sign-core' in sys.argv and '--integrated' not in sys.argv and '--ext4-probe' not in sys.argv:
    sys.exit('EL5 kernel requires integrated boot or an isolated ext4 probe')
sign_options = [arg for arg in sys.argv if arg in ('--sign-core', '--next-sign-core', '--policy-sign-core', '--el5-sign-core')]
if len(sign_options) > 1:
    sys.exit('Select one signing kernel')
sign_option = sign_options[0] if sign_options else '--sign-core'
sign_core = sign_option in sys.argv
core_dir = sign_option[2:] if sign_core else 'verity-core'
x509_probe = '--x509-probe' in sys.argv
if x509_probe and not sign_core:
    sys.exit('X.509 probe requires the isolated sign core')
ext4_probe = x509_probe or '--ext4-probe' in sys.argv
initcalls = '--initcalls' in sys.argv or ext4_probe
start_core = '--start-core' in sys.argv or initcalls
if start_core and (name != 'fl-core' or set(sys.argv[2:]) - {'--pci-conflict'} != {'--' + core_dir, '--x509-probe' if x509_probe else '--ext4-probe' if ext4_probe else '--initcalls' if initcalls else '--start-core'}):
    sys.exit('Early kernel startup requires the isolated verity core without disks')
artifact = 'fl-core-initcalls' if initcalls else 'fl-core-start' if start_core else name
live='--run' in sys.argv
exe='fl-live' if live else 'fl-observe' if '--observe' in sys.argv else 'fl-long' if '--long' in sys.argv else name
if ext4_probe:
    artifact = exe = 'fl-x509-probe' if x509_probe else 'fl-ext4-probe'
    if fscrypt_probe:
        artifact = exe = 'fl-fscrypt-probe'
    if core_dir == 'policy-sign-core':
        artifact += '-policy'
    if core_dir == 'el5-sign-core' and not fscrypt_probe:
        artifact += '-el5'
    if core_dir == 'next-sign-core':
        artifact += '-candidate'
    if pci_conflict:
        artifact += '-conflict'
virtgpu='--virtgpu' in sys.argv
desktop = '--desktop' in sys.argv
firstboot = '--firstboot' in sys.argv
integrated = '--integrated' in sys.argv
extended_boot = '--extended-boot' in sys.argv
if extended_boot and not (firstboot and integrated):
    sys.exit('--extended-boot requires --firstboot --integrated')
boot_seconds = int(os.environ.get('FL_FIRSTBOOT_SECONDS', '900')) if extended_boot else 600
if extended_boot and boot_seconds not in (900, 1200, 1800):
    sys.exit('FL_FIRSTBOOT_SECONDS must be 900, 1200 or 1800 for --extended-boot')
smoke = '--smoke' in sys.argv
usb_check = '--usb-check' in sys.argv
if usb_check and (not integrated or smoke or not sign_core):
    sys.exit('--usb-check requires integrated sign-core without smoke')
if sign_core and not (integrated or ext4_probe):
    sys.exit('--sign-core requires the ext4 probe or integrated OTA boot')
if smoke and not integrated:
    sys.exit('--smoke requires --integrated')
if firstboot and (usb_check or smoke):
    sys.exit('--firstboot is incompatible with short observation windows')
tee_instance = None
if '--tee-store' in sys.argv:
    i = sys.argv.index('--tee-store')
    if (i + 1 >= len(sys.argv) or not integrated or not sign_core or
            not (smoke or (extended_boot and boot_seconds == 1800))):
        sys.exit('--tee-store DIR requires integrated sign core and smoke or 1800s boot')
    from tee_host import host
    tee_instance = Path(sys.argv[i + 1]).absolute()
    del sys.argv[i:i + 2]
izirconee = '--izirconee' in sys.argv
if izirconee:
    if tee_instance or not integrated or not sign_core or not (smoke or (extended_boot and boot_seconds == 1800)):
        sys.exit('--izirconee requires the integrated smoke or 1800s sign profile without --tee-store')
    sys.argv.remove('--izirconee')
gadget = '--functionfs' in sys.argv
if gadget:
    if not integrated or tee_instance:
        sys.exit('--functionfs requires integrated mode without the dedicated TEE console')
    sys.argv.remove('--functionfs')
native_nearlink = '--nearlink-native' in sys.argv
if native_nearlink:
    if name != 'fl-init' or not ota:
        sys.exit('--nearlink-native requires fl-init --ota')
    sys.argv.remove('--nearlink-native')
if integrated and (name != 'fl-init' or set(sys.argv[2:]) - {'--smoke', sign_option, '--usb-check', '--firstboot', '--extended-boot', '--no-virtio-input', '--display'} != {
        '--integrated', '--ota', '--capture', '--observe', '--virtgpu', '--graphics-gl', '--desktop'}):
    sys.exit('--integrated requires fl-init --ota --capture --observe --virtgpu --graphics-gl --desktop')
if firstboot and not desktop:
    sys.exit('--firstboot requires --desktop')
if desktop and not (ota and virtgpu and name == 'fl-init'):
    sys.exit('Desktop capture requires OTA init and virtgpu')
if virtgpu:
    if '--gpu-probe' in sys.argv or name not in ('fl-test','fl-init'):
        sys.exit('Invalid virtio scanout mode')
    if name=='fl-test' and '--scanout' in sys.argv:
        exe='fl-virtgpu-io' if os.getenv('FL_PIXEL_TEST') == '1' else 'fl-virtgpu-test'
    elif name=='fl-init' and '--observe' in sys.argv and '--capture' in sys.argv:
        exe='fl-firstboot' if firstboot else 'fl-desktop' if desktop else 'fl-virtgpu'
    else:
        sys.exit('Expected scanout test or observe capture')
extra=['-e','data/harmony.root=harmony.root','-e','data/harmony.ram=harmony.ram'] if name=='fl-init' else []
if integrated:
    exe = 'fl-integrated-smoke' if smoke else 'fl-integrated-usb' if usb_check else 'fl-integrated-install' if boot_seconds == 1200 else 'fl-integrated-extended' if extended_boot else 'fl-integrated-firstboot' if firstboot else 'fl-integrated'
    if extended_boot and boot_seconds == 1800:
        exe = 'fl-integrated-long'
    if izirconee:
        exe = 'fl-integrated-iz-smoke' if smoke else 'fl-integrated-iz-install'
    if tee_instance:
        exe = 'fl-integrated-tee-smoke' if smoke else 'fl-integrated-tee-install'
    extra += ['-e', f'lib/libdh-lnxbase.so.1={base}/libdh-lnxbase.so.1',
              '-e', f'lib/liblinux.so={base}/{core_dir}/guest.so']
epoch = int(time.time())
if name == 'fl-init':
    if ota and not native_nearlink:
        # QEMU virt exposes no NearLink controller. Retain the source image.
        # Preserve the emulator profile for services needing factory credentials.
        model = os.environ.get('FL_QEMU_MODEL', 'emulator')
        if model not in ('emulator', 'virt'):
            sys.exit('FL_QEMU_MODEL must be emulator or virt')
        hdm_trace = os.getenv('FL_HDM_TRACE', '0')
        if hdm_trace not in ('0', '1') or (hdm_trace == '1' and model != 'emulator'):
            sys.exit('FL_HDM_TRACE=1 requires FL_QEMU_MODEL=emulator')
        # Private first-boot volumes install all system packages. Provision a
        # bounded virtual-board budget without modifying the signed OTA.
        fresh_install = os.getenv('FL_OOBE_FRESH') == '1'
        grace = os.getenv('FL_QEMU_INSTALL_GRACE_MS', '180000' if fresh_install else '0')
        if not grace.isascii() or not grace.isdecimal() or int(grace) > 180000:
            sys.exit('FL_QEMU_INSTALL_GRACE_MS expects 0..180000')
        if fresh_install and int(grace):
            (out/'qemu-install.bin').write_bytes(struct.pack('<I', int(grace)))
            extra += ['-e', 'data/qemu-install.bin=qemu-install.bin']
            print(f'QEMU first install watchdog allowance {grace} ms', flush=True)
        selector = b'H' if hdm_trace == '1' else b'2' if model == 'virt' else b'1'
        (out / 'qemu-virt.bin').write_bytes(selector)
        extra += ['-e', 'data/qemu-virt.bin=qemu-virt.bin']
    (out/'rtc.bin').write_bytes(struct.pack('<Q', epoch))
    extra += ['-e', 'data/rtc.bin=rtc.bin']
    if '--graphics-gl' in sys.argv:
        if not ota or not virtgpu:
            sys.exit('The GL profile requires OTA and virtgpu')
        (out / 'graphics-api.bin').write_bytes(b'0')
        extra += ['-e', 'data/graphics-api.bin=graphics-api.bin']
if name in ('fl-dma', 'fl-ldk', 'fl-core'):
    pal = 'pci-conflict.so' if pci_conflict else 'libdh-lnxbase.so.1'
    extra=['-e', 'lib/libdh-lnxbase.so.1=' + pal]
if name == 'fl-module':
    extra=['-e','lib/libdh-lnxbase.so.1=libdh-lnxbase.so.1','-e','lib/layout.so=layout.so']
if name == 'fl-xeg':
    extra=['-e','lib/libxengine.so=xengine/libxengine.so']
if name == 'fl-core':
    cores = {sign_option: sign_option[2:], '--verity-core': 'verity-core', '--virt-core': 'virt-core', '--net-core': 'net-core', '--portable': 'portable-core'}
    selected = [path for option, path in cores.items() if option in sys.argv]
    if len(selected) > 1:
        sys.exit('Select one core variant')
    extra += ['-e', 'lib/liblinux.so=' + (selected[0] + '/guest.so' if selected else 'liblinux.so')]
# Commercial cold install traverses several GiB of package data in addition
# to the resident services. Keep the historical sizes for shorter profiles.
ram_mib = int(os.environ.get('QEMU_RAM_MIB', '12288' if firstboot or integrated else '7168'))
smp_count = os.environ.get('QEMU_SMP', '8' if firstboot else '4')
if not smp_count.isdigit() or not 1 <= int(smp_count) <= 16:
    sys.exit('QEMU_SMP outside supported range 1..16')
if ram_mib < 1024 or ram_mib > 65536:
    sys.exit('QEMU_RAM_MIB outside supported range')
# Keep room for a burst of installer writes and fork while old package
# pages are still eligible for eviction. Only tune the QEMU cold boot.
# Allow comparing buffered diagnostics against the original serial path.
bypass = os.environ.get('FL_BYPASS_DEBUGLOG', 'true')
if bypass not in ('true', 'false'):
    sys.exit('FL_BYPASS_DEBUGLOG expects true or false')
pressure = ''
if firstboot:
    # Start aging cold package pages well before the installer's write
    # burst. Avoid the old 3 GiB watermark that overlapped initial forks.
    critical = min(768, max(128, ram_mib // 20))
    warning = min(2048, max(256, ram_mib // 8))
    pressure = (f' kernel.oom.warning-mb={warning} kernel.oom.critical-mb={critical}'
                ' kernel.oom.evict-at-warning=true kernel.oom.eviction-delay-ms=200'
                ' kernel.oom.evict-continuous=true kernel.page-scanner.start-at-boot=true'
                ' kernel.page-scanner.enable-eviction=true')
# Original OH init maps cmdline hardware/bootslots to ohos.boot.* before ReadConfig;
# ROM fstab device names carry no _a/_b suffix, so bootslots=1 keeps names unchanged.
fl_hardware = os.environ.get('FL_HARDWARE', 'KirinX90')
if not re.fullmatch(r'[A-Za-z0-9_]{1,32}', fl_hardware):
    sys.exit('FL_HARDWARE must match [A-Za-z0-9_]{1,32}')
hw_boot_args = (f'hardware={fl_hardware} androidboot.hardware={fl_hardware} '
                f'ohos.boot.hardware={fl_hardware} bootslots=1 '
                'ohos.boot.uapp_ctx.auth_role=0 ohos.boot.uapp_ctx.match_nonce=1')
if integrated:
    runner = base / 'runner-core'
    image = base / exe
    if runner.exists() and (not image.exists() or runner.stat().st_mtime_ns > image.stat().st_mtime_ns):
        sys.exit(f'{exe} predates runner-core. Rebuild with make out/{exe}')
    print(f'Integrated image {exe} sha256={hashlib.sha256(image.read_bytes()).hexdigest()}', flush=True)
with tempfile.TemporaryDirectory() as tmp:
    if hilog_selection:
        log_file = Path(tmp) / 'hilog.bin'
        log_file.write_bytes(hilog_selection)
        extra += ['-e', f'data/hilog.bin={log_file}']
    if dev_ca:
        ca_file = Path(tmp) / 'root.der'
        ca_file.write_bytes(dev_ca)
        print('Development fs-verity root SHA256', hashlib.sha256(dev_ca).hexdigest(), flush=True)
        extra += ['-e', f'data/dev-verity.der={ca_file}']
    # The virtual board already exposes /data via the workspace and volume
    # hub. Do not run a physical HMFS checker on that composite filesystem.
    if (ota and integrated and fl_hardware == 'KirinX90' and
            os.environ.get('FL_PHYSICAL_USERDATA', '0') != '1'):
        sys.path.insert(0, str(base.parent / 'update-loader'))
        from drivers import entries, chunks
        from virt_fstab import board_fstab
        for path, entry in entries(out, 'harmony.root'):
            if path == '/vendor/etc/fstab.KirinX90':
                adapted = board_fstab(b''.join(chunks(out, *entry)))
                if adapted is not None:
                    board_file = Path(tmp) / 'fstab.KirinX90'
                    board_file.write_bytes(adapted)
                    extra += ['-e', f'data/virt-fstab.KirinX90={board_file}']
                    print('QEMU /data uses the workspace and volume hub', flush=True)
                break
    if ota and integrated and fl_hardware == 'KirinX90' and firstboot:
        sys.path.insert(0, str(base.parent / 'update-loader'))
        sys.path.insert(0, str(base.parent / 'egl-driver'))
        from virt_codec import codec_image
        overlay = Path(tmp) / 'virt-codec.root'
        codec_image(out, base / 'codec/ohos/libomx_audio_codec.z.so', overlay)
        extra[extra.index('data/harmony.root=harmony.root')] = f'data/harmony.root={overlay}'
        print('QEMU HDF binds VDEC/VENC device paths and software AVC/HEVC encoders', flush=True)
    hw_args_file = Path(tmp) / 'hw-boot-args'
    hw_args_file.write_text(hw_boot_args, encoding='ascii')
    extra += ['-e', f'data/hw-boot-args={hw_args_file}']
    subprocess.run([sys.executable, '-B', str(Path(__file__).resolve().with_name('zbi.py')),
                    '-o', artifact+'.zbi', base/'fuchsia.zbi', '-e',
                    f'bin/{name}={base/exe}',*extra,'-T','CMDLINE','-e',
                    'userboot.test.next=bin/'+name+(f'+{epoch}' if name=='fl-core' else '')+('+initcalls' if initcalls else '+start' if start_core else '')+' kernel.bypass-debuglog='+bypass+pressure+' '+hw_boot_args],cwd=out,check=True)
accel, cpu = backend()
disks=[]
if '--disks' in sys.argv or name=='fl-init':
    folder=Path(os.environ.get("IMAGE", Path.home()/"Library/Huawei/Sdk/system-image/HarmonyOS-7.0.0/tablet_arm")).resolve()
    disks=['-global','virtio-mmio.force-legacy=false']
    if ota:
        folder=out
    parts = [f'pages{i}' for i in range(4)] if ota else ('system','vendor','sys_prod','userdata')
    # The guest pager submits one read at a time across all ROM disks.
    # Service its virtqueues independently of Cocoa redraws and QMP.
    io_suffix = ''
    if integrated and '--display' in sys.argv and os.getenv('FL_ROM_IOTHREAD','1') == '1':
        disks += ['-object', 'iothread,id=romio']
        io_suffix = ',iothread=romio'
    for part in parts:
        path=folder/(part+'.img')
        if not path.is_file():sys.exit('Missing '+str(path))
        disks+=['-drive',f'file={str(path).replace(",",",,")},format=raw,if=none,id={part},readonly=on',
                '-device',f'virtio-blk-device,drive={part}{io_suffix}']
from qemu_display import graphics_args, integrated_size, input_args
if integrated and name == 'fl-init' and '--no-virtio-input' not in sys.argv:
    disks += input_args(os.getenv('FL_QEMU_POINTER', 'mouse'), os.getenv('FL_MOUSE_SCALE', '100'))
vtest = os.getenv('FL_VTEST_SOCKET')
renderers = [vtest] if vtest else []
if vtest and os.getenv('FL_VTEST_RESERVE'):
    renderers.extend(os.environ['FL_VTEST_RESERVE'].split(os.pathsep))
if len(renderers) > 3 or len(set(renderers)) != len(renderers):
    sys.exit('Expected distinct supported renderer sockets')
display_ctl = os.getenv("FL_DISPLAY_CONTROL")
if display_ctl and (not integrated or not vtest or display_ctl in renderers or len(renderers)!=3):
    sys.exit('Display control requires three isolated renderer endpoints')
for path in renderers + ([display_ctl] if display_ctl else []):
    endpoint = Path(path)
    if (not (integrated or exe == 'fl-virtgpu-io') or not endpoint.is_absolute() or not endpoint.is_socket() or
            endpoint.is_symlink() or endpoint.stat().st_uid != os.getuid() or
            endpoint.parent.stat().st_uid != os.getuid() or endpoint.parent.stat().st_mode & 0o077 or
            ',' in path):
        sys.exit('FL_VTEST_SOCKET requires a private local renderer socket and integrated mode')
trace_port = integrated and name == 'fl-init' and '--capture' in sys.argv and os.getenv('FL_VIRTIO_LOG') == '1'
if gadget or vtest or trace_port:
    # Keep physical device access and network listeners out of this transport.
    # QEMU runs inside out. A fresh private directory also avoids stale sockets.
    gadget_dir = Path(tempfile.mkdtemp(prefix='ffs-', dir=out))
    disks += ['-device', f'virtio-serial-device,id=flffs,max_ports={8 if display_ctl else 7 if trace_port else 3 + len(renderers)}']
    for idx, func in enumerate(('adb', 'hdc') if gadget else (), 1):
        endpoint = gadget_dir.name + '/' + func + '.sock'
        disks += ['-chardev', f'socket,id=fl{func},path={endpoint},server=on,wait=off',
                  '-device', f'virtserialport,bus=flffs.0,nr={idx},name=fl.ffs.{func},chardev=fl{func}']
        print(f'FunctionFS {func} bulk stream {out / endpoint}', flush=True)
    for idx, path in enumerate(renderers, 3):
        port_name = 'fl.virgl' if idx == 3 else f'fl.virgl{idx}'
        disks += ['-chardev', f'socket,id=flvirgl{idx},path={path},server=off',
                  '-device', f'virtserialport,bus=flffs.0,nr={idx},name={port_name},chardev=flvirgl{idx}']
        print(f'VirGL vtest transport on virtio serial port {idx}', flush=True)
    if display_ctl:
        disks += ['-chardev',f'socket,id=flcontrol,path={display_ctl},server=off',
                  '-device','virtserialport,bus=flffs.0,nr=7,name=fl.display,chardev=flcontrol']
    if trace_port:
        disks += ['-chardev', 'file,id=fltrace,path=virtio.log',
                  '-device', 'virtserialport,bus=flffs.0,nr=6,name=fl.trace,chardev=fltrace']
screen_size = integrated_size(base) if integrated else (1024, 600)
screen_tag = '%dx%d' % screen_size
graphics = graphics_args(name, window='--display' in sys.argv,
                         capture='--scanout' in sys.argv or '--capture' in sys.argv,
                         virtgpu=virtgpu, size=screen_size)
if os.getenv('FL_INTERACTIVE_QMP') == '1' and '--capture' in sys.argv:
    if out.stat().st_mode & 0o077 or out.stat().st_uid != os.getuid():
        sys.exit('Interactive QMP needs a private capture directory')
    graphics += ['-qmp', 'unix:interactive.sock,server=on,wait=off']
if '--display' in sys.argv and '--capture' in sys.argv:
    graphics += ['-name', 'libflinux — ' + out.name]
    print('QEMU Cocoa window with QMP capture:', out.name, flush=True)
if '--gpu-probe' in sys.argv:
    if not ota or name!='fl-init' or '--capture' not in sys.argv:
        sys.exit('GPU probe requires OTA capture')
    graphics += ['-device','virtio-gpu-device']
if trace_port:
    graphics[graphics.index('-serial') + 1] = 'file:uart.log'
network = network_args(os.getenv('FL_VNET', 'none'), integrated, smoke)
log = out/(artifact+'.log')
try:
    command=['qemu-system-aarch64','-M','virt,gic-version=3','-accel',accel,'-cpu',cpu,
                    '-m',str(ram_mib),'-smp',smp_count,*graphics,'-monitor','none',
                    *disks,*network,'-kernel',str(base/'shim.bin'),'-initrd',artifact+'.zbi',
                    '-append','console=ttyAMA0 '+hw_boot_args,'-no-reboot']
    if '--scanout' in sys.argv or '--capture' in sys.argv:
        from scanout import check
        at = 18 if smoke else 84 if usb_check else boot_seconds-6 if firstboot else 294 if desktop else 174 if '--observe' in sys.argv else 84 if '--long' in sys.argv else 18
        with (host(tee_instance) if tee_instance else nullcontext()) as port:
            if port:
                command += ['-chardev', f'socket,id=fltee,fd={port.fileno()},server=off',
                            '-device', 'virtio-serial-device,id=fltee_bus,max_ports=1',
                            '-device', 'virtconsole,bus=fltee_bus.0,nr=0,chardev=fltee']
            check(command, out, name, at=at, firstboot=firstboot, integrated=integrated, size_px=screen_size,
                  pass_fds=(port.fileno(),) if port else ())
    else:
        timeout = 1200 if accel == 'tcg' else 320
        if start_core and accel != 'tcg':
            timeout = 120 if x509_probe or ext4_probe else 60
        run_serial(command, cwd=out, log=log, init=name == 'fl-init', live=live,
                   timeout=None if live else timeout)
except BootFailure as error:
    try:
        (out / 'boot-failure.txt').write_text(str(error) + '\n', encoding='utf-8')
    except OSError:
        pass
    sys.exit(str(error))
if live:
    sys.exit(0)
s=log.read_text(errors='replace')
if core_dir == 'el5-sign-core':
    if 'FL_EXT4 op=private-mount rc=0' not in s or 'FL_EXT4 op=fscrypt-feature rc=0' not in s:
        sys.exit('Missing encryption-capable private volume. See ' + str(log))
    if ext4_probe and 'FL_EXT4 op=private-unmount rc=0' not in s:
        sys.exit('Missing private volume unmount. See ' + str(log))
if integrated and core_dir in ('policy-sign-core', 'el5-sign-core'):
    from integrated import verify_signing_policy
    try:
        verify_signing_policy(s)
    except ValueError as exc:
        sys.exit(f'{exc}. See {log}')
    print('PASS native policy, root activation and nine chain rules')
if dev_ca and 'FL_EXT4 op=dev-verity-root rc=0' not in s:
    sys.exit(f'Missing development root activation in {log}')
if sign_core and 'FL_SIGN_HOOKS ready=1' not in s:
    sys.exit('Missing native signing provider. See '+str(log))
if exe == 'fl-virtgpu-io' and 'FL_IO_PAGER_OK' not in s:
    sys.exit('Metal pixel test failed. See ' + str(log))
if virtgpu and name == "fl-test" and "FL_PIXEL_PAGER_OK generations=2 mapped=1 sparse=1 failure=1" not in s:
    sys.exit("Pixel pager verification failed. See " + str(log))
if virtgpu and (f'FL_GPU display0={screen_tag} enabled=1' not in s or
                f'FL_DISPLAY scanout {screen_tag} XRGB8888 virtio-gpu 2D' not in s or
                'FL_ERROR virtgpu' in s):
    sys.exit('VirtIO GPU scanout failed. See '+str(log))
for line in s.splitlines():
    if any(x in line for x in ('FL_CORE_LOAD','FL_CORE_START','FL_CORE_ROOT','FL_CORE_ELF','FL_WINDOW','FL_STUB_OK','FL_STOP','FL_ERROR','Boot-test-')):print(line[:250])
if name=='fl-init':
    if f'FL_RTC epoch={epoch}\n' not in s:
        sys.exit('Guest RTC did not use this boot timestamp. See '+str(log))
    if smoke and sign_core:
        for family in (2, 10):
            for kind in (1, 2):
                marker = f'FL_INET_SMOKE family={family} type={kind} step=0 rc=0'
                if marker not in s:
                    sys.exit(f'Missing loopback test result: {marker}')
        print('PASS liblinux IPv4/IPv6 TCP and UDP, clone, readiness and VMO datagrams')
        if 'FL_NETLINK_SMOKE step=0 rc=0' not in s:
            sys.exit('Missing NETLINK_ROUTE smoke result')
        print('PASS liblinux NETLINK_ROUTE bind, getsockname and RTM_GETLINK dump')
        if os.getenv('FL_VNET') == 'isolated':
            for marker in ('FL_VNET slot=', 'FL_ETH register rc=', 'FL_DHCP_SMOKE step=0 rc=0',
                           'FL_ARP_SMOKE step=0 rc=0', 'FL_ETH stop rc=0'):
                if marker not in s:
                    sys.exit(f'Missing isolated network result {marker}')
            if not re.search(r'FL_INET_OPEN pid=1 family=2 type=2 proto=0 fd=[0-9]+ ', s):
                sys.exit('PID 1 did not open a guest IPv4 socket through the hub')
            print('PASS isolated DHCP offer and ARP reply via AF_PACKET, Linux eth0 and virtio-net')
    if izirconee:
        for required in ('FL_IZ_START rc=0 ', 'FL_IZ_KERNEL init=0', 'FL_IZ_STOP service=0 volume=0'):
            if required not in s:
                sys.exit(f'Missing native TEE lifecycle event {required} in {log}')
    if tee_instance and smoke and not any(f'FL_TEE_STORE probe={stage}' in s for stage in ('created', 'reopened')):
        sys.exit('Missing isolated TEE persistence check in ' + str(log))
    if integrated:
        if 'FL_DMA_STOP disks and scanout unpinned' not in s or 'DRIVER OOPS' in s:
            sys.exit('Incomplete VirtIO shutdown. See '+str(log))
        from integrated import verify_launch, verify_init_policy, verify_child_events, verify_device_events
        try:
            duration = 24 if smoke else 90 if usb_check else boot_seconds if firstboot else 300
            verify_launch(s, duration)
            if duration >= 90:
                print('PASS chipset init policy transition and /dev/nve0 ownership')
            verify_child_events(s)
            verify_device_events(s, duration)
            print('PASS init SIGCHLD delivery, early netlink and ueventd lifetime')
            verify_init_policy(s)
            print('PASS commercial init loaded policy.31 and changed process context')
            if sign_core:
                from integrated import verify_platform
                verify_platform(s)
                print('PASS PID 1 uname and consistent ARM64 guest kernel identity')
            if usb_check:
                from integrated import verify_usb
                verify_usb(s)
                print('PASS native USB gadget creation and USB host sysfs enumeration with netlink group 1 bind through 84s')
        except ValueError as exc:
            sys.exit(f'{exc} in {log}')
        print('PASS kernel initcalls and both PID 1 ELF stages')
        if smoke or usb_check:
            sys.exit(0)
    from verify import verify
    ok = verify(s, strict='--core' not in sys.argv, ota=ota)
    if ota:
        from display import display
        display(s, ota=True)
        sys.exit('OTA diagnostic only. Desktop acceptance requires a real composed frame.')
    sys.exit(not ok)
if x509_probe:
    for line in s.splitlines():
        if 'FL_EXT4 op=has-' in line or 'FL_EXT4 op=x509-' in line:
            print(line)
if 'Boot-test-successful!' not in s or (name in ('fl-dac','fl-ops','fl-rtc','fl-module','fl-xeg','fl-dma-ipc','fl-dma-vfs','fl-dma','fl-test','fl-ldk') and 'FL_STUB_OK' not in s):
    sys.exit('See '+str(log))

if name == 'fl-ldk':
    if 'FL_VTIMER_OK cpu init cancel detach replace rearm' not in s:
        sys.exit('Missing DevHost virtual timer exercise in ' + str(log))
    print('PASS DevHost per-CPU virtual timer callbacks')
if name == 'fl-dma-ipc':
    for marker in ('FL_BINDER_CALLS_OK', 'FL_OEMINFO_OK', 'FL_NVE_OK cross-process read, blank store, owner and read-only access',
                   'FL_RUSAGE_OK', 'FL_PIDFD_OK', 'FL_PIDS_OK', 'FL_BINDER_TRANSIT_OK', 'FL_ROM_IPC_OK read-only image, initial position and cloexec',
                   'FL_BINDER_FD_FAILURE_OK command consumed, rejected replies and route release',
                   'FL_SOCKET_TIMEOUT_OK', 'FL_ASHMEM_IPC_OK mixed buffers, shared data and reduced protection',
                   'FL_SUBINIT_CONTEXT committed',
                   'FL_SIGNALFD_CHILD_OK pid=3 code=1 status=37',
                   'FL_BINDER_WATCH_OK missing, live, no write, peer closed',
                   'FL_RO_FORK_OK', 'FL_SECCOMP_OK', 'FL_JIT_PUBLISH_OK', 'FL_JIT_SAME_VA_OK', 'FL_TID_POOL_OK', 'FL_NPROC_FORK_OK', 'FL_PARAMETER_FORK_OK', 'FL_DIRECTORY_TX_OK', 'FL_SYNC_CORE_OK', 'FL_ITIMER_KICK_OK virtual timer interrupted restricted loop',
                   'FL_MEMBARRIER_OK registration and active restricted thread rendezvous',
                   'FL_WAITID_OK PGID, WNOHANG, WNOWAIT, normal and fatal exits',
                   'FL_PID_REUSE_OK generations, old oom fd, wait and signal teardown',
                   'FL_SIGNAL_EXIT_OK blocked TERM, KILL, TERM and CLD_KILLED',
                   'FL_INIT_POLICY_OK immutable load and one-shot transition',
                   'FL_FORK_NESTED parent=2 child=3', 'FL_WAIT parent=2 child=3 status=9472',
                   'FL_APPSPAWN_REQUEST class=empty samples=1 peer=1 source=other target=scene',
                   'FL_APPSPAWN_REQUEST class=absent samples=2 peer=1 source=other target=guide user=main instance=default',
                   'FL_APPSPAWN_REQUEST class=layout samples=3 peer=1 source=other target=other',
                   'FL_APPSPAWN_REQUEST class=empty samples=9 peer=1 source=other target=scene',
                   'FL_APPSPAWN_RESULT result=-22 samples=1',
                   'FL_SPAWN_PIPE_OK unidirectional pipe, cloexec, truncation, EOF',
                   'FL_FILE_FAULT_OK short read/write, offset and VMO extent',
                   'FL_BUNDLE_SLOTS_OK published and removed 513 simultaneous entries',
                   'FL_TEE_PEER_CMDLINE_OK exact argv, no environment, revoked on close',
                   'FL_TEE_SOCKET_OK server=0 stream, control, peer and policy',
                   'FL_TEE_SOCKET_OK server=1 stream, control, peer and policy',
                   'FL_INSTALL_LABEL_OK imported parent, policy transition, denied direct set',
                   'FL_BINDER_SENDER_OK failed copyout and both sender layouts',
                   'FL_NATIVE_FILE_OK authorized reader and exact length',
                   'FL_INSTALLER_REMOTE_OK',
                   'FL_BLOCK_FORK_OK', 'FL_WORKSPACE_IPC_OK', 'FL_WORKSPACE_FILES_OK',
                   'FL_SPAWN_ID_OK inherited, isolated HAP, denied invalid domain',
                   'FL_SPAWN_FORK_OK isolated private page, child reply and EOF',
                   'FL_EVENTFD_FORK_OK shared counter, flags, dup, close and ppoll',
                   'FL_FRAGMENT_FORK_OK pages=2050',
                   'FL_NESTED_OK parent session registry low memory wait status readonly parameter'):
        if marker not in s:
            sys.exit('Missing ' + marker + ' in ' + str(log))
if name == 'fl-dma-vfs':
    for marker in ('FL_UNIX_PATH_OK', 'FL_UEVENT_FORK_OK', 'FL_ACTV_FPU_OK', 'FL_VECTOR_IO_OK', 'FL_VECTOR_DGRAM_OK', 'FL_PROC_MAPS_OK', 'FL_RO_SEAL_OK', 'FL_VMA_NAME_OK', 'FL_FILTER_ABI_OK', 'FL_POLL_MASK_OK', 'FL_POLL_LARGE_OK', 'FL_POLL_EOF_OK', 'FL_PRELINK_VM_OK', 'FL_MEMFD_OK', 'FL_MREMAP_OK', 'FL_FUTEX_PI_OK', 'FL_FANOTIFY_OK', 'FL_SHARED_DESCRIPTION_OK', 'FL_EPOLL_LIFETIME_OK', 'FL_NOFILE_OK', 'FL_ROBUST_LIST_OK',
                   'FL_MSYNC_OK', 'FL_RANGE_OK', 'FL_DUPLICATE_OK', 'FL_LISTXATTR_OK', 'FL_PRCTL_OK', 'FL_JITFORT_OK', 'FL_JIT_WINDOW_OK',
                   'FL_OPENAT2_OK', 'FL_OPEN_TREE_OK', 'FL_MOUNT_TREE_OK', 'FL_ROOT_OK',
                   'FL_ACCESS_DAC_OK', 'FL_PROC_MOUNTS_OK', 'FL_PROC_TASK_OK', 'FL_SHM_MOUNT_OK', 'FL_FILE_LOCK_OK', 'FL_ITIMER_OK',
                   'FL_POSIX_TIMER_OK', 'FL_TIMER_REUSE_OK', 'FL_TASK_LIMITS_OK', 'FL_SIGNAL_CRED_OK', 'FL_SIGQUEUE_OK', 'FL_FILE_COW_OK', 'FL_TID_REUSE_OK', 'FL_TIMERFD_OK'):
        if marker not in s:
            sys.exit(f'missing guest ABI test {marker}')
if name=='fl-dma-vfs' and 'FL_MOUNT_NS_OK private detach and cwd' not in s:
    sys.exit('mount namespace isolation failed')
if name=='fl-dma-vfs' and 'FL_SIGNAL_FRAME_OK arm64 fpsimd, altstack, queued values, masks and sigreturn' not in s:
    sys.exit('Missing ARM64 signal frame tests in ' + str(log))
if name=='fl-dma-vfs' and 'FL_PIPE_FORK_OK direction, pending bytes, nonblocking, exec and EOF' not in s:
    sys.exit(f'Missing pipe inheritance test in {log}')
if name=='fl-dma-vfs' and 'FL_WORKSPACE_OK 4100 directories, snapshot, ENOSPC and reuse' not in s:
    sys.exit(f'Missing workspace capacity test in {log}')
if name=='fl-dma-vfs' and 'FL_WORKSPACE_EOF_OK' not in s:
    sys.exit('Missing exact VMO content size test in ' + str(log))
if name=='fl-dma-vfs' and 'FL_ROM_DISCARD_OK' not in s:
    sys.exit('Missing private ROM page discard test in ' + str(log))
if name=='fl-dma-vfs' and not all(m in s for m in ('FL_BLOCK_MONITOR_OK', 'FL_BLOCK_WORKER_OK')):
    sys.exit('Missing FFRT monitor or worker verification in ' + str(log))
if name=='fl-dma-vfs' and 'FL_MM_PRIVATE_OK' not in s:
    sys.exit('Missing private memory tests in ' + str(log))
if name=='fl-dma-vfs' and 'FL_LOOP_BATCH_OK mixed level/oneshot, semaphore and blocking counters' not in s:
    sys.exit('Missing epoll batch and eventfd tests in ' + str(log))
if name=='fl-dma-vfs' and 'FL_CMDLINE_OK live arguments bounded before environment' not in s:
    sys.exit('Missing proc cmdline checks in ' + str(log))
if name=='fl-dma-vfs' and 'FL_SIGNALFD_OK process and thread signals, epoll, mask replacement' not in s:
    sys.exit('Missing signal descriptor and epoll exercise')
if name=='fl-dma-vfs' and 'FL_AFFINITY_OK ' not in s:
    sys.exit('Missing per-thread guest affinity test')
if name=='fl-core' and 'FL_CORE_LOAD linked' not in s:
    sys.exit('LibLinux dynamic link incomplete')
if start_core and 'FL_CORE_START returned from liblinux_kernel_init' not in s:
    sys.exit('Early kernel initialization incomplete. See '+str(log))
if initcalls and 'FL_CORE_START returned from liblinux_do_initcalls' not in s:
    sys.exit('Kernel initcalls incomplete. See '+str(log))
if initcalls:
    if pci_conflict:
        cursor = 0
        for marker in ('FL_PCI_TEST occupied first range',
                       'FL_VM_PREPARE fixed bytes=16777216 status=-26',
                       'PCI_IO reservation failed, retrying kernel layout',
                       'FL_PCI_TEST second range reserved with first intact',
                       'FL_KMAP_TEST occupied first page',
                       'FL_RAM_INIT stage=fixed',
                       'KMAP reservation failed, retrying kernel layout',
                       'FL_PCI_TEST released previous reservation',
                       'FL_KMAP_TEST relocated with original page intact',
                       'FL_CORE_KMAP 128 GiB window preserved'):
            pos = s.find(marker, cursor)
            if pos < 0:
                sys.exit('Missing PCI collision milestone ' + marker + ' in ' + str(log))
            cursor = pos + len(marker)
        print('PASS real PCI and KMAP conflicts, reservation rollback and bounded layout retry')
    for stage in ('net_namespace: init_net refcount init!', 'smp: Brought up 1 node, 4 CPUs',
                  'Kernel init end, jump to execute/init', 'FL_CORE_KMAP 128 GiB window preserved',
                  'FL_CORE_FS registered ext4',
                  'FL_CORE_FS opened ram0 read-only'):
        if stage not in s:
            sys.exit('Missing kernel milestone ' + stage + ' in ' + str(log))
    for failure in ('kthread_set_per_cpu+', 'liblinux kernel panic', 'refcount_warn_saturate', 'setup net failed',
                    "proc_dir_entry '/proc/net' already registered"):
        if failure in s:
            sys.exit('Kernel initialization regression ' + failure + ' in ' + str(log))
    if fscrypt_probe:
        if not all(marker in s for marker in ('FL_FSCRYPT_OK', 'FL_EXT4 op=fscrypt-app-claim rc=0',
                                             'FL_EXT4 op=fscrypt-group-claim rc=0')):
            sys.exit('Missing native encrypted volume test in ' + str(log))
        print('PASS liblinux native ext4 fscrypt lifecycle')
    elif ext4_probe:
        private = int(core_dir == 'el5-sign-core')
        if private and 'FL_CRYPT_RPC_OK native add status remove-all absent' not in s:
            sys.exit('Missing private volume key RPC lifecycle in ' + str(log))
        if f'FL_DIRECTORY_INSPECT_OK private={private}' not in s:
            sys.exit('Missing native directory policy check in ' + str(log))
        for op in ('schedule-each', 'worker-errors', 'worker-missing', 'sync', 'mount-rw', 'create', 'fsync', 'getattr', 'verity-supported',
                   'verity-inactive', 'seed', 'enable-verity', 'measure-verity', 'measure-reopen', 'verity-active',
                   'deny-write', 'reopen', 'readback', 'unlink', 'unmount'):
            if f'FL_EXT4 op={op} rc=0' not in s:
                sys.exit('Missing ext4 operation '+op+' in '+str(log))
        for op in ('uevent-create', 'uevent-bind', 'uevent-group', 'uevent-nonblock'):
            if f'FL_EXT4 op={op} rc=0' not in s:
                sys.exit(f'Missing native {op} in {log}')
        if sign_core:
            for op in ('policy-enforce', 'proc-mount', 'misc-code-sign', 'misc-node', 'code-sign-open'):
                if f'FL_EXT4 op={op} rc=0' not in s:
                    sys.exit(f'Missing native {op} in {log}')
            if 'FL_CERT_PARSE_OK length, malformed DER, permissions and connection isolation' not in s:
                sys.exit('Missing certificate parser and connection tests in ' + str(log))
            if 'FL_SIGN_DEVICE_OK open close modes limits' not in s:
                sys.exit('Missing code_sign bridge test in ' + str(log))
            print('PASS native procfs, dynamic misc registration and private code_sign open')
        if x509_probe:
            for op in ('has-sha384', 'has-ecdsa-p384', 'x509-parse', 'x509-reject-truncated'):
                if f'FL_EXT4 op={op} rc=0' not in s:
                    sys.exit(f'Missing native {op} in {log}')
            if ('FL_LOCAL_AFU_OK' not in s or 'FL_VERITY_DEACTIVATE_OK' not in s or
                    'FL_VERITY_ROOT_OK pinned, native, isolated, no replacement' not in s or
                    'FL_VERITY_ROOT_REJECT_OK signed garbage remains unsealed' not in s):
                sys.exit('Native root activation or negative signature check missing in ' + str(log))
            print('PASS native X.509 parsing, pinned OTA root and invalid signature rejection')
        if sign_core and 'FL_SIGN_NATIVE version=1 flags=0 block=4096 rc=-126' not in s:
            sys.exit('Missing native signature rejection. See '+str(log))
        for marker in ('FL_SEALED_SHARED count=1', 'FL_UTS_OK native ARM64 namespace', 'FL_LIVE_FLAGS_OK native refresh stale denied', 'FL_UEVENT_OK native class add remove rebind', 'FL_USB_NATIVE_OK configfs readback and sysfs iteration', 'FL_PROC_VERITY_OK native, restricted, reopen', 'FL_SIGN_REJECT_OK unsealed, unmeasured', 'FL_INSTALL_INODE_OK generation, verity, read-only',
                       'FL_NATIVE_DIR_OK ext4 security.selinux readback and removal',
                       'FL_SPM_RPC_OK', 'FL_INSTALL_KSTAT count=1 ', 'FL_NATIVE_REPLAY rc=0 samples=1',
                       'FL_NATIVE_PERMISSIONS_OK', 'FL_PRIVATE_LABEL_OK', 'FL_VOLUME_GROW_OK', 'FL_VOLUME_HUB_OK 8193 bytes', 'FL_PROC_GLOBAL_OK', 'FL_HUNG_TIMEOUT_OK', 'FL_VOLUME materialize rc=0 samples=2',
                       'FL_VOLUME stage rc=0 samples=1'):
            if marker not in s:
                sys.exit('Missing ext4 registry test '+marker+' in '+str(log))
        print('PASS ext4 scratch volume, fsync, verity attributes, seed and multi-page readback')
    print('PASS four CPUs, initial network namespace, kernel initcalls, ext4 registration and ram0')
