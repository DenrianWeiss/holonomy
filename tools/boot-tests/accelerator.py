"""Select the ARM64 QEMU CPU backend for every guest entry point."""
import os
import platform
import subprocess


def select(system, machine, supported, kvm_access, requested):
    if requested not in ('auto', 'hvf', 'kvm', 'tcg'):
        raise ValueError('ACCEL must be auto, hvf, kvm or tcg')
    native = machine.lower() in ('arm64', 'aarch64')
    preferred = 'tcg'
    if native and system == 'Darwin' and 'hvf' in supported:
        preferred = 'hvf'
    elif native and system == 'Linux' and 'kvm' in supported and kvm_access:
        preferred = 'kvm'
    accel = preferred if requested == 'auto' else requested
    if accel not in supported or (accel != 'tcg' and accel != preferred):
        raise ValueError(f'ACCEL={accel} unavailable for ARM64 on {system}/{machine}')
    return accel, 'max' if accel == 'tcg' else 'host'


def backend():
    supported = subprocess.check_output(['qemu-system-aarch64', '-accel', 'help'],
                                        text=True).split()
    requested = os.environ.get('ACCEL', 'auto')
    accel, cpu = select(platform.system(), platform.machine(), supported,
                        os.access('/dev/kvm', os.R_OK | os.W_OK), requested)
    cpu = os.environ.get('QEMU_CPU', cpu)
    print(f'QEMU ARM64 accel={accel} cpu={cpu} requested={requested}', flush=True)
    return accel, cpu
