"""Check AArch64 platform register use at the kernel / Fuchsia boundary."""
from pathlib import Path
import re
import subprocess
import sys

def check(objdump, image):
    # Inspect executable code only. Literal pools and other data with mapping
    # symbols are printed as .word by LLVM and do not use registers.
    previous = None
    offenders = {}
    seen = set()
    firmware = set()
    with subprocess.Popen([objdump, '-d', '--no-show-raw-insn', image],
                          stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            if line.endswith(b'>:\n'):
                previous = line.partition(b'<')[2][:-3]
                seen.add(previous)
            elif b'\tsvc\t#0x4200' in line:
                firmware.add(previous)
            elif (b'x18' in line or b'w18' in line) and re.search(rb'\b[wx]18\b', line.partition(b'<')[0]):
                offenders.setdefault(previous, line.strip())
    if proc.returncode:
        raise SystemExit('Cannot disassemble ' + str(image))
    if not {b'liblinux_kernel_init', b'vprintk_emit', b'__setup_nr_cpu'} <= seen:
        raise SystemExit('Expected an ARM64 liblinux kernel with symbols')
    if offenders:
        for name, line in list(offenders.items())[:8]:
            print(name, line)
        raise SystemExit(f'{len(offenders)} functions reference the Fuchsia shadow call stack register')
    if firmware:
        raise SystemExit(f'Unexpected HM firmware SVC in {sorted(firmware)}')
    print('PASS ARM64 kernel reserves x18 for Fuchsia PAL callbacks and has no HM SMCCC SVC')

if __name__ == '__main__':
    check(Path(sys.argv[1]) / 'llvm-objdump', Path(sys.argv[2]))
