#!/usr/bin/env python3
"""Restore the two sibling source trees expected by the native build scripts."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VOL = "VOL_AL00_7.0.0_115SP10_Code_Opensource.tar.gz"
ARCHIVES = {
    VOL: "4c40ac30ea258c348e34234606b338efb4c7f958ebbb8b8289b2f592ec4b628c",
    "libsepol-3.8.1.tar.gz": "0e78705305f955abd4c0654d37a5477ee26349ab74db9e2b03a7868897ae1ddf",
    "libdrm-2.4.124.tar.xz": "ac36293f61ca4aafaf4b16a2a7afff312aa4f5c37c9fbd797de9e3c0863ca379",
}
LINUX = "kernel/kernel/linux-6.6-lts"
HM = "kernel/kernel/hongmeng/hm-verif-kernel"
LCD = LINUX + "/drivers/devkit/lcdkit/lcdkit3.0/kernel/dkmd"
# Destination relative to libflinux -> original archive member.
VENDOR = {
    "liblinux/arch/liblinux": LINUX + "/arch/liblinux",
    "liblinux/LICENSES": LINUX + "/LICENSES",
    "liblinux/COPYING": LINUX + "/COPYING",
    "devhost/include/lnxbase": HM + "/uapps/devhost/backends/liblinux/include/lnxbase",
    "devhost-api/include": HM + "/uapps/devhost/include",
    "devhost-api/include/libhmpm/wl_stat.h": HM + "/ulibs/include/libhmpm/wl_stat.h",
    "lcdkit-api/lcd_kit_ioctl.h": LCD + "/include/lcd_kit_ioctl.h",
    "lcdkit-api/display_engine_interface.h": LCD + "/displayengine/include/display_engine_interface.h",
    "lcdkit-api/display_engine_kernel.h": LCD + "/displayengine/include/display_engine_kernel.h",
    "arkts-unwind/arkts.c": HM + "/klibs/unwind/arkts/arkts.c",
    "hm-abi/lscno_def.h": HM + "/arch/aarch64/include/mapi/uapi/hmasm/lscno_def.h",
    "hm-abi/lsyscall_kernel_map.h": HM + "/arch/aarch64/include/hmasm/lsyscall_kernel_map.h",
    "hm-abi/lsyscall_l2h_map.conf": "kernel/scripts/self_source/hm-ulibs/sysif/generated/dump_info/lsyscall_l2h_map.conf",
    "binder/activation_binder.h": HM + "/kernel/include/mapi/uapi/hmkernel/drivers/activation/binder.h",
    "binder/binder.c": LINUX + "/drivers/android/binder.c",
    "binder/binder.h": LINUX + "/include/uapi/linux/android/binder.h",
    "nve-driver/upstream/nve_ap_kernel_interface.h": LINUX + "/include/platform_include/basicplatform/linux/nve/nve_ap_kernel_interface.h",
}
for name in ("unwind.h", "unwind_user.h", "unwind_arkts.h"):
    VENDOR["arkts-unwind/include/lib/unwind/" + name] = HM + "/klibs/include/lib/unwind/" + name
for name in ("teek_client_type.h", "teek_client_constants.h"):
    VENDOR["tee-sim/vendor/" + name] = LINUX + "/drivers/platform_drivers/tzdriver/" + name


def verify(path, expected):
    if not path.is_file():
        raise SystemExit(f"Missing input: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        raise SystemExit(f"SHA-256 mismatch: {path}")


def extract(archives, tree, graphics=True):
    """Only unpack verified archives, in a fresh temporary directory."""
    for name, digest in ARCHIVES.items():
        if graphics or not name.startswith("libdrm-"):
            verify(archives[name], digest)
    tree.mkdir(parents=True)
    with tempfile.TemporaryDirectory(dir=tree.parent) as tmp:
        def unpack(name, mapping, prefix=""):
            args = [prefix + member for member in mapping.values()]
            subprocess.run(["tar", "-xf", archives[name], "-C", tmp, *args], check=True)
            for dest, member in mapping.items():
                target = tree / dest
                target.parent.mkdir(parents=True, exist_ok=True)
                (Path(tmp) / member).rename(target)

        vendor = VENDOR.copy()
        if graphics:
            vendor["mesa3d"] = "third_party/mesa3d"
        unpack(VOL, vendor, "./")
        unpack("libsepol-3.8.1.tar.gz", {"libsepol": "libsepol-3.8.1"})
        if graphics:
            unpack("libdrm-2.4.124.tar.xz", {"libdrm": "libdrm-2.4.124"})


def apply_patches(release, tree, graphics, files):
    for rel in files:
        if not rel.match("libflinux/patches/*/*.patch"):
            continue
        patch = release / rel
        component = patch.parent.name
        if not graphics and component == "mesa3d":
            continue
        # Ignore enclosing Git repositories, even when preparing inside a checkout.
        env = dict(os.environ, GIT_CEILING_DIRECTORIES=str(tree))
        subprocess.run(["git", "apply", "--no-index", "--whitespace=nowarn", patch],
                       cwd=tree / component, env=env, check=True)
        print(f"Applied {patch.relative_to(release)}")


def source_files(release):
    # Only walk published source groups. Never include archives or build trees.
    for group in ("izirconee", "libflinux", "drivers", "subsystems", "graphics", "tools"):
        root = release / group
        if root.is_symlink() or not root.is_dir():
            raise SystemExit(f"Invalid source directory: {root}")
        for path in sorted(root.rglob("*")):
            rel = path.relative_to(release)
            if any(part.startswith(".") or part == "__pycache__" for part in rel.parts):
                continue
            if path.is_symlink() or not (path.is_dir() or path.is_file()):
                raise SystemExit(f"Invalid source entry: {rel}")
            if path.is_file():
                yield rel


def assemble(release, work, archives, graphics):
    files = list(source_files(release))
    tree = work / "libflinux"
    extract(archives, tree, graphics)
    apply_patches(release, tree, graphics, files)
    for rel in files:
        group = rel.parts[0]
        if group == "izirconee":
            dest = work / rel
        elif group in ("libflinux", "drivers", "subsystems", "graphics", "tools"):
            if rel.parts[1] == "patches" or rel == Path("tools/prepare.py"):
                continue
            dest = tree / Path(*rel.parts[1:])
        else:
            continue
        if dest.exists():
            raise SystemExit(f"Source collision: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(release / rel, dest)
    shutil.copytree(tree / "tee-sim/vendor", work / "izirconee/ta/vendor")
    # The build script verifies the pinned archive again before unpacking it.
    boring = archives[VOL].parent / "boring.tar.gz"
    if boring.is_file():
        cache = work / "izirconee/out/crypto"
        cache.mkdir(parents=True, exist_ok=True)
        (cache / "boring.tar.gz").symlink_to(boring.resolve())
    # The kernel build also needs the original archive for the full Linux tree.
    (tree / VOL).symlink_to(archives[VOL].resolve())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path, required=True, help="directory of original archives")
    parser.add_argument("--output", type=Path, default=ROOT / "work", help="new build directory")
    parser.add_argument("--no-graphics", action="store_true", help="skip Mesa and libdrm extraction")
    args = parser.parse_args()
    dest = args.output.absolute()
    if dest.exists() or dest.is_symlink():
        parser.error(f"choose a new output directory, {dest} already exists")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        work = Path(tmp) / "work"
        assemble(ROOT, work, {n: args.archives / n for n in ARCHIVES}, not args.no_graphics)
        work.rename(dest)
    print(f"Prepared {dest}")


if __name__ == "__main__":
    main()
