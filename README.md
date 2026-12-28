# Holonomy

Holonomy runs ARM64 HarmonyOS user space on Fuchsia/Zircon. The port uses
Huawei's liblinux with adjustment to run it on zircon, a Zircon platform layer, and user-space compatibility services.
A tee simulator which runs as a fuchsia service is also provided as a simulation.

Proudly powered by human and OpenAI Astra 6.3, and Kimi 3.2f.

For anthropic, fuck them.

## Upstream sources

You need the following code archives for building the project, optain them legally from suitable source, and put them in `archives` dir to allow the build

- `VOL_AL00_7.0.0_115SP10_Code_Opensource.tar.gz` from Huawei Opensource Portal, which contains Linux 6.6 LTS with liblinux, HarmonyOS interfaces, ArkTS unwinder and Huawei Customized Mesa 25.0.1
- `libsepol-3.8.1.tar.gz` from SELinux Project
- `libdrm-2.4.124.tar.xz` from fd.o

Patches in `libflinux/patches/` target these exact sources. Use the Mesa tree
inside the Huawei archive. Also their is a host graphics patches for UTM virglrenderer `dd0652b13e589c4c124ea79123a3adcd85173f4f`.

`izirconee` uses BoringSSL cryptography operations. The build script fetches commit
`f42be90d665b6a376177648ccbb76fbbd6497c13` and verifies its SHA-256.
For offline builds, put that commit's GitHub tarball in the archive directory
as `boring.tar.gz` before running the preparation tool.

## Prepare

Use Python 3.9+, Git and tar with gzip and xz support. Run from the release root.

```sh
python3 tools/prepare.py --archives archives
cd work/libflinux
make -n el5-sign-build
```

The tool applies the patches and assembles `work/libflinux` and `work/izirconee`
from the published sources. Keep the Huawei archive in place for kernel builds.
Use `--output PATH` for a fresh tree or `--no-graphics` to skip Mesa and libdrm.
The last command previews the kernel build. Building and booting also require
the toolchains, SDKs, kernel build container and a separately supplied system image.
