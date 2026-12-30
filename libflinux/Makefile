# Run in work/libflinux after tools/prepare.py.
.DEFAULT_GOAL := help
SHELL := /bin/bash
OH ?= /Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native
SDK ?= $(CURDIR)/out/sdk
LLVM ?= $(OH)/llvm/bin
FLAGS = -Wall -Wextra -Werror -std=c11 -O2 -Ihm-abi -Izircon-pal/include
FCLANG = $(LLVM)/clang --target=aarch64-unknown-fuchsia --sysroot=$(SDK)/arch/arm64/sysroot
IZ_ROOT ?= ../izirconee
IZ_CRYPTO = $(IZ_ROOT)/out/crypto
BSSL = $(IZ_CRYPTO)/libcrypto.a
HUKS_FLAGS = -I$(IZ_ROOT)/crypto -I$(IZ_CRYPTO)/include
ABI_IMAGE_DIR ?= out/sign-live-run
OTA_IMAGES ?= out/redownload/images
export OTA_RUN ?= out/redownload/run
MKE2FS ?= $(if $(wildcard /opt/homebrew/opt/e2fsprogs/sbin/mke2fs),/opt/homebrew/opt/e2fsprogs/sbin/mke2fs,mke2fs)

.PHONY: help prepare all port integrated integrated-iz abi-build-only
help:
	@printf '%s\n' 'Run these commands in work/libflinux after tools/prepare.py.' \
	    'make prepare          Fetch the Fuchsia SDK and boot files' \
	    'make port             Build liblinux and the Zircon PAL' \
	    'make all              Build the integrated launcher with izirconee' \
	    'make integrated       Build the launcher with the in-process TEE' \
	    'make el5-sign-build   Build the EL5 kernel after code-sign-port/fetch.sh' \
	    'make guest            Package the EL5 kernel' \
	    'make egl-build        Build the graphics driver' \
	    'make combined-profile Prepare Venus, XEngine and ANCO for an indexed OTA' \
	    'make codec            Build the OpenHarmony audio codec'

all: integrated-iz
abi-build-only: all
integrated-iz: out/fl-integrated-iz-install
integrated: out/fl-integrated-install

prepare:
	sh prepare-sdk.sh
out:
	mkdir -p out

out/fuchsia.zbi:
	@echo "Missing $@. Run make prepare first." >&2
	@exit 1

out/runtime/lib/ld.so.1: out/fuchsia.zbi
	mkdir -p out/runtime
	$(SDK)/tools/x64/zbi -x -D out/runtime out/fuchsia.zbi -- lib/ld.so.1

# Kernel archive and EL5 guest
ARCHIVE = out/kbuild/liblinux-arch.a
PORT_LIBS = $(ARCHIVE) out/zircon-pal.a $(BSSL)
port: $(PORT_LIBS)
$(ARCHIVE): zircon-pal/timer-wheel.sh zircon-pal/zircon_ctx.c zircon-pal/kbuild.sh \
    zircon-pal/uaccess-kbuild.h zircon-pal/vfs-kbuild.h zircon-pal/vfs-static.h \
    zircon-pal/sched-kbuild.h liblinux/arch/liblinux/mm/init.c liblinux/arch/liblinux/mm/memory.c \
    liblinux/arch/liblinux/kernel/nohz.c zircon-pal/zircon_tick.c zircon-pal/context-kbuild.sh \
    check-kbuild.sh
	sh check-kbuild.sh
# The runner extracts only the unchanged lib/bsearch.o from this archive.
out/full/kernel-objects.tar.gz:
	@test -s $@ || sh check-full.sh
out/linux-bsearch.o: out/full/kernel-objects.tar.gz Makefile
	@set -eu; obj=$$(mktemp out/kernel-bsearch.XXXXXX); \
	trap 'rm -f "$$obj" "$$obj.out"' EXIT; \
	tar xOzf $< lib/bsearch.o >"$$obj"; \
	$(LLVM)/llvm-objcopy --redefine-sym bsearch=fl_linux_bsearch "$$obj" "$$obj.out"; \
	mv "$$obj.out" $@

.PHONY: el5-sign-build guest
el5-sign-build:
	FL_SIGN_BUILD=el5 sh code-sign-port/full.sh
guest: out/el5-sign-core/guest.so

ifneq ($(filter el5-sign-build,$(MAKECMDGOALS)),)
out/el5-sign-core/vmlinux: el5-sign-build
	@test -s "$@"
else
out/el5-sign-core/vmlinux: liblinux/arch/liblinux/mm/init.c liblinux/arch/liblinux/mm/memory.c
	@echo "Missing or stale $@. Run make el5-sign-build first." >&2
	@exit 1
endif

out/el5-sign-core/liblinux.so: out/el5-sign-core/vmlinux zircon-pal/package.py zircon-pal/check-virt.py zircon-pal/test-layout.py
	python3 -B zircon-pal/check-virt.py $(@D)
	python3 -B zircon-pal/test-layout.py $<
	python3 -B zircon-pal/package.py $< $@

out/el5-sign-core/guest.so: out/el5-sign-core/liblinux.so
	$(LLVM)/llvm-strip --strip-debug -o $@ $<
	python3 -B zircon-pal/test-layout.py $@

# Shared crypto and platform libraries
$(BSSL): $(IZ_ROOT)/crypto/build.sh
	$(MAKE) -C $(IZ_ROOT) SDK="$(SDK)" LLVM="$(LLVM)" out/crypto/libcrypto.a
IZ_MAKE = $(MAKE) -C $(IZ_ROOT) SDK="$(SDK)" LLVM="$(LLVM)"
IZ_INPUTS := $(shell find $(IZ_ROOT)/client $(IZ_ROOT)/include $(IZ_ROOT)/service $(IZ_ROOT)/storage $(IZ_ROOT)/ta $(IZ_ROOT)/crypto $(IZ_ROOT)/platform -type f)
out/iz-built: $(BSSL) $(IZ_INPUTS) $(IZ_ROOT)/Makefile | out
	$(IZ_MAKE) integrated
	touch $@

PAL = zircon-pal/rtc.c arkts-unwind/arkts.c zircon-pal/trace.c tee-sim/teek.c \
    tee-sim/simulator.c $(IZ_ROOT)/crypto/huks.c zircon-pal/ldk.c zircon-pal/shrinker.c \
    zircon-pal/neon.S zircon-pal/fpu.c zircon-pal/proxy.c zircon-pal/dac.c zircon-pal/caps.c \
    zircon-pal/modules.c zircon-pal/linmap.c zircon-pal/ram.c zircon-pal/bootdevice.c \
    zircon-pal/vmemmap.c zircon-pal/kthread.c zircon-pal/ledger.c zircon-pal/iomem.c \
    zircon-pal/remap.c zircon-pal/terminal.c zircon-pal/prmem.c zircon-pal/devno.c \
    zircon-pal/events.c zircon-pal/poll.c zircon-pal/compact.c zircon-pal/pin.c zircon-pal/rss.c \
    zircon-pal/platform.c zircon-pal/futex.c zircon-pal/thread.c dma-buf/dma.c
TA_INPUTS := $(if $(wildcard tee-sim),$(shell find tee-sim -type f))
PAL_INPUTS := $(PAL) $(TA_INPUTS) $(BSSL) $(IZ_ROOT)/crypto/huks.h Makefile \
    $(wildcard zircon-pal/*.inc zircon-pal/*.h zircon-pal/include/liblinux/*.h \
    arkts-unwind/include/lib/unwind/*.h devhost-api/include/devhost/*.h dma-buf/*.h dma-buf/*.inc hm-abi/*.h)

out/zircon-pal.a: $(PAL_INPUTS) | out
	for source in $(PAL); do $(FCLANG) $(FLAGS) $(HUKS_FLAGS) -Iarkts-unwind/include -mno-outline-atomics -c $$source -o out/$$(basename $$source).o || exit 1; done
	$(LLVM)/llvm-ar rcs $@ out/neon.S.o out/{rtc,arkts,trace,teek,simulator,huks,ldk,shrinker,fpu,proxy,dac,caps,modules,linmap,platform,futex,thread,kthread,vmemmap,bootdevice,ram,dma,rss,pin,compact,poll,events,devno,prmem,terminal,remap,iomem,ledger}.c.o

out/libdh-lnxbase.so.1: zircon-pal/vfs.c $(PAL_INPUTS) $(ARCHIVE) | out
	$(FCLANG) $(FLAGS) $(HUKS_FLAGS) -Iarkts-unwind/include -shared -fPIC -mno-outline-atomics \
	    -DFL_DYNAMIC_VFS zircon-pal/vfs.c $(PAL) $(ARCHIVE) $(BSSL) \
	    -Wl,--exclude-libs=libcrypto.a,-soname,libdh-lnxbase.so.1,-z,defs,-z,now,--gc-sections,--exclude-libs=liblinux-arch.a \
	    -nodefaultlibs -o $@ -lc -lzircon

SEPOL_SRC = $(wildcard libsepol/src/*.c)
SEPOL_OBJ = $(patsubst libsepol/src/%.c,out/sepol/%.o,$(SEPOL_SRC))
out/sepol/%.o: libsepol/src/%.c libsepol/include/sepol/policydb/avtab.h libsepol/src/avtab-runtime.inc
	@mkdir -p out/sepol
	$(FCLANG) -std=gnu11 -O2 -mno-outline-atomics -ffunction-sections -fdata-sections -D_GNU_SOURCE -Ilibsepol/include -Ilibsepol/src -c $< -o $@
out/libsepol.a: $(SEPOL_OBJ)
	$(LLVM)/llvm-ar rcs $@ $^

# Generated headers, device tree and blank volumes
EXCLUSIVE_DIRECTORY_LABELS ?= $(if $(strip $(BOARD_DRIVER_INPUTS) $(BOARD_LAUNCH_INPUTS)),0,1)
.PHONY: force-directory-profile
out/directory-profile.h: force-directory-profile | out
	@set -eu; header=$$(mktemp $@.XXXXXX); trap 'rm -f "$$header"' EXIT; \
	printf '%s\n' '$(if $(filter 1,$(EXCLUSIVE_DIRECTORY_LABELS)),#define FL_EXCLUSIVE_DIRECTORY_LABELS 1,#undef FL_EXCLUSIVE_DIRECTORY_LABELS)' >"$$header"; \
	cmp -s "$$header" $@ || mv "$$header" $@
.PHONY: force-integrated-display
out/ui-flame.h: force-integrated-display | out
	@printf '#define FL_UI_FLAME $(if $(filter 1,$(FL_UI_FLAME)),1,0)\n' > $@.tmp; \
	if cmp -s $@.tmp $@; then rm -f $@.tmp; else mv $@.tmp $@; fi
out/host-display.h: force-integrated-display | out
	@case "$(or $(FL_PANEL_BOOT_HZ),60)" in 30|60|120) ;; *) echo "Unsupported FL_PANEL_BOOT_HZ"; exit 1;; esac
	@printf '#define FL_PANEL_BOOT_HZ $(or $(FL_PANEL_BOOT_HZ),60)\n#define FL_HOST_DISPLAY $(if $(filter 1,$(FL_HOST_DISPLAY)),1,0)\n#define FL_ONLINE_SCANOUT $(if $(filter 1,$(FL_ONLINE_SCANOUT)),1,0)\n#define FL_DPU_VIRTUAL_V740 $(if $(filter 1,$(FL_DPU_VIRTUAL_V740)),1,0)\n' > $@.tmp; \
	if cmp -s $@.tmp $@; then rm -f $@.tmp; else mv $@.tmp $@; fi
out/runner-iz out/fl-integrated-iz-install: out/host-display.h display/host-frame.h display/host-damage.h
out/integrated-display.h: force-integrated-display | out
	@case "$(or $(QEMU_MODE),1920x1080)" in 2560x1440) mode=1;; 1920x1080) mode=2;; 1024x600) mode=0;; *) echo "Unsupported QEMU_MODE"; exit 1;; esac; \
	printf '#define FL_GUIDE_DISPLAY %s\n' "$$mode" > $@.tmp; \
	if cmp -s $@.tmp $@; then rm -f $@.tmp; else mv $@.tmp $@; fi
out/qemu-guest.dtb: zircon-pal/qemu-guest.dts | out
	dtc -I dts -O dtb -o $@.tmp $<
	test "$$(fdtget -t x $@.tmp /memory@f8000000 reg)" = "0 f8000000 0 28000000"
	test "$$(fdtget $@.tmp /dma-heaps compatible)" = "mm,dmabuf_heap"
	test "$$(fdtget $@.tmp /dma-heaps/system_heap/system heap-name)" = "system_heap"
	test "$$(fdtget -t u $@.tmp /dma-heaps/system_heap/system heap-align)" = "4096"
	mv $@.tmp $@
.PHONY: force-volume-layout
out/volume-layout.h: force-volume-layout boot-tests/volume_layout.py Makefile | out
	@set -eu; header=$$(mktemp $@.XXXXXX); trap 'rm -f "$$header"' EXIT; \
	python3 -B boot-tests/volume_layout.py "$(OTA_RUN)" >"$$header"; \
	cmp -s "$$header" $@ || mv "$$header" $@
out/volume-guest.dtb: out/volume-layout.h out/qemu-guest.dtb Makefile
	cp out/qemu-guest.dtb $@.tmp
	@set -eu; bytes=$$(awk '/FL_GUEST_BYTES/{print $$3}' $<); \
	fdtput -t u $@.tmp /memory@f8000000 reg 0 4160749568 $$((bytes >> 32)) $$((bytes & 4294967295))
	mv $@.tmp $@
out/secure-volume.img: fuchsia-extension/volume-ext4.h Makefile boot-tests/pack_volume.py | out
	@set -eu; img=$$(mktemp $@.XXXXXX); trap 'rm -f "$$img" "$$img.packed"' EXIT; \
	$(MKE2FS) -q -t ext4 -b 4096 -i 4096 -F "$$img" $$(awk '/define FL_EXT4_BLOCKS/{print $$3}' fuchsia-extension/volume-ext4.h); \
	python3 -B boot-tests/pack_volume.py "$$img" "$$img.packed"; \
	mv "$$img.packed" $@
out/install-volume.img: out/volume-layout.h Makefile boot-tests/pack_volume.py | out
	@set -eu; img=$$(mktemp $@.XXXXXX); trap 'rm -f "$$img" "$$img.packed"' EXIT; \
	$(MKE2FS) -q -t ext4 -b 4096 -F -O verity,quota,project -E quotatype=usrquota:grpquota:prjquota "$$img" $$(awk '/FL_VOLUME_BLOCKS/{print $$3}' $<); \
	python3 -B boot-tests/pack_volume.py "$$img" "$$img.packed"; \
	mv "$$img.packed" $@
PRIVATE_QUOTA = ,quota,project -E quotatype=usrquota:grpquota:prjquota
# ram1 is a blank filesystem. Its fscrypt policy and keys only exist at runtime.
out/private-volume.img: out/volume-layout.h Makefile boot-tests/pack_volume.py | out
	@set -eu; img=$$(mktemp $@.XXXXXX); trap 'rm -f "$$img" "$$img.packed"' EXIT; \
	$(MKE2FS) -q -t ext4 -b 4096 -i 4096 -F -O encrypt,^verity$(PRIVATE_QUOTA) "$$img" $$(awk '/FL_PRIVATE_BLOCKS/{print $$3}' $<); \
	python3 -B boot-tests/pack_volume.py "$$img" "$$img.packed"; \
	mv "$$img.packed" $@

# The two runners share the same ABI, filesystem and display settings.
RUNTIME_DIRS := access-token ashmem binder display fuchsia-extension gpu-driver hm-abi ipc \
    keymgr lcdkit-api nve-driver selinuxfs syscall-stub virtio-block
RUNTIME := $(foreach dir,$(RUNTIME_DIRS),$(wildcard $(dir)/*.[chS] $(dir)/*.inc)) \
    $(TA_INPUTS) zircon-pal/vfs.c liblinux/arch/liblinux/include/liblinux/fl_seccomp.h \
    out/runtime/lib/ld.so.1 out/linux-bsearch.o out/libsepol.a $(PORT_LIBS) Makefile
CONFIG := out/directory-profile.h out/integrated-display.h out/ui-flame.h out/volume-layout.h
TRACE_FLAGS := -DFL_TRACE_PORT_ENABLED -Wl,--wrap=zx_debug_write
RUNNER_ENTRY = $(if $(filter out/runner-iz,$@),-include out/host-display.h) \
    -DFL_BOARD_DEVICES fuchsia-extension/init.c $(BOARD_DRIVER_INPUTS) \
    -DFL_TEE_SIM tee-sim/client.c tee-sim/agent.c $(IZ_CLIENT) $(TRACE_FLAGS) \
    fuchsia-extension/trace-port.c $(foreach h,$(CONFIG),-include $(h)) -DFL_QOS_ROUTING \
    -DFL_NVE nve-driver/nve.c -DFL_CORE_IMAGES fuchsia-extension/volume-rpc.c

out/runner-iz: out/runner-core out/iz-built
out/runner-iz: IZ_CLIENT = -DFL_IZIRCONEE -Itee-sim $(IZ_ROOT)/out/libizclient.a
out/runner-core: IZ_CLIENT =
out/runner-core out/runner-iz: $(RUNTIME) $(CONFIG) $(BOARD_DRIVER_INPUTS)
	$(FCLANG) -idirafter liblinux/arch/liblinux/include -U__Fuchsia_API_level__ -D__Fuchsia_API_level__=0xFFFFFFFF \
	    $(FLAGS) syscall-stub/dispatch.c syscall-stub/entry.S syscall-stub/restricted.S $(RUNNER_ENTRY) \
	    -Idma-buf -Iashmem -mno-outline-atomics ashmem/ashmem.c zircon-pal/vfs.c fuchsia-extension/memory.c \
	    -Iipc ipc/hub.c -Ibinder binder/device.c -Iaccess-token access-token/native.c \
	    -Ifuchsia-extension -Iselinuxfs -isystem libsepol/include selinuxfs/policy.c \
	    fuchsia-extension/files.c fuchsia-extension/pty-core.c fuchsia-extension/bootfs.c out/linux-bsearch.o \
	    -DFL_CHILD -Idisplay display/console.c fuchsia-extension/launcher.c fuchsia-extension/child.S \
	    $(PORT_LIBS) out/libsepol.a -Wl,--gc-sections,--exclude-libs=liblinux-arch.a,-Map=$@.map \
	    -nodefaultlibs -o $@ -lc -lzircon

# Integrated launchers
VIRTGPU_FLAGS = -mno-outline-atomics -U__Fuchsia_API_level__ -D__Fuchsia_API_level__=29 -DFL_VIRTGPU -Ivirtio-block -Idisplay
INTEGRATED_SRC = fuchsia-extension/trace-port.c fuchsia-extension/volume.c fuchsia-extension/volume-rpc.c fuchsia-extension/volume-image.S gpu-driver/virtgpu.c virtio-block/device.c virtio-block/pager.c \
	fuchsia-extension/launcher.c fuchsia-extension/child.S fuchsia-extension/core.c \
	fuchsia-extension/bootfs.c fuchsia-extension/core-vfs.c fuchsia-extension/core-images.c boot-tests/qemu-fdt.S fuchsia-extension/inet-server.c
VOLUMES := out/volume-guest.dtb out/install-volume.img out/private-volume.img out/secure-volume.img
IZ_IMAGES := out/fl-integrated-iz-install out/fl-integrated-iz-smoke
IMAGES := $(IZ_IMAGES) out/fl-integrated-install out/fl-integrated out/fl-integrated-smoke
$(IZ_IMAGES): out/runner-iz
$(IZ_IMAGES): LAUNCH_TEE = -DFL_IZ_LAUNCH -Itee-sim $(IZ_ROOT)/out/iz-launch.o $(IZ_ROOT)/out/client/client.o
out/fl-integrated-iz-smoke out/fl-integrated-smoke: OBSERVE = 24
out/fl-integrated-iz-install: OBSERVE = 1800
out/fl-integrated-install: OBSERVE = 1200
out/fl-integrated: OBSERVE = 300
$(IMAGES): $(INTEGRATED_SRC) $(VOLUMES) out/runner-core out/libdh-lnxbase.so.1
	$(FCLANG) $(VIRTGPU_FLAGS) $(FLAGS) $(LAUNCH_TEE) \
	    $(if $(filter out/fl-integrated-iz-install,$@),-include out/host-display.h) -include out/integrated-display.h \
	    -DFL_OBSERVE=$(OBSERVE) -include out/volume-layout.h -DFL_CORE_LAUNCH $(TRACE_FLAGS) \
	    -DFL_VOLUME_SERVER -ffunction-sections -fdata-sections -Wl,--gc-sections $(INTEGRATED_SRC) \
	    out/linux-bsearch.o out/libdh-lnxbase.so.1 -nodefaultlibs -o $@ -lc -ldl -lzircon

# Optional drivers and image preparation
.PHONY: egl-build codec ota-extract ota-index ota-drivers
egl-build:
	bash egl-driver/build.sh
codec: out/codec/ohos/libomx_audio_codec.z.so
out/codec/ohos/libomx_audio_codec.z.so: omx/component.cpp omx/build.sh codec/encoder.c codec/encoder.h codec/build.sh
	sh omx/build.sh arm

# Optional Vulkan components used by the combined desktop image.
VENUS_ICD := out/venus/src/virtio/vulkan/libvulkan_virtio.so
ANCO_ARM := out/anco-arm/sdk/lib/libvulkan_virtio.so
ANCO_ARM64 := out/anco-arm64/sdk/lib/libvulkan_virtio.so
XENGINE := out/xengine/libxengine.so

.PHONY: venus-driver anco-drivers xengine-build generic-profile combined-profile
venus-driver: $(VENUS_ICD)
anco-drivers: $(ANCO_ARM) $(ANCO_ARM64)
xengine-build: $(XENGINE)

$(VENUS_ICD): gpu-driver/build.sh mesa3d/src/vulkan/meson.build | out
	OH="$(OH)" bash gpu-driver/build.sh
$(ANCO_ARM) $(ANCO_ARM64): anco-driver/build.sh anco-driver/anco.sym mesa3d/src/vulkan/meson.build | out
	bash anco-driver/build.sh $(if $(filter $(ANCO_ARM64),$@),arm64,arm)
$(XENGINE): xengine-compat/build.sh xengine-compat/xeg.cpp | out
	OH="$(OH)" bash xengine-compat/build.sh

generic-profile: venus-driver xengine-build
	LLVM_NM="$(LLVM)/llvm-nm" python3 -B xengine-compat/profile.py "$(OTA_RUN)" out/generic-run $(VENUS_ICD) $(XENGINE)
	python3 -B gpu-driver/check_index.py "$(OTA_RUN)" out/generic-run system
combined-profile: generic-profile anco-drivers
	LLVM_READELF="$(LLVM)/llvm-readelf" python3 -B anco-driver/profile.py out/generic-run out/combined-run $(ANCO_ARM) $(ANCO_ARM64)
	python3 -B gpu-driver/check_index.py "$(OTA_RUN)" out/combined-run combined

OTA ?= update_full_base.zip
ota-extract:
	python3 update-loader/extract.py "$(OTA)" $(OTA_IMAGES)
ota-index:
	python3 update-loader/pages.py "$(OTA)" $(OTA_IMAGES) $(OTA_RUN)
	python3 update-loader/check.py $(OTA_IMAGES) $(OTA_RUN)
ota-drivers:
	python3 update-loader/drivers.py $(OTA_RUN) $(LLVM)

# Explicit first boot only. Use a fresh run directory for each invocation.
.PHONY: abi-commercial-test abi-commercial-tee-test
abi-commercial-tee-test: out/fl-integrated-iz-install
abi-commercial-test: out/fl-integrated-install
abi-commercial-test abi-commercial-tee-test: out/codec/ohos/libomx_audio_codec.z.so out/el5-sign-core/guest.so out/libdh-lnxbase.so.1
	@set -eu; source_dir=$$(cd "$(ABI_IMAGE_DIR)" && pwd); \
	for f in harmony.root harmony.ram pages{0,1,2,3}.img; do test -f "$$source_dir/$$f" || { echo "Missing $$f"; exit 1; }; done; \
	run=$$(mktemp -d out/abi-commercial.XXXXXX); echo "Capture $$run"; \
	for f in harmony.root harmony.ram pages{0,1,2,3}.img; do ln -s "$$source_dir/$$f" "$$run/$$f"; done; \
	seconds=1200; extra=(); \
	if test "$@" = abi-commercial-tee-test; then \
	  seconds=1800; extra=(--izirconee); \
	fi; \
	if test -n "$${FL_HILOG_LEVEL:-}"; then extra+=(--hilog "$$FL_HILOG_LEVEL"); fi; \
	if test "$${QEMU_WINDOW:-1}" = 1; then extra+=(--display); fi; \
	status=0; FL_FIRSTBOOT_SECONDS=$$seconds OTA_RUN="$$run" QEMU_RAM_MIB=$${QEMU_RAM_MIB:-16384} \
	python3 -B boot-tests/boot.py fl-init --ota --capture --observe --virtgpu --graphics-gl --desktop --integrated --el5-sign-core --firstboot --extended-boot "$${extra[@]}" || status=$$?; \
	if test -s "$$run/fl-init.log"; then python3 -B boot-tests/desktop.py "$$run" >"$$run/report.log"; fi; exit $$status
