.DEFAULT_GOAL := test
SHELL := /bin/bash
OH ?= /Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native
SDK := $(CURDIR)/out/sdk
LLVM ?= $(OH)/llvm/bin
FLAGS = -Wall -Wextra -Werror -std=c11 -O2 -Ihm-abi -Izircon-pal/include
PORT = liblinux/arch/liblinux/lib/uaccess.c zircon-pal/platform.c
COMPAT = -Izircon-pal/compat -Wno-compare-distinct-pointer-types
CFILES = $(PORT) syscall-stub/dispatch.c boot-tests/smoke.c
ASM = syscall-stub/entry.S
.PHONY: test arm64 ohos fuchsia run prepare port
prepare:
	sh prepare-sdk.sh
out:
	mkdir -p out
# Build-only entry point. No launcher, userland or guest probe runs here.
.PHONY: abi-build-only
abi-build-only: out/fl-integrated out/fl-dma-vfs out/fl-dma-ipc

# Serial even under make -j. Guest probes share boot artifacts and host memory.
.PHONY: abi-subsystems-test
abi-subsystems-test:
	$(MAKE) test
	$(MAKE) tee-test
	$(MAKE) account-service-test
	$(MAKE) boot
	$(MAKE) dma-vfs-test
	$(MAKE) dma-ipc-test

# Each first boot gets a private output directory. The OTA index and the
# four source drives remain read-only. Always rebuild the embedded runner.
.PHONY: abi-commercial-test
ABI_IMAGE_DIR ?= out/sign-live-run
# Separate opt-in profile. Provision a disposable store only under the new
# run directory, never initialize over an existing installation.
.PHONY: abi-commercial-tee-test
abi-commercial-tee-test: out/fl-integrated-iz-install
abi-commercial-test: out/fl-integrated-install
out/codec/ohos/libomx_audio_codec.z.so: omx/component.cpp omx/build.sh codec/encoder.c codec/encoder.h codec/build.sh
	sh omx/build.sh arm
.PHONY: oh-codec-test
oh-codec-test: out/codec/ohos/libomx_audio_codec.z.so
	sh omx/build.sh host
	sh omx/test.sh both
	bash tests/oh-codec/run.sh "$(ABI_IMAGE_DIR)"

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

.PHONY: bpf-abi-test
bpf-abi-test: | out
	$(CC) $(FLAGS) -pthread fuchsia-extension/bpf-core.c fuchsia-extension/bpf-core-test.c -o out/test-bpf-core
	out/test-bpf-core
	$(CC) $(FLAGS) -Wno-unused-parameter -Wno-unused-function -Wno-sign-compare -pthread fuchsia-extension/eb32-bpf-pin-test.c -o out/test-bpf-pin
	out/test-bpf-pin

test: bpf-abi-test | out
	$(CC) $(FLAGS) virtio-block/net-test.c -o out/test-vnet
	out/test-vnet
	$(CC) $(FLAGS) fuchsia-extension/dhcp-frame-test.c -o out/test-dhcp-frame
	out/test-dhcp-frame
	python3 -B boot-tests/test_qemu_display.py
	python3 -B boot-tests/test_qemu_network.py
	python3 -B boot-tests/test_oobe_overlay.py
	$(CC) $(FLAGS) display/test_damage.c -o out/test-damage
	out/test-damage
	$(CC) $(FLAGS) fuchsia-extension/launcher-stop-test.c -o out/test-launcher-stop
	out/test-launcher-stop
	python3 -B virtio-block/package-pager-test.py
	python3 -B tests/parameter-lookup-test.py
	python3 -B tests/param-ws-guard-test.py
	python3 -B tests/parameter-futex-test.py
	python3 -B tests/spawn-observer-test.py
	python3 -B tests/mremap-test.py
	python3 -B tests/trace-graphic-test.py
	python3 -B tests/screen-frames-test.py
	python3 -B tests/scene-commands-test.py
	$(CC) -std=c11 -O1 -Wall -Wextra -Werror -fsanitize=address,undefined tests/teardown-nonshort-circuit-test.c -o out/teardown-nonshort-circuit-test
	out/teardown-nonshort-circuit-test
	$(CC) -std=c11 -Wall -Wextra -Werror tests/panel-ports-test.c -o out/test-panel-ports
	out/test-panel-ports
	$(CC) $(FLAGS) ipc/hdf-kevent-test.c -o out/test-hdf-kevent
	out/test-hdf-kevent
	python3 -B tests/hdf-kevent-wire-test.py
	python3 -B fuchsia-extension/extra-input-test.py
	$(CC) $(FLAGS) fuchsia-extension/fork-disk-test.c -o out/test-fork-disk
	out/test-fork-disk
	$(CC) $(FLAGS) fuchsia-extension/hmdfs-test.c -o out/test-hmdfs
	out/test-hmdfs
	$(CC) $(FLAGS) fuchsia-extension/hmfs-ioctl-test.c -o out/test-hmfs-ioctl
	out/test-hmfs-ioctl
	$(CC) $(FLAGS) fuchsia-extension/epoll-overhaul-test.c -o out/test-epoll-overhaul
	out/test-epoll-overhaul
	$(CC) $(FLAGS) fuchsia-extension/inet-wire-test.c -o out/inet-wire-test
	out/inet-wire-test
	$(CC) -std=gnu11 -O1 -Wall -Wextra -Wno-unused-function -isystem $(SDK)/arch/arm64/sysroot/include -Ihm-abi -Izircon-pal/include -Ifuchsia-extension fuchsia-extension/s40-inet-ioctl-test.c -o out/s40-inet-ioctl-test -lpthread
	out/s40-inet-ioctl-test
	$(CC) $(FLAGS) fuchsia-extension/hilog-test.c -o out/test-hilog
	out/test-hilog
	$(CC) $(FLAGS) tests/push-watch-test.c -o out/test-push-watch
	for mode in short long ctor; do out/test-push-watch $$mode || exit 1; done
	$(CC) $(FLAGS) fuchsia-extension/discard-test.c -o out/test-discard
	out/test-discard
	$(CC) $(FLAGS) fuchsia-extension/fork-vmar-test.c -o out/test-fork-vmar
	out/test-fork-vmar
	$(CC) $(FLAGS) -idirafter out/sdk/arch/arm64/sysroot/include fuchsia-extension/proc-maps-test.c -o out/test-proc-maps
	out/test-proc-maps
	$(CC) $(FLAGS) fuchsia-extension/stream-waitall-test.c -o out/test-stream-waitall
	out/test-stream-waitall
	$(CC) $(FLAGS) -Ihm-abi fuchsia-extension/debug-pseudo-test.c -o out/debug-pseudo-test
	out/debug-pseudo-test
	$(CC) $(FLAGS) -pthread fuchsia-extension/kmsg-test.c -o out/kmsg-test
	out/kmsg-test
	$(CC) $(FLAGS) fuchsia-extension/clone-flags-test.c -o out/test-clone-flags
	out/test-clone-flags
	$(CC) $(FLAGS) fuchsia-extension/functionfs-descriptors-test.c -o out/functionfs-descriptors-test
	out/functionfs-descriptors-test
	$(CC) $(FLAGS) fuchsia-extension/power-sysfs-test.c -o out/power-sysfs-test
	out/power-sysfs-test
	$(CC) $(FLAGS) -Izircon-pal zircon-pal/sha256-block-test.c -o out/sha256-block-test
	out/sha256-block-test
	$(CC) $(FLAGS) -Ifuchsia-extension fuchsia-extension/devfreq-sysfs-test.c -o out/devfreq-sysfs-test
	out/devfreq-sysfs-test
	$(CC) $(FLAGS) fuchsia-extension/install-compare-test.c -o out/test-install-compare
	out/test-install-compare
	$(CC) $(FLAGS) -idirafter out/sdk/arch/arm64/sysroot/include fuchsia-extension/socket-shutdown-test.c -o out/test-socket-shutdown
	out/test-socket-shutdown
	$(CC) $(FLAGS) -Ifuchsia-extension -idirafter out/sdk/arch/arm64/sysroot/include fuchsia-extension/spawn-fork-fd-test.c -o out/test-spawn-fork-fd
	out/test-spawn-fork-fd
	$(CC) $(FLAGS) -Ifuchsia-extension -idirafter out/sdk/arch/arm64/sysroot/include fuchsia-extension/fb34-fork-vmo-test.c -o out/test-fork-vmo
	out/test-fork-vmo
	$(CC) $(FLAGS) fuchsia-extension/fork-restore-test.c -o out/test-fork-restore
	out/test-fork-restore
	$(CC) $(FLAGS) fuchsia-extension/fork-template-test.c -o out/test-fork-template
	out/test-fork-template
	$(CC) $(FLAGS) -pthread fuchsia-extension/hungtask-cpuset-abi-test.c -o out/test-hungtask-cpuset-abi
	out/test-hungtask-cpuset-abi
	$(CC) $(FLAGS) -Ifuchsia-extension fuchsia-extension/vma-name-test.c -o out/test-vma-name
	out/test-vma-name
	$(CC) $(FLAGS) -Ifuchsia-extension fuchsia-extension/param-trie-diag-test.c -o out/test-param-trie-diag
	out/test-param-trie-diag
	$(CC) $(FLAGS) -Ifuchsia-extension fuchsia-extension/slab-diag-test.c -o out/test-slab-diag
	out/test-slab-diag
	$(CC) $(FLAGS) -Ifuchsia-extension fuchsia-extension/workspace-links-test.c -o out/test-workspace-links
	out/test-workspace-links
	$(CC) $(FLAGS) fuchsia-extension/binder-shared-fd-test.c -o out/test-binder-shared
	out/test-binder-shared
	python3 -B -c 'import sys, hashlib; sys.path.insert(0,"update-loader"); from pathlib import Path; from drivers import entries,chunks; base=Path("out/sign-live-run"); hit=[m for p,m in entries(base,"harmony.root") if p=="/system/app/InvoiceService/InvoiceService.hap"]; assert len(hit)==1; blob=b"".join(chunks(base,*hit[0])); s=blob[12910592:12910592+130792]; assert hashlib.sha256(s).hexdigest()=="b428e9036fa049490b44d4823f4b2cccd7c9fb2d930aa902ff36aed7bd4926dc"; Path("out/test-libyundun-real.so").write_bytes(s)'
	$(CC) $(FLAGS) -Ifuchsia-extension -idirafter out/sdk/arch/arm64/sysroot/include fuchsia-extension/yundun-lib-test.c -o out/test-yundun-lib
	out/test-yundun-lib out/test-libyundun-real.so
	$(CC) $(FLAGS) -idirafter out/sdk/arch/arm64/sysroot/include fuchsia-extension/volume-batch-test.c -o out/test-volume-batch
	out/test-volume-batch
	python3 -B tests/volume-pin-metadata.py
	$(CC) $(FLAGS) fuchsia-extension/volume-pool-test.c -o out/test-volume-pool
	out/test-volume-pool
	set -e; for profile in '' -DTEST_ODD_CHUNK; do \
	  $(CC) $(FLAGS) -Wno-unused-function -pthread $$profile -Iipc -Ifuchsia-extension -idirafter out/sdk/arch/arm64/sysroot/include fuchsia-extension/volume-window-test.c -o out/test-volume-window; \
	  out/test-volume-window; \
	done
	$(CC) $(FLAGS) -pthread zircon-pal/shrinker.c zircon-pal/reclaim-test.c -o out/test-reclaim
	out/test-reclaim
	$(CC) $(FLAGS) fuchsia-extension/boot-waits-test.c -o out/test-boot-waits
	out/test-boot-waits
	python3 -B boot-tests/test_bind_resolution.py
	$(CC) $(FLAGS) -Ifuchsia-extension fuchsia-extension/sec-ext4-test.c -o out/test-sec-ext4
	out/test-sec-ext4
	$(CC) $(FLAGS) -pthread -Ifuchsia-extension -Iipc -idirafter out/sdk/arch/arm64/sysroot/include boot-tests/ext4-forward.c -o out/test-ext4-forward
	out/test-ext4-forward
	$(CC) $(FLAGS) -pthread -Ifuchsia-extension -Iipc -idirafter out/sdk/arch/arm64/sysroot/include fuchsia-extension/vol28-rpc-wire-test.c -o out/test-vol28-rpc-wire
	out/test-vol28-rpc-wire
	$(CC) $(FLAGS) -pthread -Iipc -Ifuchsia-extension -idirafter out/sdk/arch/arm64/sysroot/include fuchsia-extension/vol28-volume-pin-test.c -o out/test-vol28-volume-pin
	out/test-vol28-volume-pin
	$(CC) $(FLAGS) -pthread -Ifuchsia-extension -idirafter out/sdk/arch/arm64/sysroot/include fuchsia-extension/volume-bulk-workers-test.c -o out/test-volume-bulk-workers
	out/test-volume-bulk-workers
	$(CC) $(FLAGS) -Ifuchsia-extension fuchsia-extension/fs28-guest-qos-test.c -o out/test-fs28-guest-qos
	out/test-fs28-guest-qos
	$(CC) $(FLAGS) -Ifuchsia-extension fuchsia-extension/package29-test.c -o out/test-package29
	out/test-package29
	$(CC) $(FLAGS) -idirafter out/sdk/arch/arm64/sysroot/include ipc/qos-route-test.c -o out/test-qos-route
	out/test-qos-route
	$(CC) $(FLAGS) ipc/storage-mount-test.c -o out/test-storage-mount
	out/test-storage-mount
	$(CC) $(FLAGS) fuchsia-extension/klog-quota-test.c -o out/test-klog-quota
	out/test-klog-quota
	$(CC) $(FLAGS) -Ifuchsia-extension fuchsia-extension/socperf29-test.c -o out/test-socperf29
	out/test-socperf29
	$(CC) $(FLAGS) fuchsia-extension/fs28-shm-test.c -o out/test-fs28-shm
	out/test-fs28-shm
	$(CC) $(FLAGS) fuchsia-extension/unix-message-test.c -o out/test-unix-message
	out/test-unix-message
	$(CC) $(FLAGS) -pthread -Ifuchsia-extension fuchsia-extension/fs28-fifo-test.c -o out/test-fs28-fifo
	out/test-fs28-fifo
	python3 -B boot-tests/test_endpoint_reap.py
	$(CC) $(FLAGS) virtio-block/cold-pages-test.c -o out/test-cold-pages
	out/test-cold-pages
	python3 -B boot-tests/test_virt_fstab.py
	python3 -B boot-tests/test_virt_codec.py
	$(CC) $(FLAGS) fuchsia-extension/cpu-profile-test.c -o out/test-cpu-profile
	out/test-cpu-profile
	python3 -B boot-tests/test_boot_watch.py
	python3 -B boot-tests/test_proc_audit.py
	$(CC) $(FLAGS) fuchsia-extension/encaps-test.c -o out/test-encaps
	out/test-encaps
	$(CC) $(FLAGS) fuchsia-extension/fom-test.c -o out/test-fom
	out/test-fom
	$(CC) $(FLAGS) fuchsia-extension/hguard-test.c -o out/test-hguard
	out/test-hguard
	$(CC) $(FLAGS) fuchsia-extension/guest-qos-test.c -o out/test-guest-qos
	out/test-guest-qos
	$(CC) $(FLAGS) ipc/binder-reply-test.c -o out/test-binder-reply
	out/test-binder-reply
	$(CC) $(FLAGS) ipc/fanotify-test.c -o out/test-fanotify
	out/test-fanotify
	$(CC) $(FLAGS) fuchsia-extension/proc-boot-test.c -o out/test-proc-boot
	out/test-proc-boot
	$(CC) $(FLAGS) fuchsia-extension/wait-child-test.c -o out/test-wait-child
	out/test-wait-child
	$(CC) $(FLAGS) fuchsia-extension/proc-task-test.c -o out/test-proc-task
	out/test-proc-task
	$(CC) $(FLAGS) -pthread fuchsia-extension/pids-test.c -o out/test-pids
	out/test-pids
	$(CC) $(FLAGS) fuchsia-extension/prelink-layout-test.c -o out/test-prelink-layout
	out/test-prelink-layout
	$(CC) $(FLAGS) fuchsia-extension/probe-pacing-test.c -o out/test-probe-pacing
	out/test-probe-pacing
	$(CC) $(FLAGS) fuchsia-extension/foundation-wait-test.c -o out/test-foundation-wait
	out/test-foundation-wait
	$(CC) $(FLAGS) ipc/input-test.c -o out/test-virtio-input-queue
	out/test-virtio-input-queue
	$(CC) $(FLAGS) virtio-block/input-route-test.c -o out/test-input-route
	out/test-input-route
	$(CC) $(FLAGS) fuchsia-extension/input-sysfs-test.c -o out/test-input-sysfs
	out/test-input-sysfs
	$(CC) $(FLAGS) -pthread fuchsia-extension/blockaware-test.c -o out/blockaware-test
	out/blockaware-test
	$(CC) $(FLAGS) fuchsia-extension/el5-test.c fuchsia-extension/el5-linux.c -o out/test-el5
	out/test-el5
	$(CC) $(FLAGS) -DFL_CHILD -DFL_CORE_IMAGES fuchsia-extension/el5-test.c fuchsia-extension/el5-linux.c -o out/test-el5-private
	out/test-el5-private
	$(CC) $(FLAGS) fuchsia-extension/el5-path-test.c -o out/test-el5-path
	out/test-el5-path
	$(CC) $(FLAGS) fuchsia-extension/volume-image-test.c -o out/test-volume-image
	out/test-volume-image
	$(CC) $(FLAGS) fuchsia-extension/fscrypt-abi-test.c -o out/test-fscrypt-abi
	out/test-fscrypt-abi
	$(CC) $(FLAGS) fuchsia-extension/fscrypt-bound-test.c -o out/test-fscrypt-bound
	out/test-fscrypt-bound
	$(CC) $(FLAGS) fuchsia-extension/fbex-crypt-test.c -o out/test-fbex-crypt
	out/test-fbex-crypt
	$(CC) $(FLAGS) ipc/fscrypt-test.c -o out/test-hub-fscrypt
	out/test-hub-fscrypt
	$(CC) $(FLAGS) -pthread fuchsia-extension/signal-kill-test.c -o out/signal-kill-test
	out/signal-kill-test
	$(CC) $(FLAGS) -pthread fuchsia-extension/signal-fault-test.c -o out/signal-fault-test
	out/signal-fault-test
	$(CC) $(FLAGS) fuchsia-extension/frame-check-test.c -o out/frame-check-test
	out/frame-check-test
	$(CC) $(FLAGS) fuchsia-extension/w31-signal-queue-test.c -o out/test-w31-signal-queue
	out/test-w31-signal-queue
	$(CC) $(FLAGS) fuchsia-extension/lmk-policy-test.c -o out/test-lmk-policy
	out/test-lmk-policy
	$(CC) $(FLAGS) binder/wait-select-test.c -o out/test-binder-wait-select
	out/test-binder-wait-select
	$(CC) $(FLAGS) binder/async-work-test.c -o out/test-binder-async-work
	out/test-binder-async-work
	$(CC) $(FLAGS) binder/buffer-release-test.c -o out/test-binder-buffer-release
	out/test-binder-buffer-release
	$(CC) -std=gnu11 -Wall -Wextra -Werror -Wno-unused-function -Ifuchsia-extension fuchsia-extension/s31-recvmmsg-test.c -o out/test-s31-recvmmsg
	out/test-s31-recvmmsg
	$(CC) -std=gnu11 -Wall -Wextra -Werror -Izircon-pal/include fuchsia-extension/f31-devnode-test.c -o out/test-f31-devnode
	out/test-f31-devnode
	$(CC) $(FLAGS) fuchsia-extension/pk32-vmoio-test.c -o out/test-pk32-vmoio
	out/test-pk32-vmoio
	$(CC) $(FLAGS) fuchsia-extension/pk32-pkgio-test.c -o out/test-pk32-pkgio
	out/test-pk32-pkgio
	$(CC) $(FLAGS) fuchsia-extension/pk32-ifioctl-test.c -o out/test-pk32-ifioctl
	out/test-pk32-ifioctl
	$(CC) $(FLAGS) -pthread tests/ffrt-pool-test.c -o out/test-ffrt-pool
	out/test-ffrt-pool
	python3 -B tests/bundle-publication.py
	$(CC) $(FLAGS) fuchsia-extension/pk32-install-test.c -o out/test-pk32-install
	out/test-pk32-install
	$(CC) $(FLAGS) boot-tests/directory-index.c -o out/directory-index-test
	out/directory-index-test
	$(CC) $(FLAGS) ipc/directory-transaction-test.c -o out/test-directory-transaction
	out/test-directory-transaction
	$(CC) $(FLAGS) -DTEST_EXTERNAL_DIRECTORY_WRITER ipc/directory-transaction-test.c -o out/test-directory-external
	out/test-directory-external
	$(CC) $(FLAGS) boot-tests/directory-publisher.c -o out/test-directory-publisher
	out/test-directory-publisher
	$(CC) $(FLAGS) boot-tests/bundle-writeback.c -o out/bundle-writeback-test
	out/bundle-writeback-test
	$(CC) $(FLAGS) boot-tests/bundle-index.c -o out/bundle-index-test
	out/bundle-index-test
	$(CC) $(FLAGS) ipc/bundle-cache-policy-test.c -o out/bundle-cache-policy-test
	out/bundle-cache-policy-test
	$(CC) $(FLAGS) -Wno-unused-function -pthread -Iipc -Ifuchsia-extension -idirafter out/sdk/arch/arm64/sysroot/include ipc/volume-readback-test.c -o out/test-volume-readback
	out/test-volume-readback
	$(CC) $(FLAGS) -pthread -Iipc -Ifuchsia-extension -idirafter out/sdk/arch/arm64/sysroot/include ipc/pin-verity-cache-test.c -o out/test-pin-verity-cache
	out/test-pin-verity-cache
	$(CC) $(FLAGS) boot-tests/bundle-reader.c -o out/bundle-reader-test
	out/bundle-reader-test
	$(CC) $(FLAGS) fuchsia-extension/memory-abi-test.c -o out/memory-abi-test
	out/memory-abi-test
	$(CC) $(FLAGS) fuchsia-extension/fork-parameters-test.c -o out/test-fork-parameters
	out/test-fork-parameters
	$(CC) $(FLAGS) ipc/installer-index-test.c -o out/installer-index-test
	out/installer-index-test
	$(CC) $(FLAGS) -DFL_CHILD ipc/tee-store-test.c -o out/tee-ipc-child
	out/tee-ipc-child
	$(CC) $(FLAGS) -DFL_EXT4_PROBE ipc/tee-store-test.c -o out/tee-ipc-probe
	out/tee-ipc-probe
	$(CC) $(FLAGS) -idirafter liblinux/arch/liblinux/include boot-tests/test-filter.c -o out/test-filter
	out/test-filter
	python3 -B boot-tests/test_linux_abi.py
	$(CC) $(FLAGS) access-token/test-permissions.c -o out/test-hap-permissions
	out/test-hap-permissions
	$(CC) $(FLAGS) access-token/test-spm.c -o out/test-spm
	out/test-spm
	$(CC) $(FLAGS) fuchsia-extension/workspace-children-test.c -o out/test-workspace-children
	out/test-workspace-children
	$(CC) $(FLAGS) fuchsia-extension/transfer-file-test.c -o out/test-transfer-file
	out/test-transfer-file
	$(CC) $(FLAGS) -Iarkts-unwind/include fuchsia-extension/bbox-stack-test.c zircon-pal/trace.c -o out/test-bbox-stack
	out/test-bbox-stack
	$(CC) $(FLAGS) -Iipc -Ifuchsia-extension fuchsia-extension/node-meta-test.c -o out/test-node-meta
	out/test-node-meta
	$(CC) $(FLAGS) boot-tests/guest-credentials.c -o out/guest-credentials
	out/guest-credentials
	$(CC) $(FLAGS) -pthread binder/sender-test.c -o out/test-binder-sender
	out/test-binder-sender
	$(CC) $(FLAGS) binder/fds-test.c -o out/test-binder-fds
	out/test-binder-fds
	$(CC) $(FLAGS) binder/rs-trace-test.c -o out/test-rs-trace
	out/test-rs-trace
	$(CC) $(FLAGS) binder/player-trace-test.c -o out/test-player-trace
	out/test-player-trace
	$(CC) $(FLAGS) fuchsia-extension/directory-dac-test.c -o out/test-directory-dac
	out/test-directory-dac
	$(CC) $(FLAGS) fuchsia-extension/posix-acl-test.c -o out/test-posix-acl
	out/test-posix-acl
	$(CC) $(FLAGS) -Wno-unused-function -Ifuchsia-extension fuchsia-extension/s40-acl-test.c -o out/test-s40-acl
	out/test-s40-acl
	$(CC) $(FLAGS) fuchsia-extension/inherit-group-test.c -o out/test-inherit-group
	out/test-inherit-group
	python3 -B ipc/test_workspace_acl.py
	$(CC) $(FLAGS) binder/settings-trace-test.c -o out/test-settings-trace
	out/test-settings-trace
	python3 -B boot-tests/cache-extension-test.py
	python3 -B -m unittest discover -s egl-driver -p test_guide_timeline.py
	$(CC) $(FLAGS) binder/player-watch-test.c -o out/test-player-watch
	out/test-player-watch
	$(CC) $(FLAGS) fuchsia-extension/rs-marker-test.c -o out/test-rs-marker
	out/test-rs-marker
	$(CC) $(FLAGS) fuchsia-extension/rs-cache-trace-test.c -o out/test-rs-cache-trace
	out/test-rs-cache-trace
	$(CC) $(FLAGS) binder/hap-trace-test.c -o out/test-hap-trace
	out/test-hap-trace
	$(CC) $(FLAGS) binder/death-test.c -o out/test-death
	out/test-death
	$(CC) $(FLAGS) binder/el5-trace-test.c -o out/test-el5-trace
	out/test-el5-trace
	$(CC) $(FLAGS) -Ifuchsia-extension boot-tests/bootfs-cache.c -o out/bootfs-cache
	out/bootfs-cache
	$(CC) $(FLAGS) -Inve-driver/test-include -fsyntax-only nve-driver/abi.c
	$(CC) $(FLAGS) nve-driver/nve.c nve-driver/test.c -o out/test-nve
	out/test-nve
	$(CC) $(FLAGS) nve-driver/oeminfo-test.c -o out/test-oeminfo
	out/test-oeminfo
	$(CC) $(FLAGS) -Ifuchsia-extension boot-tests/sign-abi.c -o out/test-sign-abi
	out/test-sign-abi
	$(CC) $(FLAGS) keymgr/test_device.c -o out/test-cert-device
	out/test-cert-device
	$(CC) $(FLAGS) display/test_refresh.c -o out/test-refresh
	out/test-refresh
	python3 -B display/test_fbdev.py
	python3 -B display/test_raster.py
	python3 -B tests/settings-waits-test.py
	python3 -B tests/app-waits-test.py
	python3 -B tests/hap-loader-test.py
	$(CC) $(FLAGS) display/test_resource.c -o out/test-resource
	out/test-resource
	$(CC) $(FLAGS) display/test_cmdlist.c -o out/test-cmdlist
	out/test-cmdlist
	$(CC) $(FLAGS) -Idisplay -idirafter out/sdk/arch/arm64/sysroot/include fuchsia-extension/sync-fence-test.c -o out/test-sync-fence
	out/test-sync-fence
	python3 -B ipc/test_bundle_lanes.py
	$(CC) $(FLAGS) -pthread boot-tests/preempt-guard.c -o out/test-preempt-guard
	out/test-preempt-guard
	$(CC) $(FLAGS) -Ifuchsia-extension boot-tests/core-vfs.c fuchsia-extension/core-vfs.c -o out/test-core-vfs
	out/test-core-vfs
	python3 -B egl-driver/test_service.py
	$(CC) $(FLAGS) -DFL_HOST_TEST $(COMPAT) $(CFILES) -o out/native
	out/native
	$(CC) $(FLAGS) boot-tests/ranges.c -o out/ranges
	out/ranges
	$(CC) $(FLAGS) boot-tests/log-layout.c -o out/log-layout
	out/log-layout
	$(CC) $(FLAGS) -DFL_BOARD_DATA_VOLUME -DFL_BOARD_LOG_VOLUME boot-tests/log-layout.c -o out/log-layout-board
	out/log-layout-board
	$(CC) $(FLAGS) boot-tests/configfs-bundle.c -o out/configfs-bundle
	out/configfs-bundle
	$(CC) $(FLAGS) boot-tests/xattrs.c -o out/xattrs
	out/xattrs
	$(CC) $(FLAGS) boot-tests/fsinfo.c -o out/fsinfo
	out/fsinfo
	$(CC) $(FLAGS) boot-tests/binder_refs.c -o out/binder_refs
	out/binder_refs
	$(CC) $(FLAGS) binder/export-lifetime-test.c -o out/test-export-lifetime
	out/test-export-lifetime
	$(CC) $(FLAGS) binder/leases-test.c -o out/test-binder-leases
	out/test-binder-leases
	$(CC) $(FLAGS) boot-tests/binder_route.c -o out/binder_route
	out/binder_route
	$(CC) $(FLAGS) boot-tests/install-trace.c -o out/test-install-trace
	out/test-install-trace
	$(CC) $(FLAGS) boot-tests/bms-hints.c -o out/test-bms-hints
	out/test-bms-hints
	$(CC) $(FLAGS) boot-tests/poll-signals.c -o out/test-poll-signals
	out/test-poll-signals
	$(CC) $(FLAGS) binder/packet-cache-test.c -o out/test-binder-packet-cache
	out/test-binder-packet-cache
	$(CC) $(FLAGS) binder/install-window-test.c -o out/test-install-window
	out/test-install-window
	$(CC) $(FLAGS) binder/display-smq-test.c -o out/test-display-smq
	out/test-display-smq
	$(CC) $(FLAGS) binder/arena-test.c -o out/test-binder-arena
	out/test-binder-arena
	$(CC) $(FLAGS) binder/imports-test.c -o out/test-binder-imports
	out/test-binder-imports
	$(CC) $(FLAGS) boot-tests/script.c -o out/script
	out/script
	python3 update-loader/test_extract.py
	python3 -B boot-tests/test_desktop.py
	python3 -B boot-tests/test_verity_ca.py
	python3 -B boot-tests/activation_test.py
	python3 -B boot-tests/test_volume_layout.py
	python3 -B boot-tests/test_core_layout.py
	python3 -B boot-tests/test_integrated.py
	python3 -B boot-tests/test_accelerator.py
	python3 -B boot-tests/test_desktop_pressure.py
	python3 -B boot-tests/test_memory_report.py
	python3 -B boot-tests/test_install_compare.py
	python3 -B boot-tests/test_boot_chain.py
	python3 -B boot-tests/test_boot_observers.py
	python3 -B boot-tests/test_boot_flame.py
	PYTHONPATH=boot-tests python3 -B -m unittest test_spawn_timing test_spawn_socket_read
	python3 -B boot-tests/test_datagram_send.py
	python3 -B boot-tests/test_uevent_guest.py
	python3 -B boot-tests/test_uevent_hub.py
	python3 -B ipc/test_channel_transfer.py
	python3 -B boot-tests/test_proc_listing.py
	python3 -B keymgr/test_client.py
	python3 -B boot-tests/test_packages.py
	python3 -B egl-driver/test_run.py
arm64: | out
	aarch64-linux-gnu-gcc -Wall -Werror -c binder/check.c -o out/check.o
	aarch64-linux-gnu-gcc $(FLAGS) -static $(COMPAT) $(CFILES) $(ASM) -o out/linux-test
ohos: | out
	$(LLVM)/clang --target=aarch64-linux-ohos --sysroot=$(OH)/sysroot $(FLAGS) -static $(COMPAT) $(CFILES) $(ASM) -o out/ohos-test
FCLANG = $(LLVM)/clang --target=aarch64-unknown-fuchsia --sysroot=$(SDK)/arch/arm64/sysroot
# Service TA sources included transitively by the static and dynamic PAL.
TA_INPUTS = $(wildcard tee-sim/huks/transfer.inc tee-sim/account*.[ch] tee-sim/companion/*.[ch] tee-sim/*.inc tee-sim/*.h) tee-sim/commercial_ta.c
out/zircon-pal.a out/libdh-lnxbase.so.1 out/pci-conflict.so out/runner-tee out/runner-core: $(filter-out %_test.c,$(TA_INPUTS))
out/zircon-pal.a out/libdh-lnxbase.so.1 out/pci-conflict.so: dma-buf/metadata.inc
out/runner-core: $(addprefix fuchsia-extension/,cpu-sysfs.h usb-meta.inc usb-view.h boot-log.inc proc-table.h device-limits.h access-dac.inc events.inc device-attrs.inc usb-guest.inc bootfs.c kmsg.inc)
out/runner out/runner-tee out/runner-core: fuchsia-extension/ffrt-pool.inc fuchsia-extension/param-trie-diag.inc fuchsia-extension/discard.inc fuchsia-extension/configfs-bundle.inc fuchsia-extension/fork-batch.h ipc/proc-global.inc fuchsia-extension/boot-log.inc
out/runner out/runner-tee out/runner-core: binder/fds.inc fuchsia-extension/duplicate.inc fuchsia-extension/spawn-pipe.inc fuchsia-extension/proc-extra.inc
out/runner out/runner-tee out/runner-core: $(addprefix fuchsia-extension/,binder-shared-fd.inc fork-file.inc fork-map-time.h signal-wait.inc pk32-ifioctl.inc epoll.inc foundation-watch.inc)
IZ_ROOT ?= ../izirconee
IZ_CRYPTO = $(IZ_ROOT)/out/crypto
BSSL = $(IZ_CRYPTO)/libcrypto.a
HOST_BSSL = $(IZ_CRYPTO)/mac/lib/libcrypto.a
HUKS_FLAGS = -I$(IZ_ROOT)/crypto -I$(IZ_CRYPTO)/include
HUKS_HOST = -I$(IZ_ROOT)/crypto -I$(IZ_CRYPTO)/mac/include $(IZ_ROOT)/crypto/huks.c $(HOST_BSSL)
HUKS_SRC = $(wildcard tee-sim/huks/*.[ch] tee-sim/huks/crypto/*.[ch]) $(IZ_ROOT)/crypto/huks.h $(BSSL)
$(BSSL): $(IZ_ROOT)/crypto/build.sh
	$(MAKE) -C $(IZ_ROOT) SDK="$(SDK)" LLVM="$(LLVM)" out/crypto/libcrypto.a
$(HOST_BSSL): $(IZ_ROOT)/crypto/build.sh
	bash $(IZ_ROOT)/crypto/build.sh --host
TRACE_HEADERS = $(wildcard arkts-unwind/include/*/*.h arkts-unwind/include/lib/unwind/*.h)
PAL = zircon-pal/rtc.c arkts-unwind/arkts.c zircon-pal/trace.c tee-sim/teek.c tee-sim/simulator.c $(IZ_ROOT)/crypto/huks.c zircon-pal/ldk.c zircon-pal/shrinker.c zircon-pal/neon.S zircon-pal/fpu.c zircon-pal/proxy.c zircon-pal/dac.c zircon-pal/caps.c zircon-pal/modules.c zircon-pal/linmap.c zircon-pal/ram.c zircon-pal/bootdevice.c zircon-pal/vmemmap.c zircon-pal/kthread.c zircon-pal/ledger.c zircon-pal/iomem.c zircon-pal/remap.c zircon-pal/terminal.c zircon-pal/prmem.c zircon-pal/devno.c zircon-pal/events.c zircon-pal/poll.c zircon-pal/compact.c zircon-pal/pin.c zircon-pal/rss.c zircon-pal/platform.c zircon-pal/futex.c zircon-pal/thread.c dma-buf/dma.c
ARCHIVE = out/kbuild/liblinux-arch.a
PORT_LIBS = $(ARCHIVE) out/zircon-pal.a $(BSSL)
port: $(PORT_LIBS)
$(ARCHIVE): zircon-pal/timer-wheel.sh zircon-pal/zircon_ctx.c zircon-pal/kbuild.sh zircon-pal/uaccess-kbuild.h zircon-pal/vfs-kbuild.h zircon-pal/vfs-static.h zircon-pal/sched-kbuild.h liblinux/arch/liblinux/mm/init.c liblinux/arch/liblinux/mm/memory.c liblinux/arch/liblinux/kernel/nohz.c zircon-pal/zircon_tick.c zircon-pal/context-kbuild.sh check-kbuild.sh
	sh check-kbuild.sh
out/zircon-pal.a: $(PAL) $(TRACE_HEADERS) tee-sim/tee.h tee-sim/pin_ta.h tee-sim/iam_ta.h tee-sim/service_ta.h tee-sim/service-client.inc tee-sim/service-ta.inc zircon-pal/include/liblinux/account_snapshot.h $(wildcard tee-sim/vendor/*.h) devhost-api/include/devhost/memory.h devhost-api/include/devhost/backend.h dma-buf/dma.h $(wildcard zircon-pal/include/liblinux/*.h) $(HUKS_SRC) Makefile | out
	for source in $(PAL); do $(FCLANG) $(FLAGS) $(HUKS_FLAGS) -Iarkts-unwind/include -mno-outline-atomics -c $$source -o out/$$(basename $$source).o || exit 1; done
	$(LLVM)/llvm-ar rcs $@ out/neon.S.o out/{rtc,arkts,trace,teek,simulator,huks,ldk,shrinker,fpu,proxy,dac,caps,modules,linmap,platform,futex,thread,kthread,vmemmap,bootdevice,ram,dma,rss,pin,compact,poll,events,devno,prmem,terminal,remap,iomem,ledger}.c.o
fuchsia: port
	$(FCLANG) -U__Fuchsia_API_level__ -D__Fuchsia_API_level__=29 $(FLAGS) -mno-outline-atomics syscall-stub/dispatch.c boot-tests/smoke.c tee-sim/test.c tee-sim/client.c tee-sim/agent.c boot-tests/neon.S $(ASM) $(PORT_LIBS) -Wl,--gc-sections,--exclude-libs=liblinux-arch.a -nodefaultlibs -o out/fl-test -lc -lzircon
export IMAGE ?= $(HOME)/Library/Huawei/Sdk/system-image/HarmonyOS-7.0.0/tablet_arm
.PHONY: boot commercial
boot: fuchsia
	python3 boot-tests/boot.py fl-test
.PHONY: extension image boot-image live-image
extension: out/fl-init out/fl-live out/fl-long
image: | out
	python3 commercial-loader/ramdisk.py "$(IMAGE)"
.PHONY: acceptance verify-image disk-test core-image
verify-image:
	python3 commercial-loader/system.py "$(IMAGE)"
acceptance: commercial
disk-test:
	$(FCLANG) -U__Fuchsia_API_level__ -D__Fuchsia_API_level__=29 -O2 -Wall -Werror -Idisplay display/ramfb.c virtio-block/{device,pager,test}.c -nodefaultlibs -o out/fl-test -lc -lzircon
	python3 boot-tests/boot.py fl-test --disks
core-image: verify-image
	python3 boot-tests/boot.py fl-init --core
	python3 boot-tests/reject.py out/fl-init.log --core
	$(MAKE) verify-image
commercial: extension image
	$(MAKE) boot-image
run: extension image
	$(MAKE) live-image
boot-image: verify-image
	python3 boot-tests/boot.py fl-init
	python3 boot-tests/reject.py out/fl-init.log
	$(MAKE) verify-image
live-image: verify-image
	python3 boot-tests/boot.py fl-init --run

RUNTIME = liblinux/arch/liblinux/include/liblinux/fl_seccomp.h keymgr/device.h ashmem/ashmem.c ashmem/ashmem.h zircon-pal/vfs.c zircon-pal/include/liblinux/vfs.h display/console.c display/ramfb.h display/pacing.h display/refresh.h display/fbdev.h display/panel.h display/dkmd.h display/cursor.h display/iova.h display/dkmd-cursor.inc lcdkit-api/display_engine_kernel.h $(wildcard fuchsia-extension/*.[chS] fuchsia-extension/*.inc ipc/*.[ch] ipc/*.inc access-token/*.[ch] binder/*.inc binder/el5-trace.h binder/device.* selinuxfs/*.[ch] syscall-stub/*.[cS] hm-abi/*.h)
# The runner extracts only the unchanged lib/bsearch.o from this archive.
out/full/kernel-objects.tar.gz:
	@test -s $@ || sh check-full.sh
out/linux-bsearch.o: out/full/kernel-objects.tar.gz Makefile
	@set -eu; obj=$$(mktemp out/kernel-bsearch.XXXXXX); \
	trap 'rm -f "$$obj" "$$obj.out"' EXIT; \
	tar xOzf $< lib/bsearch.o >"$$obj"; \
	$(LLVM)/llvm-objcopy --redefine-sym bsearch=fl_linux_bsearch "$$obj" "$$obj.out"; \
	mv "$$obj.out" $@
# Explicit source/object inputs keep standalone boards independent of the kernel PAL.
BOARD_DRIVER_INPUTS ?=
BOARD_LAUNCH_INPUTS ?=
RUNTIME += fuchsia-extension/foundation-wait.inc fuchsia-extension/arm64-hwcap.h fuchsia-extension/input-tree.h fuchsia-extension/input-sysfs.h fuchsia-extension/input-sysfs.inc ipc/input.h ipc/input.inc ipc/gadget.inc ipc/virgl.h ipc/usb-functionfs.inc $(wildcard fuchsia-extension/extra-dev* fuchsia-extension/power-* fuchsia-extension/functionfs*)
RUNTIME += ipc/hdf-kevent.inc ipc/hdf-kevent.h
RUNTIME += $(addprefix fuchsia-extension/,device-limits.h device-attrs.inc dma-heaps.h panel-sysfs.h panel-sysfs.inc socket-xattr.inc prelink-fork.h debug-shared.inc)
RUNTIME += $(addprefix fuchsia-extension/,bbox-stack.inc signal-queue.inc membarrier.inc openat2.inc foundation-watch.inc)
RUNTIME += $(addprefix fuchsia-extension/,lmk.inc exception-channel.inc lmk-policy.h oom-process.inc) zircon-pal/platform.c
BUILD_RUNNER = $(FCLANG) -idirafter liblinux/arch/liblinux/include -U__Fuchsia_API_level__ -D__Fuchsia_API_level__=0xFFFFFFFF $(FLAGS) syscall-stub/dispatch.c $(ASM) syscall-stub/restricted.S $(RUNNER_ENTRY) -Idma-buf -Iashmem -mno-outline-atomics ashmem/ashmem.c zircon-pal/vfs.c fuchsia-extension/memory.c -Iipc ipc/hub.c -Ibinder binder/device.c -Iaccess-token access-token/native.c -Ifuchsia-extension -Iselinuxfs -isystem libsepol/include selinuxfs/policy.c fuchsia-extension/files.c fuchsia-extension/pty-core.c $(RUNNER_FS) out/linux-bsearch.o -mno-outline-atomics -DFL_CHILD -Idisplay display/console.c fuchsia-extension/launcher.c fuchsia-extension/child.S $(PORT_LIBS) out/libsepol.a -Wl,--gc-sections,--exclude-libs=liblinux-arch.a,-Map=$@.map -nodefaultlibs -o $@ -lc -lzircon
out/runner out/runner-tee out/runner-core: fuchsia-extension/workspace-cache.inc fuchsia-extension/rename.inc ipc/workspace.inc
out/runner out/runner-tee out/runner-core: fuchsia-extension/rom-copy.inc fuchsia-extension/bootfs-io.inc fuchsia-extension/package-io.inc fuchsia-extension/process-signals.inc
out/runner out/runner-tee out/runner-core: $(BOARD_DRIVER_INPUTS)
out/runner out/runner-tee out/runner-core: RUNNER_ENTRY = -DFL_BOARD_DEVICES fuchsia-extension/init.c $(BOARD_DRIVER_INPUTS)
out/runner out/runner-tee out/runner-core: RUNNER_FS = fuchsia-extension/bootfs.c
out/runtime/lib/ld.so.1: out/fuchsia.zbi
	mkdir -p out/runtime
	$(SDK)/tools/x64/zbi -x -D out/runtime out/fuchsia.zbi -- lib/ld.so.1
out/runner-tee out/runner-core: RUNNER_ENTRY += -DFL_TEE_SIM tee-sim/client.c tee-sim/agent.c
out/runner-core out/fl-dma-server out/fl-dma-ipc: nve-driver/oeminfo.h nve-driver/nve.c nve-driver/nve.h
out/runner out/runner-tee out/runner-core: fuchsia-extension/transfer-file.inc fuchsia-extension/bbox.inc fuchsia-extension/bbox-state.h fuchsia-extension/appspawn-files.h fuchsia-extension/workspace-index.inc
out/runner out/runner-tee out/runner-core: fuchsia-extension/bpf-core.c fuchsia-extension/bpf-core.h fuchsia-extension/bpf-glue.inc fuchsia-extension/rom-image.h fuchsia-extension/fs28-zip.h fuchsia-extension/fs28-hapresources.inc fuchsia-extension/fs28-haplib.inc fuchsia-extension/fs28-shm.h fuchsia-extension/fs28-shm.inc fuchsia-extension/fs28-fifo-core.h fuchsia-extension/fs28-fifo.inc fuchsia-extension/ipc28-sock-opts.inc fuchsia-extension/ipc28-xattr.inc fuchsia-extension/f31-devnode.inc fuchsia-extension/transfer-file.inc fuchsia-extension/linux-files.inc fuchsia-extension/pk32-bio.inc fuchsia-extension/pk32-ifioctl.inc fuchsia-extension/fb32-futex.inc
out/runner-core: binder/el5-existing.inc binder/el5-trace.inc ipc/el5-inspect.inc ipc/directory-inspect.inc fuchsia-extension/el5.inc
out/runner out/runner-tee out/runner-core: display/vdi-release.h display/present-fence.h display/smq-scanout.h display/linear-scanout.h fuchsia-extension/vma-name.inc binder/display-smq.inc
out/fl-integrated-tee-install: fuchsia-extension/volume-appkey.inc fuchsia-extension/volume.h fuchsia-extension/volume-fscrypt.inc
out/runner-core: fuchsia-extension/foundation-watch.inc binder/install-window.inc $(wildcard access-token/spm*.h ipc/spm.inc) ipc/bundle-reader.inc fuchsia-extension/fork-parameters.h fuchsia-extension/memory-abi.h ipc/bundle-index.inc ipc/bundle-birth.h ipc/bundles.inc fuchsia-extension/hmfs-ioctl.inc fuchsia-extension/bundle-files.inc fuchsia-extension/install-compare.inc fuchsia-extension/install-inode.inc fuchsia-extension/volume-rpc.c fuchsia-extension/volume-rpc.h ipc/pin.inc ipc/volume.inc ipc/inet.h fuchsia-extension/inet-client.inc out/volume-layout.h fuchsia-extension/fscrypt-wire.h
out/runner-core: $(wildcard ipc/fanotify*.inc ipc/fanotify.h fuchsia-extension/fanotify*.inc fuchsia-extension/fanotify*.h) fuchsia-extension/socperf29.h fuchsia-extension/vdev-extra.inc fuchsia-extension/vx-tables.h fuchsia-extension/cgroup-extra.inc
out/runner-core: fuchsia-extension/boot-dirs.inc ipc/storage-mount-path.h ipc/directories.inc ipc/directory-lookup.inc ipc/wsfile-registry.inc ipc/hub.h fuchsia-extension/memory.c
out/runner-core: fuchsia-extension/datagram.inc fuchsia-extension/hilog-services.inc fuchsia-extension/hilog-bridge.inc fuchsia-extension/klog-quota.inc ipc/qos-route.inc ipc/qos-route.h fuchsia-extension/qos-remote.inc
# Only the embedded private volume has a single directory xattr writer.
EXCLUSIVE_DIRECTORY_LABELS ?= $(if $(strip $(BOARD_DRIVER_INPUTS) $(BOARD_LAUNCH_INPUTS)),0,1)
.PHONY: force-directory-profile
out/directory-profile.h: force-directory-profile | out
	@set -eu; header=$$(mktemp $@.XXXXXX); trap 'rm -f "$$header"' EXIT; \
	printf '%s\n' '$(if $(filter 1,$(EXCLUSIVE_DIRECTORY_LABELS)),#define FL_EXCLUSIVE_DIRECTORY_LABELS 1,#undef FL_EXCLUSIVE_DIRECTORY_LABELS)' >"$$header"; \
	cmp -s "$$header" $@ || mv "$$header" $@
out/runner out/runner-tee out/runner-core: fuchsia-extension/fork.inc fuchsia-extension/fork-file.inc fuchsia-extension/fork-template.inc fuchsia-extension/ro-seal.inc fuchsia-extension/fbdev.inc display/hiace.h display/hiace.inc display/linear-scanout.h
out/runner-core: ipc/bundle-writeback.inc fuchsia-extension/guest-root.inc fuchsia-extension/bind-mounts.inc
out/runner-core: display/dpu-resource.inc display/cmdlist.inc fuchsia-extension/param-ws-guard.inc out/directory-profile.h
out/runner-core: ipc/directory-transaction.inc ipc/directory-index.inc ipc/directory-inspect.inc
# Both sides of the shared framebuffer ABI must be rebuilt together.
abi-commercial-test abi-commercial-tee-test: QEMU_MODE ?= 2560x1440
.PHONY: force-integrated-display
out/integrated-display.h: force-integrated-display | out
	@case "$(or $(QEMU_MODE),1024x600)" in 2560x1440) wide=1;; 1024x600) wide=0;; *) echo "Unsupported QEMU_MODE"; exit 1;; esac; \
	printf '#define FL_GUIDE_DISPLAY %s\n' "$$wide" > $@.tmp; \
	if cmp -s $@.tmp $@; then rm -f $@.tmp; else mv $@.tmp $@; fi
out/runner-core out/runner-iz: binder/settings-trace.inc
WORKSPACE_ACL_INPUTS = ipc/workspace-acl.inc ipc/workspace-acl.h fuchsia-extension/posix-acl.h
out/runner-core out/runner out/runner-tee out/zircon-pal.a out/fl-integrated-iz-install: $(WORKSPACE_ACL_INPUTS)
out/runner-core out/runner out/runner-tee: $(addprefix fuchsia-extension/,inherit-group.inc workspace-restart.inc xattr-list.inc acl-store.inc acl-xattr.inc access-dac.inc events.inc openat2.inc)
out/runner-core: out/integrated-display.h display/ramfb.h
out/runner-core: fuchsia-extension/trace-port.c fuchsia-extension/trace-port.h fuchsia-extension/hilog-launch.inc
out/runner-core: RUNNER_ENTRY += -DFL_TRACE_PORT_ENABLED -Wl,--wrap=zx_debug_write fuchsia-extension/trace-port.c -include out/integrated-display.h -include out/directory-profile.h -DFL_QOS_ROUTING -include out/volume-layout.h -DFL_NVE nve-driver/nve.c -DFL_CORE_IMAGES fuchsia-extension/volume-rpc.c
out/runner-tee out/runner-core: tee-sim/client.h tee-sim/agent.h tee-sim/client.c tee-sim/agent.c tee-sim/fbex.h tee-sim/fbex_keyring.h tee-sim/pin_ta.h tee-sim/iam_ta.h tee-sim/service_ta.h tee-sim/service-client.inc tee-sim/service-ta.inc zircon-pal/include/liblinux/account_snapshot.h $(HUKS_SRC)
out/runner out/runner-tee out/runner-core out/fl-dma-vfs out/fl-dma-ipc out/fl-dma-server: out/runtime/lib/ld.so.1 out/linux-bsearch.o $(RUNTIME) $(PORT_LIBS) out/libsepol.a Makefile
	$(BUILD_RUNNER)
out/fl-init: MODE = -DFL_OBSERVE=45
out/fl-long: MODE = -DFL_OBSERVE=90
out/fl-observe: MODE = -DFL_OBSERVE=180
out/fl-init out/fl-live out/fl-long out/fl-observe: out/runner $(wildcard virtio-block/*.[ch] display/*.[ch])
	$(FCLANG) -U__Fuchsia_API_level__ -D__Fuchsia_API_level__=29 $(FLAGS) $(MODE) -Ivirtio-block -Idisplay display/ramfb.c virtio-block/device.c virtio-block/pager.c fuchsia-extension/launcher.c fuchsia-extension/child.S -nodefaultlibs -o $@ -lc -lzircon

SEPOL_SRC = $(wildcard libsepol/src/*.c)
SEPOL_OBJ = $(patsubst libsepol/src/%.c,out/sepol/%.o,$(SEPOL_SRC))
out/sepol/%.o: libsepol/src/%.c libsepol/include/sepol/policydb/avtab.h libsepol/src/avtab-runtime.inc
	@mkdir -p out/sepol
	$(FCLANG) -std=gnu11 -O2 -mno-outline-atomics -ffunction-sections -fdata-sections -D_GNU_SOURCE -Ilibsepol/include -Ilibsepol/src -c $< -o $@
out/libsepol.a: $(SEPOL_OBJ)
	$(LLVM)/llvm-ar rcs $@ $^

.PHONY: display-test display-image
display-test:
	$(FCLANG) -U__Fuchsia_API_level__ -D__Fuchsia_API_level__=29 -O2 -Wall -Werror -Ivirtio-block -Idisplay display/{ramfb,test}.c virtio-block/device.c -nodefaultlibs -o out/fl-test -lc -lzircon
	python3 boot-tests/boot.py fl-test --disks --scanout
display-image: verify-image
	python3 boot-tests/boot.py fl-init --run --display

.PHONY: display-check
display-check: verify-image
	python3 boot-tests/boot.py fl-init --capture --core
	python3 boot-tests/display.py out/fl-init.log
	python3 boot-tests/reject.py out/fl-init.log --core --display
	$(MAKE) verify-image

.PHONY: long-image
long-image: verify-image
	python3 boot-tests/boot.py fl-init --long
.PHONY: report
report:
	python3 boot-tests/report.py out/fl-init.log "$(IMAGE)"

OTA ?= $(HOME)/Downloads/update_full_base.zip
OTA_IMAGES ?= out/redownload/images
export OTA_RUN ?= out/redownload/run
.PHONY: ota-extract ota-index ota-display
ota-extract:
	python3 update-loader/extract.py "$(OTA)" $(OTA_IMAGES)
ota-index:
	python3 update-loader/pages.py "$(OTA)" $(OTA_IMAGES) $(OTA_RUN)
	python3 update-loader/check.py $(OTA_IMAGES) $(OTA_RUN)
ota-display:
	python3 update-loader/check.py $(OTA_IMAGES) $(OTA_RUN)
	python3 boot-tests/boot.py fl-init --ota --capture

.PHONY: board board-test
BOARD_FLAGS = -U__Fuchsia_API_level__ -D__Fuchsia_API_level__=29 $(FLAGS) -Ivirtio-block -Idisplay
board: out/fl-board
out/fl-board: $(BOARD_LAUNCH_INPUTS) out/runner board-backend/physical.c board-backend/scanout.c board-backend/mode.h fuchsia-extension/launcher.c fuchsia-extension/child.S virtio-block/pager.c virtio-block/device.h display/ramfb.h display/pacing.h display/refresh.h
	$(FCLANG) $(BOARD_FLAGS) $(BOARD_LAUNCH_INPUTS) board-backend/{physical,scanout}.c virtio-block/pager.c fuchsia-extension/launcher.c fuchsia-extension/child.S -nodefaultlibs -o $@ -lc -lzircon
board-test: board
	$(FCLANG) $(BOARD_FLAGS) board-backend/{physical,scanout,test}.c -nodefaultlibs -o out/fl-test -lc -lzircon
	python3 boot-tests/boot.py fl-test

.PHONY: port-audit
port-audit: out/runner
	python3 zircon-pal/audit.py $(LLVM)/llvm-nm

.PHONY: ashmem-test
ashmem-test: port
	$(FCLANG) $(FLAGS) -mno-outline-atomics ashmem/{ashmem,test}.c $(PORT_LIBS) -Wl,--gc-sections,--exclude-libs=liblinux-arch.a -nodefaultlibs -o out/fl-test -lc -lzircon
	python3 boot-tests/boot.py fl-test

.PHONY: board-display-test
board-display-test:
	$(FCLANG) $(BOARD_FLAGS) -DFL_BOARD_SCANOUT -Iboard-backend board-backend/scanout.c display/{ramfb,test}.c virtio-block/device.c -nodefaultlibs -o out/fl-test -lc -lzircon
	python3 boot-tests/boot.py fl-test --disks --scanout

.PHONY: ota-drivers
ota-drivers:
	python3 update-loader/drivers.py $(OTA_RUN) $(LLVM)

.PHONY: module-audit
module-audit: out/runner
	python3 zircon-pal/module-audit.py $(LLVM) "$(MODULE)" out

.PHONY: ota-disk-test
ota-disk-test:
	$(FCLANG) $(BOARD_FLAGS) display/ramfb.c virtio-block/{device,pager,large-test}.c -nodefaultlibs -o out/fl-test -lc -lzircon
	python3 boot-tests/boot.py fl-test --ota --disks
	python3 update-loader/check-pager.py "$(OTA_IMAGES)" "$(OTA_RUN)"


.PHONY: ota-observe
ota-observe: out/fl-observe
	python3 update-loader/check.py "$(OTA_IMAGES)" "$(OTA_RUN)"
	python3 boot-tests/boot.py fl-init --ota --capture --observe

.PHONY: devhost-audit
devhost-audit: out/zircon-pal.a
	python3 zircon-pal/devhost-audit.py $(LLVM)

.PHONY: full-audit
full-audit: devhost-audit out/libdh-lnxbase.so.1
	python3 zircon-pal/full-audit.py $(LLVM)

.PHONY: liblinux-image
liblinux-image: out/full/liblinux.so
	python3 -B zircon-pal/test-layout.py out/full/vmlinux
	$(LLVM)/llvm-readelf -lW -d $< >out/full/segments.txt
	$(LLVM)/llvm-nm --dynamic --undefined-only $< >out/full/dynamic.imports
	grep -Fq 'Shared library: [libdh-lnxbase.so.1]' out/full/segments.txt
	! grep -E ' (ufshcd_complete_time|__trace(iter|point)_(hck_vh_usb_audio_.*|tracing_mark_write))$$' out/full/dynamic.imports
out/full/vmlinux: zircon-pal/timer-wheel.sh check-full.sh zircon-pal/full.sh zircon-pal/core-build.sh zircon-pal/worker-bind.sh zircon-pal/core-vfs.h zircon-pal/layout.sh zircon-pal/usb_audio_hooks.c zircon-pal/dmabuf_hooks.c zircon-pal/portable.awk zircon-pal/kbuild.sh zircon-pal/context-kbuild.sh zircon-pal/zircon_ctx.c zircon-pal/uaccess-kbuild.h zircon-pal/vfs-kbuild.h liblinux/arch/liblinux/mm/init.c liblinux/arch/liblinux/mm/memory.c
	sh check-full.sh
out/full/liblinux.so: out/full/vmlinux zircon-pal/package.py
	python3 zircon-pal/package.py $< $@

out/pci-conflict.so: boot-tests/pci-conflict.c boot-tests/kmap-conflict.c
out/libdh-lnxbase.so.1 out/pci-conflict.so: zircon-pal/vfs.c hm-abi/fl_abi.h hm-abi/lscno_def.h $(PAL) $(TRACE_HEADERS) tee-sim/tee.h tee-sim/pin_ta.h tee-sim/iam_ta.h tee-sim/service_ta.h tee-sim/service-client.inc tee-sim/service-ta.inc zircon-pal/include/liblinux/account_snapshot.h $(wildcard tee-sim/vendor/*.h) devhost-api/include/devhost/memory.h devhost-api/include/devhost/backend.h dma-buf/dma.h $(wildcard zircon-pal/include/liblinux/*.h) $(ARCHIVE) Makefile $(HUKS_SRC)
	$(FCLANG) $(FLAGS) $(HUKS_FLAGS) -Iarkts-unwind/include -shared -fPIC -mno-outline-atomics -DFL_DYNAMIC_VFS zircon-pal/vfs.c $(if $(filter out/pci-conflict.so,$@),$(subst zircon-pal/ram.c,boot-tests/kmap-conflict.c,$(subst zircon-pal/iomem.c,boot-tests/pci-conflict.c,$(PAL))),$(PAL)) $(ARCHIVE) $(BSSL) -Wl,--exclude-libs=libcrypto.a,-soname,libdh-lnxbase.so.1,-z,defs,-z,now,--gc-sections,--exclude-libs=liblinux-arch.a -nodefaultlibs -o $@ -lc -lzircon
out/fl-ldk: out/libdh-lnxbase.so.1 tee-sim/client.h tee-sim/agent.h boot-tests/smoke.c tee-sim/test.c tee-sim/client.c tee-sim/agent.c boot-tests/neon.S syscall-stub/dispatch.c $(ASM) $(ARCHIVE)
	$(FCLANG) -U__Fuchsia_API_level__ -D__Fuchsia_API_level__=29 $(FLAGS) -mno-outline-atomics -DFL_TEST_DYNAMIC_VFS syscall-stub/dispatch.c boot-tests/smoke.c tee-sim/test.c tee-sim/client.c tee-sim/agent.c boot-tests/neon.S $(ASM) $(ARCHIVE) out/libdh-lnxbase.so.1 -Wl,--gc-sections,--exclude-libs=liblinux-arch.a -nodefaultlibs -o $@ -lc -lzircon
.PHONY: ldk-test
ldk-test: out/fl-ldk
	$(LLVM)/llvm-readelf -d $< | grep -Fq 'Shared library: [libdh-lnxbase.so.1]'
	python3 boot-tests/boot.py fl-ldk

.PHONY: core-load
out/liblinux.so: out/full/liblinux.so
	$(LLVM)/llvm-strip --strip-debug -o $@ $<
	python3 -B zircon-pal/test-layout.py $@
out/qemu-guest.dtb: zircon-pal/qemu-guest.dts | out
	dtc -I dts -O dtb -o $@.tmp $<
	test "$$(fdtget -t x $@.tmp /memory@f8000000 reg)" = "0 f8000000 0 28000000"
	test "$$(fdtget $@.tmp /dma-heaps compatible)" = "mm,dmabuf_heap"
	test "$$(fdtget $@.tmp /dma-heaps/system_heap/system heap-name)" = "system_heap"
	test "$$(fdtget -t u $@.tmp /dma-heaps/system_heap/system heap-align)" = "4096"
	mv $@.tmp $@
out/fl-core: fuchsia-extension/core.h fuchsia-extension/core.c boot-tests/core-load.c boot-tests/qemu-fdt.S out/libdh-lnxbase.so.1 out/qemu-guest.dtb
	$(FCLANG) -U__Fuchsia_API_level__ -D__Fuchsia_API_level__=29 $(FLAGS) $(filter-out %.dtb %.h,$^) -nodefaultlibs -o $@ -lc -ldl -lzircon
core-load: out/fl-core out/liblinux.so
	python3 boot-tests/boot.py fl-core

.PHONY: dma-test
out/fl-dma: dma-buf/test.c out/libdh-lnxbase.so.1 dma-buf/metadata-test.inc
	$(FCLANG) -U__Fuchsia_API_level__ -D__Fuchsia_API_level__=29 $(FLAGS) $(filter %.c %.1,$^) -nodefaultlibs -o $@ -lc -lzircon
dma-test: out/fl-dma
	python3 boot-tests/boot.py fl-dma

# userboot has the stable vDSO. Discard the unused restricted-mode entry points.
out/fl-dma-vfs: RUNNER_ENTRY = -DFL_TEST_INODE_LIMIT=17408 -ffunction-sections -fdata-sections boot-tests/dma-vfs.c
out/fl-dma-vfs: boot-tests/dma-vfs.c $(wildcard boot-tests/*-test.inc) boot-tests/appspawn.inc boot-tests/package-map.inc boot-tests/mm-private.inc boot-tests/pselect.inc
.PHONY: dma-vfs-test
dma-vfs-test: out/fl-dma-vfs
	python3 boot-tests/boot.py fl-dma-vfs

.PHONY: runtime-policy-test
runtime-policy-test: out/dma-policy
	$(CC) -std=gnu11 -O2 -D_GNU_SOURCE= -Ilibsepol/include -Ilibsepol/src selinuxfs/runtime-avtab-test.c $(SEPOL_SRC) -o out/test-runtime-avtab
	out/test-runtime-avtab out/dma-policy
	python3 -B selinuxfs/appspawn-policy-test.py out/dma-policy

out/dma-policy: $(OTA_IMAGES)/vendor.img Makefile
	dump.erofs --cat --path=/etc/selinux/prebuild_sepolicy/policy.31 "$<" >$@.tmp && mv $@.tmp $@
out/fl-dma-server: RUNNER_ENTRY = -DFL_NVE nve-driver/nve.c -DDMA_SERVER -ffunction-sections -fdata-sections boot-tests/dma-ipc.c boot-tests/dma-ipc.S
out/fl-dma-ipc: RUNNER_ENTRY = -DFL_NVE nve-driver/nve.c -ffunction-sections -fdata-sections boot-tests/dma-ipc.c boot-tests/dma-ipc.S
out/fl-dma-ipc out/fl-dma-server: RUNNER_ENTRY += -DFL_TEE_SIM tee-sim/client.c tee-sim/agent.c
out/fl-dma-ipc out/fl-dma-server: tee-sim/client.h tee-sim/agent.h tee-sim/client.c tee-sim/agent.c tee-sim/fbex.h tee-sim/fbex_keyring.h tee-sim/pin_ta.h tee-sim/iam_ta.h tee-sim/service_ta.h tee-sim/service-client.inc tee-sim/service-ta.inc zircon-pal/include/liblinux/account_snapshot.h $(HUKS_SRC)
out/fl-dma-ipc: out/fl-dma-server boot-tests/spawn-pipe-test.inc boot-tests/pids-probe.inc
out/fl-dma-ipc out/fl-dma-server: boot-tests/workspace-ipc-test.inc boot-tests/installer-remote-test.inc boot-tests/dma-ipc.c boot-tests/dma-ipc.S boot-tests/actv-fpu-test.inc boot-tests/membarrier.inc out/dma-policy boot-tests/eventfd-fork-test.inc boot-tests/jit-publish-test.inc boot-tests/jit-address-test.inc
.PHONY: dma-ipc-test
dma-ipc-test: out/fl-dma-ipc
	python3 boot-tests/boot.py fl-dma-ipc

.PHONY: venus-driver venus-observe vulkan-apps vulkan-host
VENUS_ICD = out/venus/src/virtio/vulkan/libvulkan_virtio.so
MOLTENVK ?= /Applications/DevEco-Studio.app/Contents/tools/emulator/vulkan
venus-driver:
	OH="$(OH)" gpu-driver/build.sh
	$(LLVM)/llvm-readelf -d $(VENUS_ICD) | grep NEEDED
	$(LLVM)/llvm-nm -D --defined-only $(VENUS_ICD) | grep vk_icdGetInstanceProcAddr
	$(LLVM)/aarch64-unknown-linux-ohos-clang gpu-driver/probe.c -lvulkan -o out/ohos-vk
venus-observe: out/fl-observe
	python3 gpu-driver/overlay.py "$(OTA_RUN)" out/venus-run "$(VENUS_ICD)"
	python3 update-loader/check.py "$(OTA_IMAGES)" out/venus-run
	OTA_RUN=out/venus-run python3 boot-tests/boot.py fl-init --ota --capture --observe --gpu-probe
vulkan-apps:
	LLVM_NM="$(LLVM)/llvm-nm" LLVM_READELF="$(LLVM)/llvm-readelf" python3 update-loader/vulkan_apps.py "$(OTA_RUN)"
vulkan-host: | out
	$(CC) -Imesa3d/include gpu-driver/probe.c "$(MOLTENVK)/libMoltenVK.dylib" -Wl,-rpath,"$(MOLTENVK)" -o out/host-vk
	out/host-vk

.PHONY: xengine-test
xengine-test: | out
	OH="$(OH)" xengine-compat/build.sh
	$(FCLANG) $(FLAGS) xengine-compat/test.c out/xengine/test.o out/xengine/libxengine.so -nodefaultlibs -lc -lzircon -o out/fl-xeg
	python3 boot-tests/boot.py fl-xeg

.PHONY: generic-profile generic-observe
generic-profile: xengine-test
	LLVM_NM="$(LLVM)/llvm-nm" python3 xengine-compat/profile.py "$(OTA_RUN)" out/generic-run "$(VENUS_ICD)" out/xengine/libxengine.so
	python3 update-loader/check.py "$(OTA_IMAGES)" out/generic-run
	python3 gpu-driver/check_index.py "$(OTA_RUN)" out/generic-run system
generic-observe: generic-profile out/fl-observe
	OTA_RUN=out/generic-run python3 boot-tests/boot.py fl-init --ota --capture --observe --gpu-probe

.PHONY: anco-drivers anco-profile
anco-drivers:
	anco-driver/build.sh arm
	anco-driver/build.sh arm64
anco-profile:
	LLVM_READELF="$(LLVM)/llvm-readelf" python3 anco-driver/profile.py "$(OTA_RUN)" out/anco-run out/anco-arm/sdk/lib/libvulkan_virtio.so out/anco-arm64/sdk/lib/libvulkan_virtio.so
	python3 update-loader/check.py "$(OTA_IMAGES)" out/anco-run
	python3 gpu-driver/check_index.py "$(OTA_RUN)" out/anco-run anco

.PHONY: combined-profile combined-observe
combined-profile: generic-profile
	LLVM_READELF="$(LLVM)/llvm-readelf" python3 anco-driver/profile.py out/generic-run out/combined-run out/anco-arm/sdk/lib/libvulkan_virtio.so out/anco-arm64/sdk/lib/libvulkan_virtio.so
	python3 update-loader/check.py "$(OTA_IMAGES)" out/combined-run
	python3 gpu-driver/check_index.py "$(OTA_RUN)" out/combined-run combined
combined-observe: combined-profile out/fl-observe
	OTA_RUN=out/combined-run python3 boot-tests/boot.py fl-init --ota --capture --observe --gpu-probe

# kbuild.sh copies these files into the vendor tree. Repackaging an old
# vmlinux cannot add PCI/KMAP collision recovery to the linked kernel.
CORE_MM_SOURCES := liblinux/arch/liblinux/mm/init.c liblinux/arch/liblinux/mm/memory.c
# Block implicit host linking of an in-progress ARM64 vmlinux.o. Order an
# explicit rebuild before packaging, even with parallel make. Rebuild only
# stale unsigned cores automatically. Signed variants require their own
# explicit build so a probe never replaces a selected signing kernel.
define core_layout
ifneq ($(filter $(2)-build,$(MAKECMDGOALS)),)
out/$(1)-core/vmlinux: $(2)-build
	@test -s "$$@"
else
out/$(1)-core/vmlinux: $(CORE_MM_SOURCES)
	@test -s "$$@" || { echo "Missing completed $(1) kernel. Run make $(2)-build or wait for it to finish." >&2; exit 1; }
ifneq ($(filter %sign,$(1)),)
	@echo "Stale $(1) kernel. Layout sources changed ($$?). Run make $(2)-build." >&2
	@exit 1
else
	sh check-portable.sh "" $(if $(filter portable,$(1)),core,$(1))
endif
endif
endef
$(foreach variant,portable virt net verity sign policy-sign,$(eval $(call core_layout,$(variant),$(variant))))
$(eval $(call core_layout,next-sign,candidate-sign))
$(eval $(call core_layout,el5-sign,el5-sign))
.PHONY: el5-sign-build fscrypt-probe el5-volume-probe
el5-volume-probe: out/fl-ext4-probe out/el5-sign-core/guest.so
	python3 -B boot-tests/boot.py fl-core --el5-sign-core --ext4-probe
el5-sign-build:
	FL_SIGN_BUILD=el5 sh code-sign-port/full.sh
.PHONY: fscrypt-restart
fscrypt-restart: out/el5-sign-core/guest.so out/fl-fscrypt-restart out/tee-volume-server out/tee-store-server
	python3 -B boot-tests/fscrypt_restart.py "$(MKE2FS)"
.PHONY: el5-replay
el5-replay:
	python3 -B binder/el5-replay.py "$(if $(filter file,$(origin ABI_IMAGE_DIR)),out/r53-graphics-run,$(ABI_IMAGE_DIR))"

fscrypt-probe: out/fl-fscrypt-probe out/el5-sign-core/guest.so
	python3 -B boot-tests/boot.py fl-core --el5-sign-core --fscrypt-probe

.PHONY: portable-build portable-devhost portable-audit portable-load
portable-build:
	sh check-portable.sh
out/portable-core/liblinux.so: out/portable-core/vmlinux zircon-pal/package.py
	python3 -B zircon-pal/test-layout.py $<
	python3 zircon-pal/package.py $< $@
out/portable-core/guest.so: out/portable-core/liblinux.so
	$(LLVM)/llvm-strip --strip-debug -o $@ $<
	python3 -B zircon-pal/test-layout.py $@
portable-devhost:
	sh check-portable.sh "" devhost
portable-audit: out/portable-devhost/devhost.o out/zircon-pal.a out/libdh-lnxbase.so.1 out/portable-core/liblinux.so
	python3 zircon-pal/devhost-audit.py $(LLVM) out/portable-devhost
	python3 zircon-pal/full-audit.py $(LLVM) out/portable-core out/portable-devhost
portable-load: out/fl-core out/portable-core/guest.so
	python3 boot-tests/boot.py fl-core --portable

define virt_variant
.PHONY: $(1)-build $(1)-devhost $(1)-audit $(1)-load
$(1)-build:
	sh check-portable.sh "" $(1)
out/$(1)-core/liblinux.so: out/$(1)-core/vmlinux zircon-pal/package.py zircon-pal/check-virt.py
	python3 zircon-pal/check-virt.py out/$(1)-core
	python3 -B zircon-pal/test-layout.py $$<
	python3 zircon-pal/package.py $$< $$@
out/$(1)-core/guest.so: out/$(1)-core/liblinux.so
	$$(LLVM)/llvm-strip --strip-debug -o $$@ $$<
	python3 -B zircon-pal/test-layout.py $$@
$(1)-devhost:
	sh check-portable.sh "" $(1)-devhost
$(1)-audit: out/$(1)-devhost/devhost.o out/zircon-pal.a out/libdh-lnxbase.so.1 out/$(1)-core/liblinux.so
	python3 zircon-pal/devhost-audit.py $$(LLVM) out/$(1)-devhost
	python3 zircon-pal/full-audit.py $$(LLVM) out/$(1)-core out/$(1)-devhost
$(1)-load: out/fl-core out/$(1)-core/guest.so
	python3 boot-tests/boot.py fl-core --$(1)-core
endef
$(foreach variant,virt net verity,$(eval $(call virt_variant,$(variant))))
.PHONY: verity-keys
verity-keys: out/verity-core/liblinux.so
	python3 keymgr/audit.py --nm $(LLVM)/llvm-nm --core out/verity-core --require-linked
verity-audit verity-load: verity-keys

.PHONY: virtgpu-test virtgpu-observe virtgpu-gl-observe
VIRTGPU_FLAGS = -mno-outline-atomics -U__Fuchsia_API_level__ -D__Fuchsia_API_level__=29 -DFL_VIRTGPU -Ivirtio-block -Idisplay
out/fl-virtgpu-test: gpu-driver/virtgpu.c display/test.c virtio-block/device.c $(wildcard display/*.h virtio-block/*.h) Makefile | out
	$(FCLANG) $(VIRTGPU_FLAGS) -O2 -Wall -Werror gpu-driver/virtgpu.c display/test.c virtio-block/device.c -nodefaultlibs -o $@ -lc -lzircon
virtgpu-test: out/fl-virtgpu-test
	python3 boot-tests/boot.py fl-test --disks --scanout --virtgpu
out/fl-virtgpu out/fl-desktop out/fl-firstboot: out/runner-tee gpu-driver/virtgpu.c $(wildcard virtio-block/*.[ch] display/*.h) Makefile
	$(FCLANG) $(VIRTGPU_FLAGS) $(FLAGS) -DFL_OBSERVE=$(if $(filter out/fl-firstboot,$@),600,$(if $(filter out/fl-desktop,$@),300,180)) gpu-driver/virtgpu.c virtio-block/device.c virtio-block/pager.c fuchsia-extension/launcher.c fuchsia-extension/child.S -nodefaultlibs -o $@ -lc -lzircon
virtgpu-observe virtgpu-gl-observe: out/fl-virtgpu combined-profile
	mkdir -p out/$(@:-observe=)-run
	ln -sf "$$PWD"/out/combined-run/pages*.img "$$PWD"/out/combined-run/harmony.ram out/$(@:-observe=)-run/
	cp out/combined-run/harmony.root out/$(@:-observe=)-run/harmony.root.tmp
	mv -f out/$(@:-observe=)-run/harmony.root.tmp out/$(@:-observe=)-run/harmony.root
	OTA_RUN=out/$(@:-observe=)-run python3 boot-tests/boot.py fl-init --ota --capture --observe --virtgpu $(if $(filter virtgpu-gl-observe,$@),--graphics-gl)

.PHONY: ota-keys
ota-keys: verity-keys
	python3 keymgr/client.py "$(OTA_RUN)" --providers --llvm "$(LLVM)" $(if $(KEY_LOG),--log "$(KEY_LOG)")

.PHONY: ram-test
ram-test: out/zircon-pal.a
	$(FCLANG) $(FLAGS) boot-tests/ram.c out/zircon-pal.a $(BSSL) -nodefaultlibs -o out/fl-test -lc -lzircon
	python3 boot-tests/boot.py fl-test

.PHONY: module-test
out/layout.so: boot-tests/module-layout.c boot-tests/module-layout.ld zircon-pal/package.py | out
	$(FCLANG) $(FLAGS) -DFL_LAYOUT_LIBRARY -shared -fPIC -nostdlib -Wl,-T,boot-tests/module-layout.ld,-z,max-page-size=4096 -o out/layout-raw.so $<
	python3 zircon-pal/package.py out/layout-raw.so $@
module-test: out/layout.so out/libdh-lnxbase.so.1
	$(FCLANG) $(FLAGS) boot-tests/module-layout.c out/libdh-lnxbase.so.1 -nodefaultlibs -o out/fl-module -lc -ldl -lzircon
	python3 boot-tests/boot.py fl-module

.PHONY: ota-key-startup
ota-key-startup: verity-keys
	python3 keymgr/client.py "$(OTA_RUN)" --llvm "$(LLVM)" --log "$(OTA_RUN)/fl-init.log" --require-startup

.PHONY: tee-test
tee-test: $(HOST_BSSL) | out
	$(CC) $(FLAGS) tee-sim/fbex_test.c -o out/fbex-test
	out/fbex-test
	$(CC) $(FLAGS) -DFL_CORE_IMAGES tee-sim/fbex_test.c -o out/fbex-store-test
	out/fbex-store-test
	$(CC) $(FLAGS) -DFL_CORE_IMAGES -DCONFIG_FBE_ACCESS_CONTROL tee-sim/fbex_test.c -o out/fbex-v1-test
	out/fbex-v1-test
	$(CC) $(FLAGS) -Itee-store -I$(TEE_OPENSSL)/include tee-sim/store_server_test.c tee-store/tee_store.c -L$(TEE_OPENSSL)/lib -lcrypto -pthread -o out/store-server-test
	out/store-server-test
	$(CC) $(FLAGS) -DFL_TEE_HOST -pthread tee-sim/{teek,simulator,test}.c $(HUKS_HOST) -o out/tee-test
	out/tee-test
	$(CC) $(FLAGS) -DFL_TEE_HOST -pthread tee-sim/{client,teek,simulator,test_pin_login}.c $(HUKS_HOST) -o out/test-pin-login
	out/test-pin-login
	$(CC) $(FLAGS) -DFL_TEE_HOST -pthread tee-sim/{client,teek,simulator,test_iam_ta}.c $(HUKS_HOST) -o out/test-iam-ta
	out/test-iam-ta
	$(CC) $(FLAGS) -DFL_TEE_HOST -DFL_TEE_GATE_TEST -pthread tee-sim/{client,teek,simulator,test_service_ta}.c $(HUKS_HOST) -o out/test-service-ta
	out/test-service-ta
	$(CC) $(FLAGS) -DFL_TEE_HOST -pthread tee-sim/{client,teek,simulator,agent,test_commercial_ta}.c $(HUKS_HOST) -o out/test-commercial-ta
	out/test-commercial-ta
	$(CC) $(FLAGS) fuchsia-extension/tee-store-transport-test.c -o out/test-tee-store-transport
	out/test-tee-store-transport
	$(CC) $(FLAGS) -DFL_CHILD tee-sim/{account_auth,account_sha256,account_ta,account_qemu,account_auth_test}.c -o out/test-account-auth
	out/test-account-auth
	$(CC) $(FLAGS) -DFL_TEE_HOST -DCONFIG_TA_GET_CA_USERID -pthread tee-sim/{client,teek,simulator,test_pin_login}.c $(HUKS_HOST) -o out/test-pin-login-uid
	out/test-pin-login-uid
	$(CC) $(FLAGS) -DFL_TEE_HOST -pthread tee-sim/{client,teek,simulator,test_pin_ta}.c $(HUKS_HOST) -o out/test-pin-ta
	out/test-pin-ta
	python3 -B tee-sim/test_boot.py
	sh tee-sim/test_dev_signer.sh

.PHONY: input-keys-test
input-keys-test: | out
	mkdir -p out/input-test/linux out/input-test/platform_include/basicplatform/linux
	touch out/input-test/linux/{init,input,slab}.h out/input-test/platform_include/basicplatform/linux/{keypad,keypad_pmic_event,powerkey_event}.h
	$(CC) $(FLAGS) -Wno-unused-parameter -Iout/input-test boot-tests/input-keys.c -o out/input-keys-test
	out/input-keys-test
test: input-keys-test

.PHONY: rtc-test
out/rtc-test/ready: zircon-pal/dma-ops.sh zircon-pal/sysctl-data.sh zircon-pal/ops-test.c out/verity-core/config check-rtc.sh zircon-pal/rtc-test.sh zircon-pal/zircon_rtc.c zircon-pal/context-kbuild.sh zircon-pal/virt-config.sh
	sh check-rtc.sh
	touch $@
out/fl-rtc: boot-tests/rtc.c out/rtc-test/ready out/zircon-pal.a
	$(FCLANG) $(BOARD_FLAGS) -Iout/rtc-test $< out/rtc-test/{zircon_rtc,lib}.o out/zircon-pal.a $(BSSL) -Wl,--gc-sections -nodefaultlibs -o $@ -lc -lzircon
rtc-test: out/fl-rtc
	python3 boot-tests/boot.py fl-rtc

.PHONY: ops-test
out/fl-ops: boot-tests/ops.c out/rtc-test/ready
	$(FCLANG) $(BOARD_FLAGS) $< out/rtc-test/{ops-test,zircon_dma_ops,zircon_sysctl}.o -Wl,--gc-sections -nodefaultlibs -o $@ -lc -lzircon
ops-test: out/fl-ops
	python3 boot-tests/boot.py fl-ops

.PHONY: ota-tee-check
ota-tee-check:
	python3 -B tee-sim/check_boot.py "$(OTA_RUN)/fl-init.log" --clock --rejections

.PHONY: dac-test
out/dac-trial/ready: out/verity-core/config zircon-pal/dac.sh zircon-pal/dac-groups.sh zircon-pal/dac-test.c zircon-pal/dac-trial.sh zircon-pal/context-kbuild.sh zircon-pal/virt-config.sh devhost/include/lnxbase/lnxbase.h
	sh check-portable.sh "" dac-trial
	touch $@
out/fl-dac: boot-tests/dac.c out/dac-trial/ready out/zircon-pal.a
	$(FCLANG) $(BOARD_FLAGS) -ffunction-sections -fdata-sections $< zircon-pal/thread.c out/dac-trial/{dac-test,zircon_dac,security,memcpy_s}.o out/zircon-pal.a $(BSSL) -Wl,--gc-sections -nodefaultlibs -o $@ -lc -lzircon
dac-test: out/fl-dac
	python3 boot-tests/boot.py fl-dac

.PHONY: egl-build egl-test egl-desktop egl-window-test egl-desktop-report
egl-build:
	bash egl-driver/build.sh
egl-test: out/fl-init
	python3 -B egl-driver/run.py
egl-window-test: out/fl-init
	bash egl-driver/window.sh loopback
egl-desktop-report:
	python3 -B boot-tests/desktop.py out/egl-desktop-run
	python3 -B boot-tests/report.py out/egl-desktop-run/fl-init.log out/egl-desktop-run
.PHONY: egl-firstboot
egl-firstboot: out/fl-firstboot
egl-desktop: out/fl-desktop
egl-desktop egl-firstboot: combined-profile
	OTA_RUN=out/combined-run python3 -B egl-driver/assemble.py --desktop
	OTA_RUN=out/egl-desktop-run python3 -B boot-tests/boot.py fl-init --ota --capture --observe --virtgpu --graphics-gl --desktop $(if $(filter egl-firstboot,$@),--firstboot)

.PHONY: boot-limits-test
boot-limits-test: $(ARCHIVE) out/verity-core/vmlinux
	mkdir -p out/boot-limits-test
	tar -xzf out/verity-core/kernel-objects.tar.gz -C out/boot-limits-test samples/ldk/zircon_boot_detector.o samples/ldk/zircon_limits.o
	sh boot-tests/boot-limits.sh out/boot-limits-test/samples/ldk

.PHONY: verity-start
verity-start: verity-keys out/fl-core out/verity-core/guest.so
	python3 -B boot-tests/boot.py fl-core --verity-core --start-core

.PHONY: verity-registers
verity-registers: out/verity-core/guest.so
	python3 -B zircon-pal/check-x18.py $(LLVM) $<

.PHONY: verity-initcalls
verity-initcalls: verity-keys out/fl-core out/verity-core/guest.so
	python3 -B boot-tests/boot.py fl-core --verity-core --initcalls

OTA_FIXTURE_DIR ?= out/sign-live-run
.PHONY: force-volume-layout
out/volume-layout.h out/probe-layout.h: force-volume-layout boot-tests/volume_layout.py Makefile | out
	@set -eu; header=$$(mktemp $@.XXXXXX); trap 'rm -f "$$header"' EXIT; \
	python3 -B boot-tests/volume_layout.py "$(OTA_RUN)" $(if $(filter out/probe-layout.h,$@),--probe) >"$$header"; \
	cmp -s "$$header" $@ || mv "$$header" $@
out/volume-guest.dtb out/probe-guest.dtb: out/%-guest.dtb: out/%-layout.h out/qemu-guest.dtb Makefile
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
INTEGRATED_SRC = fuchsia-extension/trace-port.c fuchsia-extension/volume.c fuchsia-extension/volume-rpc.c fuchsia-extension/volume-image.S gpu-driver/virtgpu.c virtio-block/device.c virtio-block/pager.c \
	fuchsia-extension/launcher.c fuchsia-extension/child.S fuchsia-extension/core.c \
	fuchsia-extension/bootfs.c fuchsia-extension/core-vfs.c fuchsia-extension/core-images.c boot-tests/qemu-fdt.S fuchsia-extension/inet-server.c
out/fl-integrated-iz-smoke out/fl-integrated-iz-install out/fl-integrated-tee-smoke out/fl-integrated-tee-install out/fl-integrated-long out/fl-integrated out/fl-integrated-smoke out/fl-integrated-usb out/fl-integrated-firstboot out/fl-integrated-extended out/fl-integrated-install: fuchsia-extension/launcher-stop.inc fuchsia-extension/volume-pool.inc fuchsia-extension/volume-trace.inc zircon-pal/include/liblinux/stall-diag.h fuchsia-extension/volume-sync.inc
out/fl-ext4-probe out/fl-x509-probe out/fl-fscrypt-probe out/fl-fscrypt-restart: fuchsia-extension/volume-sync.inc fuchsia-extension/volume-timing.inc fuchsia-extension/volume-batch.inc
TEE_OPENSSL ?= /opt/homebrew/opt/openssl@3
out/tee-volume-server: tee-sim/test-volume.inc
out/tee-volume-server out/tee-store-server: tee-sim/store-server.c tee-sim/store-wire.h tee-store/tee_store.c tee-store/tee_store.h | out
	$(CC) $(FLAGS) $(if $(filter out/tee-volume-server,$@),-DFL_FSCRYPT_RESTART) -Itee-store -I$(TEE_OPENSSL)/include tee-sim/store-server.c tee-store/tee_store.c -L$(TEE_OPENSSL)/lib -lcrypto -pthread -o $@
.PHONY: tee-store-test tee-store-boot-test
tee-store-boot-test: out/tee-store-server out/fl-integrated-tee-smoke out/el5-sign-core/guest.so
	python3 -B boot-tests/test_tee_boot.py "$(OTA_FIXTURE_DIR)"
out/test-tee-bootstrap: fuchsia-extension/tee-store-bootstrap-test.c fuchsia-extension/tee-store.inc ipc/tee-store.inc tee-sim/store-wire.h $(TA_INPUTS) | out
	$(CC) -DFL_CHILD -Wall -Wextra -Werror -std=c11 -O2 $< tee-sim/account_qemu.c tee-sim/account_ta.c tee-sim/account_auth.c tee-sim/account_sha256.c -o $@

tee-store-test: out/tee-store-server out/test-tee-bootstrap
	out/test-tee-bootstrap
	$(MAKE) -C tee-store test
	python3 -B boot-tests/test_tee_host.py
PROC_RUNNERS = out/runner-core out/fl-dma-ipc out/fl-dma-server out/fl-dma-vfs
$(PROC_RUNNERS): fuchsia-extension/hmdfs-local.h fuchsia-extension/hmdfs-guest.inc fuchsia-extension/rename.inc ipc/bundle-index.inc ipc/bundle-birth.h ipc/bundles.inc binder/wait-select.inc binder/async-work.inc fuchsia-extension/fork-disk.inc
$(PROC_RUNNERS): fuchsia-extension/probe-pacing.h fuchsia-extension/proc-maps.inc fuchsia-extension/robust-list.inc fuchsia-extension/mapping-snapshot.inc
$(PROC_RUNNERS): fuchsia-extension/frame-check.inc fuchsia-extension/signal-frame.inc fuchsia-extension/futex-signal.inc virtio-block/package-shards.h fuchsia-extension/file-range.inc fuchsia-extension/storage-view.inc fuchsia-extension/duplicate.inc fuchsia-extension/vdev-extra.inc
$(PROC_RUNNERS): ipc/ws-lock-table.h ipc/wsfile-registry.inc fuchsia-extension/file-locks.inc fuchsia-extension/unix-message.h
$(PROC_RUNNERS): fuchsia-extension/task-limits.inc fuchsia-extension/guest.h fuchsia-extension/proc-status.inc
$(PROC_RUNNERS): fuchsia-extension/proc-public.inc fuchsia-extension/hguard-watchdog.h fuchsia-extension/hguard-watchdog.inc ipc/hguard-watchdog.inc fuchsia-extension/proc-table.h fuchsia-extension/child-table.inc fuchsia-extension/wait-child.inc
$(PROC_RUNNERS): fuchsia-extension/hguard.h fuchsia-extension/hguard.inc ipc/hguard.inc
$(PROC_RUNNERS): fuchsia-extension/fom.h fuchsia-extension/fom.inc ipc/fom.inc fuchsia-extension/uevent-guest.inc ipc/uevent.inc fuchsia-extension/events.inc
$(PROC_RUNNERS): fuchsia-extension/proc-global.h fuchsia-extension/proc-extra.inc ipc/proc-global.inc fuchsia-extension/proc-task.inc
$(PROC_RUNNERS): fuchsia-extension/proc-mounts.inc fuchsia-extension/mount-ns-fd.inc fuchsia-extension/bind-mounts.inc fuchsia-extension/encaps.inc fuchsia-extension/encaps.h
out/runner-core: fuchsia-extension/mremap.inc fuchsia-extension/rs-marker.inc fuchsia-extension/rs-cache-trace.inc fuchsia-extension/debug-pseudo.inc fuchsia-extension/vma-name.inc binder/device.c binder/rs-trace.inc
out/runner-core: tee-sim/store-wire.h fuchsia-extension/fbex-device.h fuchsia-extension/fbex-crypt.inc tee-sim/fbex_keyring.h
out/fl-integrated-tee-smoke out/fl-integrated-tee-install: virtio-block/tee-port.inc tee-sim/store-wire.h
out/fl-integrated-iz-smoke out/fl-integrated-tee-smoke out/fl-integrated-smoke: fuchsia-extension/inet-smoke.inc
out/fl-integrated-tee-smoke: LAUNCH_TEE = -DFL_TEE_PORT -DFL_TEE_STORE_PROBE
out/fl-integrated-tee-install: LAUNCH_TEE = -DFL_TEE_PORT
IZ_INPUTS := $(shell find $(IZ_ROOT)/client $(IZ_ROOT)/include $(IZ_ROOT)/service $(IZ_ROOT)/storage $(IZ_ROOT)/ta $(IZ_ROOT)/crypto $(IZ_ROOT)/platform -type f)
out/iz-built: $(BSSL) $(IZ_INPUTS) $(IZ_ROOT)/Makefile | out
	$(MAKE) -C $(IZ_ROOT) out/iz-volume out/libizclient.a out/iz-launch.o
	touch $@
out/runner-iz: out/runner-core out/iz-built ipc/iz-connect.inc ipc/tee-store.inc tee-sim/agent.c
out/runner-iz: RUNNER_ENTRY = -DFL_BOARD_DEVICES fuchsia-extension/init.c $(BOARD_DRIVER_INPUTS) -DFL_TEE_SIM tee-sim/client.c tee-sim/agent.c -DFL_IZIRCONEE -Itee-sim $(IZ_ROOT)/out/libizclient.a
out/runner-iz: RUNNER_FS = fuchsia-extension/bootfs.c
out/runner-iz: RUNNER_ENTRY += -DFL_TRACE_PORT_ENABLED -Wl,--wrap=zx_debug_write fuchsia-extension/trace-port.c -include out/integrated-display.h -include out/directory-profile.h -DFL_QOS_ROUTING -include out/volume-layout.h -DFL_NVE nve-driver/nve.c -DFL_CORE_IMAGES fuchsia-extension/volume-rpc.c
out/runner-iz:
	$(BUILD_RUNNER)
out/fl-integrated-iz-smoke out/fl-integrated-iz-install: out/runner-iz fuchsia-extension/iz-volume.inc fuchsia-extension/iz-launch.inc fuchsia-extension/launcher-stop.inc
out/fl-integrated-iz-smoke out/fl-integrated-iz-install: LAUNCH_TEE = -DFL_IZ_LAUNCH -Itee-sim $(IZ_ROOT)/out/iz-launch.o $(IZ_ROOT)/out/client/client.o
out/fl-integrated-tee-smoke out/fl-integrated-tee-install: ipc/inet.h
out/fl-integrated-iz-smoke out/fl-integrated-iz-install out/fl-integrated-tee-smoke out/fl-integrated-tee-install out/fl-integrated-long out/fl-integrated out/fl-integrated-smoke out/fl-integrated-usb out/fl-integrated-firstboot out/fl-integrated-extended out/fl-integrated-install: out/integrated-display.h fuchsia-extension/trace-port.h fuchsia-extension/hilog-launch.inc zircon-pal/mem-pressure-policy.inc fuchsia-extension/volume-timing.inc fuchsia-extension/klog-quota-volume.inc fuchsia-extension/klog-quota-core.h fuchsia-extension/volume-batch.inc fuchsia-extension/volume-rpc.h virtio-block/gadget.inc fuchsia-extension/guest-qos.h out/volume-guest.dtb out/install-volume.img out/private-volume.img out/secure-volume.img fuchsia-extension/volume-ext4.h fuchsia-extension/volume-ext4.inc fuchsia-extension/secure-ext4.inc out/runner-core fuchsia-extension/volume-image.inc fuchsia-extension/volume-directory.inc fuchsia-extension/volume-crypt.inc fuchsia-extension/volume-appkey.inc fuchsia-extension/proc-global.h fuchsia-extension/proc-stats.inc fuchsia-extension/proc-boot.inc fuchsia-extension/proc-platform.inc fuchsia-extension/hguard-volume.inc fuchsia-extension/hguard.h fuchsia-extension/fscrypt-wire.h $(INTEGRATED_SRC) virtio-block/net.inc fuchsia-extension/usb-kernel.inc fuchsia-extension/usb-view.h fuchsia-extension/ethernet.inc fuchsia-extension/dhcp-frame.h ipc/inet.h fuchsia-extension/cpu-group.h fuchsia-extension/pressure.h virtio-block/input.inc ipc/input.h keymgr/local_key.h keymgr/device.h fuchsia-extension/fsinfo.h fuchsia-extension/verity-root.inc fuchsia-extension/sign-chain.inc fuchsia-extension/bootfs-lookup.inc out/libdh-lnxbase.so.1 out/qemu-guest.dtb out/linux-bsearch.o $(wildcard virtio-block/*.h display/*.h) Makefile $(HUKS_SRC)
	$(FCLANG) $(VIRTGPU_FLAGS) $(FLAGS) $(LAUNCH_TEE) -include out/integrated-display.h -DFL_OBSERVE=$(if $(filter out/fl-integrated-iz-smoke out/fl-integrated-smoke out/fl-integrated-tee-smoke,$@),24,$(if $(filter out/fl-integrated-usb,$@),90,$(if $(filter out/fl-integrated-firstboot,$@),600,$(if $(filter out/fl-integrated-extended,$@),900,$(if $(filter out/fl-integrated-install,$@),1200,$(if $(filter out/fl-integrated-long out/fl-integrated-tee-install out/fl-integrated-iz-install,$@),1800,300)))))) -include out/volume-layout.h -DFL_CORE_LAUNCH -DFL_TRACE_PORT_ENABLED -Wl,--wrap=zx_debug_write -DFL_VOLUME_SERVER -ffunction-sections -fdata-sections -Wl,--gc-sections $(INTEGRATED_SRC) out/linux-bsearch.o out/libdh-lnxbase.so.1 -nodefaultlibs -o $@ -lc -ldl -lzircon

.PHONY: integrated-desktop integrated-smoke integrated-report
integrated-desktop: out/fl-integrated
integrated-smoke: out/fl-integrated-smoke
integrated-desktop integrated-smoke: out/verity-core/guest.so combined-profile
	OTA_RUN=out/combined-run python3 -B egl-driver/assemble.py --desktop --integrated $(@:-desktop=)
	OTA_RUN=out/$(@:-desktop=)-run python3 -B boot-tests/boot.py fl-init --ota --capture --observe --virtgpu --graphics-gl --desktop --integrated $(if $(filter integrated-smoke,$@),--smoke)
integrated-report:
	python3 -B boot-tests/desktop.py out/integrated-run
	python3 -B boot-tests/report.py out/integrated-run/fl-init.log out/integrated-run

.PHONY: ext4-trial ext4-probe
ext4-trial:
	sh check-portable.sh "" ext4-trial
comma := ,
MKE2FS ?= $(if $(wildcard /opt/homebrew/opt/e2fsprogs/sbin/mke2fs),/opt/homebrew/opt/e2fsprogs/sbin/mke2fs,mke2fs)
PRIVATE_QUOTA = ,quota,project -E quotatype=usrquota:grpquota:prjquota
# ram1 is a blank filesystem. Its fscrypt policy and keys only exist at runtime.
out/private-volume.img out/private-probe.img: out/private-%.img: out/%-layout.h Makefile boot-tests/pack_volume.py | out
	@set -eu; img=$$(mktemp $@.XXXXXX); trap 'rm -f "$$img" "$$img.packed"' EXIT; \
	$(MKE2FS) -q -t ext4 -b 4096 -i 4096 -F -O encrypt,^verity$(if $(filter out/private-volume.img,$@),$(PRIVATE_QUOTA)) "$$img" $$(awk '/FL_PRIVATE_BLOCKS/{print $$3}' $<); \
	python3 -B boot-tests/pack_volume.py "$$img" "$$img.packed"; \
	mv "$$img.packed" $@
out/ext4-probe.img: out/probe-layout.h Makefile boot-tests/pack_volume.py | out
	@set -eu; dir=$$(mktemp -d out/ext4-seed.XXXXXX); \
	trap 'rm -f "$$dir/seed" "$$dir.img" "$$dir.packed"; rmdir "$$dir"' EXIT; \
	printf 'libflinux ext4 probe\n' > "$$dir/seed"; \
	$(MKE2FS) -q -t ext4 -b 4096 -O verity -d "$$dir" "$$dir.img" $$(awk '/FL_VOLUME_BLOCKS/{print $$3}' $<); \
	python3 -B boot-tests/pack_volume.py "$$dir.img" "$$dir.packed"; \
	mv "$$dir.packed" $@
out/fl-ext4-probe out/fl-x509-probe out/fl-fscrypt-probe out/fl-fscrypt-restart: fuchsia-extension/volume-image.inc fuchsia-extension/volume-directory.inc fuchsia-extension/volume-crypt.inc fuchsia-extension/volume-appkey.inc fuchsia-extension/proc-global.h fuchsia-extension/proc-stats.inc fuchsia-extension/proc-boot.inc fuchsia-extension/proc-platform.inc fuchsia-extension/hguard-volume.inc fuchsia-extension/hguard.h fuchsia-extension/fscrypt-wire.h
out/fl-ext4-probe out/fl-x509-probe out/fl-fscrypt-probe out/fl-fscrypt-restart: $(wildcard ipc/fanotify*.inc ipc/fanotify.h) ipc/binder-reply.inc ipc/binder-dispatch.inc ipc/proc-global.inc ipc/hguard.inc ipc/hguard-watchdog.inc fuchsia-extension/hguard-watchdog.h ipc/fom.inc fuchsia-extension/fom.h
VOLUME_TEST = boot-tests/volume-hub.c fuchsia-extension/volume-rpc.c ipc/hub.c
.PHONY: ota-x509-probe force-ota-fixture
force-ota-fixture:
ota-x509-probe: out/fl-x509-probe out/sign-core/guest.so
	python3 -B boot-tests/boot.py fl-core --sign-core --x509-probe
out/fl-x509-probe: force-ota-fixture keymgr/ota_fixture.py update-loader/drivers.py update-loader/index_io.py $(OTA_FIXTURE_DIR)/harmony.root $(wildcard $(OTA_FIXTURE_DIR)/pages?.img)
out/fl-ext4-probe out/fl-x509-probe out/fl-fscrypt-probe out/fl-fscrypt-restart: out/ext4-probe.img out/private-probe.img
out/fl-fscrypt-restart: boot-tests/tee-volume.c virtio-block/restart.c virtio-block/tee-port.inc tee-sim/store-wire.h
out/fl-fscrypt-probe out/fl-fscrypt-restart: $(wildcard boot-tests/*fscrypt*.inc fuchsia-extension/*fscrypt*.inc)
out/fl-ext4-probe out/fl-x509-probe out/fl-fscrypt-probe out/fl-fscrypt-restart: out/probe-guest.dtb $(wildcard access-token/spm*.h ipc/spm.inc) access-token/permissions.h keymgr/local_key.h keymgr/device.h fuchsia-extension/fsinfo.h fuchsia-extension/verity-root.inc fuchsia-extension/sign-chain.inc fuchsia-extension/uevent-kernel.inc fuchsia-extension/usb-kernel.inc fuchsia-extension/usb-view.h $(VOLUME_TEST) $(wildcard ipc/*.inc ipc/*.h) fuchsia-extension/volume-rpc.h fuchsia-extension/volume.h fuchsia-extension/code-sign.h fuchsia-extension/install-inode.inc fuchsia-extension/storage-view.inc fuchsia-extension/guest.h out/fl-core boot-tests/ext4-probe.c fuchsia-extension/volume.c boot-tests/ext4-image.S Makefile
	$(if $(filter out/fl-x509-probe,$@),sh tee-sim/test_dev_signer.sh "$(CURDIR)/out/dev-leaf.h")
	$(if $(filter out/fl-x509-probe,$@),python3 -B keymgr/ota_fixture.py "$(OTA_FIXTURE_DIR)" out/ota-cert.h)
	$(FCLANG) $(if $(filter out/fl-fscrypt-probe out/fl-fscrypt-restart,$@),-DFL_FSCRYPT_PROBE) $(if $(filter out/fl-fscrypt-restart,$@),-DFL_FSCRYPT_RESTART -DFL_TEE_PORT -Ivirtio-block virtio-block/restart.c boot-tests/tee-volume.c) $(if $(filter out/fl-x509-probe,$@),-DFL_X509_PROBE -Iout) -U__Fuchsia_API_level__ -D__Fuchsia_API_level__=29 $(FLAGS) -mno-outline-atomics -include out/probe-layout.h -DFL_EXT4_PROBE -DFL_CORE_IMAGES -DFL_VOLUME_SERVER -Iipc -Ifuchsia-extension -Iselinuxfs $(VOLUME_TEST) fuchsia-extension/core.c boot-tests/core-load.c boot-tests/qemu-fdt.S boot-tests/ext4-probe.c fuchsia-extension/volume.c boot-tests/ext4-image.S out/libdh-lnxbase.so.1 -nodefaultlibs -o $@ -lc -ldl -lzircon
ext4-probe: out/fl-ext4-probe out/verity-core/guest.so
	python3 -B boot-tests/boot.py fl-core --verity-core --ext4-probe

.PHONY: policy-sign-build policy-sign-probe
policy-sign-build:
	FL_SIGN_BUILD=policy sh code-sign-port/full.sh
policy-sign-probe: out/fl-x509-probe out/policy-sign-core/guest.so
	python3 -B boot-tests/boot.py fl-core --policy-sign-core --x509-probe

.PHONY: candidate-sign-build candidate-sign-probe
candidate-sign-build:
	FL_SIGN_BUILD=candidate sh code-sign-port/full.sh
candidate-sign-probe: out/fl-x509-probe out/next-sign-core/guest.so
	python3 -B boot-tests/boot.py fl-core --next-sign-core --x509-probe

.PHONY: sign-build sign-probe sign-audit
sign-build:
	sh code-sign-port/fetch.sh
	sh code-sign-port/full.sh
out/el5-sign-core/liblinux.so out/sign-core/liblinux.so out/next-sign-core/liblinux.so out/policy-sign-core/liblinux.so: out/%/liblinux.so: out/%/vmlinux zircon-pal/package.py zircon-pal/check-virt.py
	python3 -B zircon-pal/check-virt.py $(@D)
	python3 -B zircon-pal/test-layout.py $<
	python3 -B zircon-pal/package.py $< $@
out/el5-sign-core/guest.so out/sign-core/guest.so out/next-sign-core/guest.so out/policy-sign-core/guest.so: out/%/guest.so: out/%/liblinux.so
	$(LLVM)/llvm-strip --strip-debug -o $@ $<
	python3 -B zircon-pal/test-layout.py $@
out/sign-devhost/devhost.o: out/sign-core/vmlinux code-sign-port/full.sh zircon-pal/portable-devhost.sh
	FL_SIGN_BUILD=devhost sh code-sign-port/full.sh
sign-audit: out/sign-devhost/devhost.o out/zircon-pal.a out/libdh-lnxbase.so.1 out/sign-core/liblinux.so
	python3 -B zircon-pal/devhost-audit.py $(LLVM) out/sign-devhost
	python3 -B zircon-pal/full-audit.py $(LLVM) out/sign-core out/sign-devhost
sign-probe: out/fl-ext4-probe out/sign-core/guest.so
	python3 -B boot-tests/boot.py fl-core --sign-core --ext4-probe

.PHONY: sign-desktop sign-report
sign-desktop: out/fl-integrated out/sign-core/guest.so combined-profile
	OTA_RUN=out/combined-run python3 -B egl-driver/assemble.py --desktop --integrated sign-live
	OTA_RUN=out/sign-live-run python3 -B boot-tests/boot.py fl-init --ota --capture --observe --virtgpu --graphics-gl --desktop --integrated --sign-core
sign-report:
	python3 -B boot-tests/desktop.py out/sign-live-run

.PHONY: usb-check
usb-check: out/fl-integrated-usb out/sign-core/guest.so combined-profile
	OTA_RUN=out/combined-run python3 -B egl-driver/assemble.py --desktop --integrated usb-check
	OTA_RUN=out/usb-check-run python3 -B boot-tests/boot.py fl-init --ota --capture --observe --virtgpu --graphics-gl --desktop --integrated --sign-core --usb-check

.PHONY: sign-firstboot
sign-firstboot: out/fl-integrated-firstboot out/sign-core/guest.so combined-profile
	OTA_RUN=out/combined-run python3 -B egl-driver/assemble.py --desktop --integrated sign-firstboot
	OTA_RUN=out/sign-firstboot-run python3 -B boot-tests/boot.py fl-init --ota --capture --observe --virtgpu --graphics-gl --desktop --integrated --sign-core --firstboot

.PHONY: pci-conflict-probe
pci-conflict-probe: out/pci-conflict.so out/fl-ext4-probe out/policy-sign-core/guest.so
	python3 -B boot-tests/boot.py fl-core --policy-sign-core --ext4-probe --pci-conflict

.PHONY: linux-abi-audit
linux-abi-audit: | out
	python3 -B boot-tests/linux_abi.py --nm "$(LLVM)/llvm-nm" $(if $(ABI_LOG),--log "$(ABI_LOG)")

.PHONY: mount-audit
mount-audit: | out
	python3 -B boot-tests/mount_audit.py "$(if $(ABI_LOG),$(dir $(ABI_LOG)),$(OTA_RUN))" >out/mount-audit.tsv

.PHONY: account-service-test
account-service-test: | out
	$(CC) $(FLAGS) tee-sim/account_service_test.c -o out/test-account-service
	out/test-account-service

.PHONY: isolated-network-test
isolated-network-test: out/fl-integrated-iz-smoke out/el5-sign-core/guest.so
	python3 -B boot-tests/isolated-network.py "$(ABI_IMAGE_DIR)"
