ROOT ?= ../libflinux/out
SDK ?= $(abspath $(ROOT)/sdk)
LLVM ?= /Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native/llvm/bin
export SDK LLVM
FCLANG = $(LLVM)/clang --target=aarch64-unknown-fuchsia --sysroot=$(SDK)/arch/arm64/sysroot
FLAGS = -U__Fuchsia_API_level__ -D__Fuchsia_API_level__=29 -O2 -Wall -Wextra -Werror -mno-outline-atomics -ffunction-sections -fdata-sections -Iinclude -Ita -Ita/include -Istorage -Iout/crypto/include
LINK = -Wl,--gc-sections -nodefaultlibs -lc -lzircon
.PHONY: all qemu-test
all: out/izirconee out/libizclient.a
out:
	mkdir -p out
out/crypto/libcrypto.a: crypto/build.sh | out
	bash crypto/build.sh
out/%.o: %.c include/wire.h include/iz.h ta/tee.h | out
	mkdir -p $(@D)
	$(FCLANG) $(FLAGS) -c $< -o $@
out/libizclient.a: out/client/client.o out/client/teek.o
	$(LLVM)/llvm-ar rcs $@ $^
out/client/teek.o: ta/teek.c ta/tee.h | out
	mkdir -p $(@D)
	$(FCLANG) $(FLAGS) -c $< -o $@
out/ld.so.1: $(ROOT)/runtime/lib/ld.so.1 | out
	cp $< $@
include ta/sources.mk
SRC = service/server.c service/store.c platform/block.c $(TA_SRC) storage/tee_store.c crypto/huks.c
DEPS = $(shell find ta storage crypto include -name '*.h' -o -name '*.inc' -o -name '*.c')
LIB = out/crypto/libcrypto.a
out/izirconee: service/main.c $(SRC) $(LIB) $(DEPS)
	$(FCLANG) $(FLAGS) $(TA_FLAGS) service/main.c $(SRC) $(LIB) $(LINK) -o $@
out/probe: $(LIB) tests/probe.c tests/huks.inc tests/bench.h out/libizclient.a $(DEPS)
	$(FCLANG) $(FLAGS) tests/probe.c ta/remote_test.c ta/huks/params.c out/libizclient.a $(LINK) -o $@
out/check: tests/check.c tests/bench.h platform/boot.S platform/launch.c $(SRC) $(LIB) out/probe out/ld.so.1 $(DEPS)
	$(FCLANG) $(FLAGS) $(TA_FLAGS) tests/check.c platform/boot.S platform/launch.c $(SRC) $(LIB) $(LINK) -o $@
qemu-test: all out/check
	python3 -B tests/run.py $(ROOT)
# Compare only against a separately saved build of the legacy check binary.
.PHONY: compare
compare: all out/check
	test -x out/baseline || { echo 'Supply an earlier check binary as out/baseline'; exit 1; }
	python3 -B tests/run.py $(ROOT) compare
.PHONY: migration-test host-test
migration-test: out/check
	test -x out/storage/create-fixture && test -x out/storage/migrate || (echo 'Run make host-test with legacy sources first'; exit 1)
	python3 -B tests/run.py $(ROOT) migration
host-test:
	bash crypto/build.sh --host
	CRYPTO_PREFIX="$(CURDIR)/out/crypto/mac" sh ta/test.sh
	CRYPTO_PREFIX="$(CURDIR)/out/crypto/mac" bash crypto/test.sh
	NATIVE_SSL="$(CURDIR)/out/crypto/mac" bash storage/test.sh
out/supervisor: $(LIB) tests/supervisor.c tests/huks.inc tests/bench.h platform/boot.S platform/launch.c out/izirconee out/libizclient.a out/ld.so.1
	$(FCLANG) $(FLAGS) -DIZ_START_SERVER tests/supervisor.c ta/remote_test.c ta/huks/params.c platform/boot.S platform/launch.c out/libizclient.a $(LINK) -o $@
.PHONY: service-test
service-test: out/supervisor
	python3 -B tests/run.py $(ROOT) service

out/iz-volume: service/integrated.c $(SRC) $(DEPS) $(LIB)
	$(FCLANG) $(FLAGS) $(TA_FLAGS) -DIZ_INTEGRATED service/integrated.c $(filter-out platform/block.c,$(SRC)) $(LIB) $(LINK) -o $@
out/iz-launch.o: platform/launch.c | out
	$(FCLANG) $(FLAGS) -DIZ_EMBEDDED -Drunner=iz_runner -Drunner_end=iz_runner_end -c $< -o $@
