ROOT ?= ../libflinux/out
SDK ?= $(abspath $(ROOT)/sdk)
LLVM ?= /Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native/llvm/bin
export SDK LLVM
FCLANG = $(LLVM)/clang --target=aarch64-unknown-fuchsia --sysroot=$(SDK)/arch/arm64/sysroot
FLAGS = -U__Fuchsia_API_level__ -D__Fuchsia_API_level__=29 -O2 -Wall -Wextra -Werror -mno-outline-atomics -ffunction-sections -fdata-sections -Iinclude -Ita -Ita/include -Istorage -Iout/crypto/include
LINK = -Wl,--gc-sections -nodefaultlibs -lc -lzircon
.PHONY: all integrated
all: out/izirconee out/libizclient.a
integrated: out/iz-volume out/libizclient.a out/iz-launch.o

out:
	mkdir -p out
out/crypto/libcrypto.a: crypto/build.sh | out
	bash crypto/build.sh
out/%.o: %.c include/wire.h include/iz.h ta/tee.h Makefile | out
	mkdir -p $(@D)
	$(FCLANG) $(FLAGS) -c $< -o $@
out/libizclient.a: out/client/client.o out/client/teek.o
	$(LLVM)/llvm-ar rcs $@ $^
out/client/teek.o: ta/teek.c ta/tee.h Makefile | out
	mkdir -p $(@D)
	$(FCLANG) $(FLAGS) -c $< -o $@

include ta/sources.mk
SRC = service/server.c service/store.c platform/block.c $(TA_SRC) storage/tee_store.c crypto/huks.c
DEPS := Makefile ta/sources.mk $(shell find ta storage crypto include service platform -name '*.h' -o -name '*.inc' -o -name '*.c')
LIB = out/crypto/libcrypto.a
out/izirconee: service/main.c $(SRC) $(LIB) $(DEPS)
	$(FCLANG) $(FLAGS) $(TA_FLAGS) service/main.c $(SRC) $(LIB) $(LINK) -o $@

out/iz-volume: service/integrated.c $(SRC) $(DEPS) $(LIB)
	$(FCLANG) $(FLAGS) $(TA_FLAGS) -DIZ_INTEGRATED service/integrated.c $(filter-out platform/block.c,$(SRC)) $(LIB) $(LINK) -o $@

out/iz-launch.o: platform/launch.c Makefile | out
	$(FCLANG) $(FLAGS) -DIZ_EMBEDDED -Drunner=iz_runner -Drunner_end=iz_runner_end -c $< -o $@
