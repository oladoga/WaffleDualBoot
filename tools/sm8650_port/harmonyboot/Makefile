# SPDX-License-Identifier: Apache-2.0
# HarmonyBoot standalone offline build (host macOS/Linux + AArch64 static NDK target).
# Strictly independent from build_v40.py / build_v41.py; outputs go into artifacts/harmonyboot/ (gitignored).

CC      ?= cc
CFLAGS  := -std=c11 -Os -Wall -Wextra -Werror -fno-common
OUT_DIR ?= ../../../artifacts/harmonyboot

CORE_SRCS := hb_log.c hb_recovery.c hb_state.c hb_display.c hb_input.c hb_proto.c hb_usb_transport.c hb_handoff.c
HDRS      := hb_log.h hb_recovery.h hb_state.h hb_display.h hb_input.h hb_proto.h hb_usb_transport.h hb_handoff.h

NDK_CLANG ?= $(lastword $(sort $(wildcard $(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/*/bin/aarch64-linux-android30-clang $(HOME)/dev/env/android-sdk/ndk/*/toolchains/llvm/prebuilt/*/bin/aarch64-linux-android30-clang $(HOME)/Library/Android/sdk/ndk/*/toolchains/llvm/prebuilt/*/bin/aarch64-linux-android30-clang)))

.PHONY: all host test arm64 step4 step4-arm64 step5 step5-arm64 clean

all: host test step4 step5

$(OUT_DIR):
	@mkdir -p $(OUT_DIR)

host: $(OUT_DIR)/harmonyboot $(OUT_DIR)/hb_switch

$(OUT_DIR)/harmonyboot: $(CORE_SRCS) hb_main.c $(HDRS) | $(OUT_DIR)
	$(CC) $(CFLAGS) $(CORE_SRCS) hb_main.c -o $@

$(OUT_DIR)/hb_switch: hb_switch.c hb_oneshot.h | $(OUT_DIR)
	$(CC) $(CFLAGS) hb_switch.c -o $@

$(OUT_DIR)/hb_c_tests: $(CORE_SRCS) hb_c_tests.c $(HDRS) | $(OUT_DIR)
	$(CC) $(CFLAGS) $(CORE_SRCS) hb_c_tests.c -o $@

$(OUT_DIR)/hb_switch_test: hb_switch.c hb_oneshot.h | $(OUT_DIR)
	$(CC) $(CFLAGS) -DHOST_TEST hb_switch.c -o $@

test: $(OUT_DIR)/hb_c_tests $(OUT_DIR)/hb_switch_test
	$(OUT_DIR)/hb_c_tests
	$(OUT_DIR)/hb_switch_test

step4: $(OUT_DIR)/hb_step4_drm_probe $(OUT_DIR)/hb_step4_select_test

step5: $(OUT_DIR)/hb_step5_select_test

$(OUT_DIR)/hb_step4_drm_probe: hb_step4_drm_probe.c | $(OUT_DIR)
	$(CC) $(CFLAGS) hb_step4_drm_probe.c -o $@

$(OUT_DIR)/hb_step4_select_test: hb_step4_select.c | $(OUT_DIR)
	$(CC) $(CFLAGS) -DHOST_TEST hb_step4_select.c -o $@

$(OUT_DIR)/hb_step5_select_test: hb_step5_select.c | $(OUT_DIR)
	$(CC) $(CFLAGS) -DHOST_TEST hb_step5_select.c -o $@

arm64: $(OUT_DIR)/harmonyboot.arm64 $(OUT_DIR)/hb_switch.arm64 step4-arm64 step5-arm64

$(OUT_DIR)/hb_switch.arm64: hb_switch.c hb_oneshot.h | $(OUT_DIR)
	$(NDK_CLANG) -std=c11 -static -Os -Wall -Wextra -Werror \
	  -Wl,-z,now,-z,relro,--gc-sections -s \
	  -ffile-prefix-map=$(CURDIR)=harmonyboot \
	  hb_switch.c -o $@

step4-arm64: $(OUT_DIR)/hb_step4_drm_probe.arm64 $(OUT_DIR)/hb_dm_remove.arm64 $(OUT_DIR)/hb_step4_select.arm64

step5-arm64: $(OUT_DIR)/harmonyboot.arm64 $(OUT_DIR)/hb_dm_remove.arm64 $(OUT_DIR)/hb_step5_select.arm64

$(OUT_DIR)/hb_step5_select.arm64: hb_step5_select.c | $(OUT_DIR)
	$(NDK_CLANG) -std=c11 -static -Os -Wall -Wextra -Werror \
	  -Wl,-z,now,-z,relro,--gc-sections -s \
	  -ffile-prefix-map=$(CURDIR)=harmonyboot \
	  hb_step5_select.c -o $@

$(OUT_DIR)/harmonyboot.arm64: $(CORE_SRCS) hb_main.c $(HDRS) | $(OUT_DIR)
	$(NDK_CLANG) -std=c11 -static -Os -Wall -Wextra -Werror \
	  -Wl,-z,now,-z,relro,--gc-sections -s \
	  -ffile-prefix-map=$(CURDIR)=harmonyboot \
	  $(CORE_SRCS) hb_main.c -o $@

$(OUT_DIR)/hb_step4_drm_probe.arm64: hb_step4_drm_probe.c | $(OUT_DIR)
	$(NDK_CLANG) -std=c11 -static -Os -Wall -Wextra -Werror \
	  -Wl,-z,now,-z,relro,--gc-sections -s \
	  -ffile-prefix-map=$(CURDIR)=harmonyboot \
	  hb_step4_drm_probe.c -o $@

$(OUT_DIR)/hb_dm_remove.arm64: hb_dm_remove.c | $(OUT_DIR)
	$(NDK_CLANG) -std=c11 -static -Os -Wall -Wextra -Werror \
	  -Wl,-z,now,-z,relro,--gc-sections -s \
	  -ffile-prefix-map=$(CURDIR)=harmonyboot \
	  hb_dm_remove.c -o $@

$(OUT_DIR)/hb_step4_select.arm64: hb_step4_select.c | $(OUT_DIR)
	$(NDK_CLANG) -std=c11 -static -Os -Wall -Wextra -Werror \
	  -Wl,-z,now,-z,relro,--gc-sections -s \
	  -ffile-prefix-map=$(CURDIR)=harmonyboot \
	  hb_step4_select.c -o $@

clean:
	rm -f $(OUT_DIR)/harmonyboot $(OUT_DIR)/hb_c_tests $(OUT_DIR)/hb_switch \
	      $(OUT_DIR)/hb_switch_test $(OUT_DIR)/hb_switch.arm64 \
	      $(OUT_DIR)/hb_step4_drm_probe \
	      $(OUT_DIR)/hb_step4_select_test $(OUT_DIR)/harmonyboot.arm64 \
	      $(OUT_DIR)/hb_step4_drm_probe.arm64 $(OUT_DIR)/hb_dm_remove.arm64 \
	      $(OUT_DIR)/hb_step4_select.arm64 $(OUT_DIR)/hb_step5_select_test \
	      $(OUT_DIR)/hb_step5_select.arm64
