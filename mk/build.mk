# build.mk — 加速执行库、固件、initramfs 与符号导出.

# 由 Rust 侧 LLVM IR 的 DI 元数据生成 pyremu/lib/ffi_spec.json 与
# defs_gen.py. 生成物不入版本库; 修改 #[repr(C)] 结构体或 #[no_mangle]
# 导出的函数之后重跑本目标.
ffi-defs: __uv-check
	@uv run python $(NATIVE_DIR)/defs_aux.py
phony += ffi-defs

# CARGO_FLAGS 变化时强制重建 native .so
CONFIG_GEN_RS = $(NATIVE_DIR)/cpu/src/configs_gen.rs

# 由 mk/ 下的配置生成 Rust 常量定义
$(CONFIG_GEN_RS): FORCE
	@mkdir -p $(dir $@)
	@tmp=$@.$$$$.tmp; { \
		echo '// generated from mk/*.mk by Makefile — do not edit'; \
		echo 'pub const TLB_ENTRIES: usize = $(TLB_ENTRIES);'; \
		echo 'pub const CFG_NO_TLB: bool = $(if $(filter 1,$(PYREMU_NO_TLB)),true,false);'; \
		echo 'pub const CFG_NO_L2: bool = $(if $(filter 1,$(PYREMU_NO_L2)),true,false);'; \
		echo 'pub const CFG_AIA: bool = $(if $(filter 1,$(PYREMU_AIA)),true,false);'; \
		echo 'pub const CFG_H_EXT: bool = $(if $(filter 1,$(PYREMU_H_EXT)),true,false);'; \
		echo 'pub const CFG_HAS_SEMIHOSTING: bool = $(if $(filter 1,$(PYREMU_HAS_SEMIHOSTING)),true,false);'; \
		echo 'pub const CFG_EXEC_TRACE: bool = $(if $(filter 1,$(PYREMU_EXEC_TRACE)),true,false);'; \
		echo 'pub const IMSIC_M_BASE: u64 = $(IMSIC_M_BASE);'; \
		echo 'pub const IMSIC_S_BASE: u64 = $(IMSIC_S_BASE);'; \
		echo 'pub const CPU_FREQ_HZ: u64 = $(CPU_FREQ_HZ);'; \
	} > "$$tmp"; \
	cmp -s "$$tmp" "$@" 2>/dev/null && rm -f "$$tmp" || mv -f "$$tmp" "$@"

$(NATIVE_SO) $(TERMIO_SO): $(NATIVE_SRC) $(CONFIG_GEN_RS)
	@$(MAKE) -C pyremu
	cargo build --release --manifest-path $(NATIVE_DIR)/Cargo.toml --workspace $(CARGO_FLAGS) $(TRACE_FEATURES)
	install -m 755 $(NATIVE_DIR)/target/release/libdecode.so $(NATIVE_SO)
	install -m 755 $(NATIVE_DIR)/target/release/libtermio.so $(TERMIO_SO)
	@$(MAKE) --no-print-directory ffi-defs
	@echo "libdecode.so and libtermio.so have built"

########## 依赖构建项

# 加速执行库
build-native: $(NATIVE_SO) $(TERMIO_SO)
phony += build-native


# 各项以 ?= 给出默认值, 命令行覆盖优先生效.
ifeq ($(FW_IS_CUSTOM),1)
include $(SITTIM_DIR)/config.mk
SITTIM_CFG_VARS := $(shell sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)[[:space:]]*?=.*/\1/p' $(SITTIM_DIR)/config.mk)
SITTIM_CFG_VARS += CARGO_FLAGS
SITTIM_CFG_STAMP = $(bins_dir)/sittim_cfg.stamp
$(SITTIM_CFG_STAMP): FORCE
	@mkdir -p $(bins_dir)
	@tmp=$@.$$$$.tmp; printf '%s\n' $(foreach v,$(SITTIM_CFG_VARS),$(v)=$($(v))) > "$$tmp"; \
	cmp -s "$$tmp" "$@" 2>/dev/null && rm -f "$$tmp" || mv -f "$$tmp" "$@"

SITTIM_SRC_DEPS := $(shell find $(SITTIM_DIR)/src -type f 2>/dev/null)
SITTIM_SRC_DEPS += $(SITTIM_DIR)/config.mk
SITTIM_SRC_DEPS += $(SITTIM_DIR)/Makefile
SITTIM_SRC_DEPS += $(SITTIM_DIR)/link.ld.S
SITTIM_SRC_DEPS += $(SITTIM_DIR)/Cargo.toml
SITTIM_SRC_DEPS += $(SITTIM_DIR)/Cargo.lock
SITTIM_SRC_DEPS += $(SITTIM_DIR)/.cargo/config.toml

# sittim 的 config.mk 不包含根目录的配置文件, 平台级取值在此经命令行传入: 经本文件构建
# 时采用 mk/ 下的取值, 单独在 bsp/sittim 下构建时采用其 config.mk 的默认值.
$(SITTIM_BIN): $(SITTIM_SRC_DEPS) $(SITTIM_CFG_STAMP)
	$(MAKE) -C $(SITTIM_DIR) build \
	TIMER_FREQ=$(TIMER_FREQ) \
	UART_BASE=$(UART_BASE)

build-sittim: $(SITTIM_BIN)
phony += build-sittim
endif


# fw_basic_flag 变化时强制重新构建
FW_CFG_STAMP = $(bins_dir)/fw_cfg.stamp
$(FW_CFG_STAMP): FORCE
	@mkdir -p $(bins_dir)
	@tmp=$@.$$$$.tmp; printf '%s\n' $(fw_basic_flag) > "$$tmp"; \
	cmp -s "$$tmp" "$@" 2>/dev/null && rm -f "$$tmp" || mv -f "$$tmp" "$@"

# 固件源码清单以内容时间戳表示. 顶层 make 不再把数千个源文件列为前提,
# 避免解析隐式规则时为它们搜索. 时间戳文件在构建固件时才刷新.
FW_SRC_FIND = $(FW_SRC_DIR)/firmware $(FW_SRC_DIR)/lib \
	$(FW_SRC_DIR)/include $(FW_SRC_DIR)/platform \
	$(FW_SRC_DIR)/Kconfig $(FW_SRC_DIR)/scripts $(FW_SRC_DIR)/Makefile
FW_SRC_FIND += $(if $(filter 1,$(FW_IS_CUSTOM)),$(FW_SRC_DIR)/ext-configs.mk)
FW_SRC_STAMP = $(bins_dir)/fw_src.stamp
$(FW_SRC_STAMP): FORCE
	@mkdir -p $(dir $@)
	@tmp=$@.$$$$.tmp; find $(FW_SRC_FIND) -type f -print0 2>/dev/null | \
		sort -z | xargs -0 -r sha256sum > "$$tmp"; \
	cmp -s "$$tmp" "$@" 2>/dev/null && rm -f "$$tmp" || mv -f "$$tmp" "$@"

ifeq ($(FW_IS_CUSTOM),1)
# 自定义固件嵌入当前 sittim 产物.
SITTIM_FLAGS = SITTIM_BIN_PATH=$(abspath $(SITTIM_BIN))

$(FW_BUILD_DIR)/fw_payload.elf: $(SITTIM_BIN) $(FW_SRC_STAMP) $(FW_CFG_STAMP) | fw-src-check
	$(MAKE) -C $(FW_SRC_DIR) distclean
	$(MAKE) -C $(FW_SRC_DIR) $(FW_MAKE_FLAGS) $(SITTIM_FLAGS) -j$$(nproc)

# fw_jump 同样内嵌 sittim.bin (firmware/objects.mk _ENCLAVE_DEFAULT),
$(FW_BUILD_DIR)/fw_jump.elf: $(SITTIM_BIN) $(FW_SRC_STAMP) $(FW_CFG_STAMP) | fw-src-check
	$(MAKE) -C $(FW_SRC_DIR) distclean
	$(MAKE) -C $(FW_SRC_DIR) $(FW_JUMP_FLAGS) $(SITTIM_FLAGS) -j$$(nproc)

# 将 opensbi 构建产物复制到 tests/ 目录, 供模拟器加载
# 当构建产物比 tests/ 中的副本更新时自动触发
$(fw_payload): $(FW_BUILD_DIR)/fw_payload.elf
	@mkdir -p $(elf_dir)
	cp $(FW_BUILD_DIR)/fw_payload.elf $(fw_payload)
	cp $(FW_BUILD_DIR)/fw_jump.elf $(fw_jump)
	cp $(FW_BUILD_DIR)/fw_dynamic.elf $(fw_dynamic)
	@echo "copied firmware: $(fw_payload)"

$(fw_payload_linux): $(SITTIM_BIN) $(FW_SRC_STAMP) $(FW_CFG_STAMP) | fw-src-check
	@echo "build opensbi and Linux..."
	$(MAKE) -C $(FW_SRC_DIR) distclean $(FW_MAKE_FLAGS) $(SITTIM_FLAGS) \
		FW_PAYLOAD_PATH=$(realpath $(LINUX_IMG))
	$(MAKE) -C $(FW_SRC_DIR) $(FW_MAKE_FLAGS) $(SITTIM_FLAGS) \
		FW_PAYLOAD_PATH=$(realpath $(LINUX_IMG)) -j$$(nproc)
	@mkdir -p $(elf_dir)
	cp $(FW_BUILD_DIR)/fw_payload.elf $(fw_payload_linux)
	cp $(FW_BUILD_DIR)/fw_payload.bin $(fw_payload_linux:.elf=.bin)
	@echo "copy $(fw_payload_linux) as bootstrap payload"

build-fw: $(FW_BUILD_DIR)/fw_payload.elf
phony += build-fw
else
# 仅使用 bsp/firm/opensbi: 不嵌入 sittim, 直接构建标准固件.
$(FW_BUILD_DIR)/fw_jump.elf: $(FW_SRC_STAMP) | fw-src-check
	$(MAKE) -C $(FW_SRC_DIR) distclean
	$(MAKE) -C $(FW_SRC_DIR) $(FW_STANDARD_JUMP_FLAGS) -j$$(nproc)

$(fw_payload_linux): $(FW_SRC_STAMP) | fw-src-check
	@echo "build standard opensbi with embedded Linux..."
	$(MAKE) -C $(FW_SRC_DIR) distclean
	$(MAKE) -C $(FW_SRC_DIR) $(FW_STANDARD_PAYLOAD_FLAGS) \
		FW_PAYLOAD_PATH=$(realpath $(LINUX_IMG)) -j$$(nproc)
	@mkdir -p $(elf_dir)
	cp $(FW_BUILD_DIR)/fw_payload.elf $(fw_payload_linux)
	cp $(FW_BUILD_DIR)/fw_payload.bin $(fw_payload_linux:.elf=.bin)
	@echo "copy $(fw_payload_linux) as bootstrap payload"
endif

$(fw_jump): $(FW_BUILD_DIR)/fw_jump.elf
	@mkdir -p $(elf_dir)
	cp $(FW_BUILD_DIR)/fw_jump.elf $(fw_jump)
	@echo "copied firmware: $(fw_jump)"

build-fw-jump: $(fw_jump)
phony += build-fw-jump

ifeq ($(FW_IS_CUSTOM),1)
# 依赖固件产物, 保证启动模拟器前固件已构建完成
kei-sav: $(fw_payload)
	$(MAKE) -C bsp/firm/kei-boot kei-sav
phony += kei-sav
endif

build-fw-linux: $(fw_payload_linux)
phony += build-fw-linux

SYM_EXPORT_SPECS = \
	$(fw_jump):fw-jump \
	$(fw_payload_linux):fw-linux \
	$(elf_dir)/kernel.elf:kernel \
	$(elf_dir)/kernel_ab.elf:kernel-ab \
	$(elf_dir)/lottery_boot.elf:kernel-lottery \
	$(elf_dir)/u_mode_run_fib.elf:kernel-u-mode-fib \
	$(LINUX_VMLINUX):vmlinux

ifeq ($(FW_IS_CUSTOM),1)
SYM_EXPORT_SPECS += \
	$(fw_payload):fw-payload \
	$(fw_dynamic):fw-dynamic \
	bsp/firm/kei-boot/kei.sav.elf:kei-sav \
	$(SITTIM_DIR)/target/riscv64imac-unknown-none-elf/release/sittim:sittim
endif

sym-export:
	@tools/gen/export_symbols.sh $(sym_dir) $(SYM_EXPORT_SPECS) bsp/eval-suites/fn_apps/bin:app-
phony += sym-export

# ---- initramfs 打包 debootstrap 目录下生成cpio与gzip ----
$(INITRAMFS):
	@tools/gen/build_initramfs.sh $(ROOTFS_DIR) $(INITRAMFS)

build-initramfs: $(INITRAMFS)
phony += build-initramfs


# 用 tools/gen/dump_dtb.py 构造平台预设dtb二进制文件，
# 再用 dtc 还原为人类可读的 build/emu.dts。
gen-dtb: __pyenv-check
	@mkdir -p $(bins_dir)
	PYTHONPATH=$(CURDIR) uv run python tools/gen/dump_dtb.py $(bins_dir)/emu.dtb
	dtc -I dtb -O dts $(bins_dir)/emu.dtb -o $(bins_dir)/emu.dts
	@echo "  -> $(bins_dir)/emu.dtb + $(bins_dir)/emu.dts"
phony += gen-dtb

$(PROTO_LOADER_INIT): bsp/trig_proto/loader.c bsp/trig_proto/endpoint_common.h
	@mkdir -p $(PROTO_PAYLOAD_DIR)
	@$(PROTO_CROSS_COMPILE)gcc -static -O2 -Wall -Wextra \
		-D_DEFAULT_SOURCE $< -o $@

$(PROTO_LOADER_INITRD): $(PROTO_LOADER_INIT)
	@mkdir -p $(PROTO_PAYLOAD_DIR)/stage-loader
	@cp $(PROTO_LOADER_INIT) $(PROTO_PAYLOAD_DIR)/stage-loader/init
	@cd $(PROTO_PAYLOAD_DIR)/stage-loader && find . -print0 | \
		cpio --quiet --null -o -H newc | gzip -9 > ../$(notdir $@)

ifneq ($(filter $(PROTOCOL),$(ETH_PROTOCOLS)),)
$(PROTO_TX_PAYLOAD): FORCE
	@$(MAKE) --no-print-directory -C bsp/trig_proto/ethernet tx-payload BYTES=$(PROTO_BYTES) CHUNK_SIZE=$(PROTO_CHUNK_SIZE) \
		LAYER=$(PROTOCOL) OUT=$(PROTO_PAYLOAD_DIR) \
		TX_MAC=$(PROTO_TX_MAC) RX_MAC=$(PROTO_RX_MAC) \
		TX_IP=$(PROTO_TX_IP) RX_IP=$(PROTO_RX_IP) \
		NETMASK=$(PROTO_NETMASK)

$(PROTO_RX_PAYLOAD): FORCE
	@$(MAKE) --no-print-directory -C bsp/trig_proto/ethernet rx-payload BYTES=$(PROTO_BYTES) CHUNK_SIZE=$(PROTO_CHUNK_SIZE) \
		LAYER=$(PROTOCOL) OUT=$(PROTO_PAYLOAD_DIR) \
		TX_MAC=$(PROTO_TX_MAC) RX_MAC=$(PROTO_RX_MAC) \
		TX_IP=$(PROTO_TX_IP) RX_IP=$(PROTO_RX_IP) \
		NETMASK=$(PROTO_NETMASK)
else
$(PROTO_TX_PAYLOAD): FORCE
	@$(MAKE) --no-print-directory -C bsp/trig_proto/$(PROTOCOL) tx-payload \
		BYTES=$(PROTO_BYTES) CHUNK_SIZE=$(PROTO_CHUNK_SIZE) OUT=$(PROTO_PAYLOAD_DIR) \
		TX_MAC=$(PROTO_TX_MAC) RX_MAC=$(PROTO_RX_MAC)

$(PROTO_RX_PAYLOAD): FORCE
	@$(MAKE) --no-print-directory -C bsp/trig_proto/$(PROTOCOL) rx-payload \
		BYTES=$(PROTO_BYTES) CHUNK_SIZE=$(PROTO_CHUNK_SIZE) OUT=$(PROTO_PAYLOAD_DIR) \
		TX_MAC=$(PROTO_TX_MAC) RX_MAC=$(PROTO_RX_MAC)
endif

$(UBOOT_CONFIG_STAMP): $(UBOOT_CONFIG)
	@mkdir -p $(dir $@)
	@test -f $(UBOOT_DIR)/Makefile || { \
		echo "缺少 U-Boot 子模块: $(UBOOT_DIR)"; exit 1; }
	$(MAKE) -C $(UBOOT_DIR) $(UBOOT_DEFCONFIG)
	$(UBOOT_DIR)/scripts/kconfig/merge_config.sh -m -O $(UBOOT_DIR) \
		$(UBOOT_DIR)/.config $(UBOOT_CONFIG)
	$(MAKE) -C $(UBOOT_DIR) olddefconfig
	@touch $@

$(UBOOT_BIN): $(UBOOT_CONFIG_STAMP)
	$(MAKE) -C $(UBOOT_DIR) -j$$(nproc) \
		CROSS_COMPILE=$(UBOOT_CROSS_COMPILE)

# 显式重建 U-Boot.
build-uboot: $(UBOOT_CONFIG_STAMP)
	$(MAKE) -C $(UBOOT_DIR) -j$$(nproc) \
		CROSS_COMPILE=$(UBOOT_CROSS_COMPILE)
phony += build-uboot


UBOOT_FW_SRC_STAMP = $(bins_dir)/proto_diff/uboot_fw_src.stamp
$(UBOOT_FW_SRC_STAMP): FORCE
	@mkdir -p $(dir $@)
	@tmp=$@.$$$$.tmp; find $(UBOOT_FW_SRC_DIR)/firmware \
		$(UBOOT_FW_SRC_DIR)/lib $(UBOOT_FW_SRC_DIR)/include \
		$(UBOOT_FW_SRC_DIR)/platform -type f -print0 2>/dev/null | \
		sort -z | xargs -0 -r sha256sum > "$$tmp"; \
	cmp -s "$$tmp" "$@" 2>/dev/null && rm -f "$$tmp" || mv -f "$$tmp" "$@"

$(UBOOT_FW_JUMP_ELF): $(UBOOT_FW_SRC_STAMP)
	$(MAKE) -C $(UBOOT_FW_SRC_DIR) O=$(UBOOT_FW_BUILD_DIR) \
		$(UBOOT_FW_FLAGS) -j$$(nproc)

$(UBOOT_FW_JUMP): $(UBOOT_FW_JUMP_ELF)
	@mkdir -p $(elf_dir)
	cp $< $@
	@echo "copied firmware: $@"

build-fw-uboot: $(UBOOT_FW_JUMP)
phony += build-fw-uboot


$(FREEBSD_DISK):
	@FREEBSD_OBJ=$(abspath $(FREEBSD_OBJ)) \
		FREEBSD_DISK=$(FREEBSD_DISK) FREEBSD_JOBS=$(FREEBSD_BUILD_JOBS) \
		FREEBSD_ROOT_RW=$(FREEBSD_ROOT_RW) \
		FREEBSD_BOOT_SHELL=$(FREEBSD_BOOT_SHELL) \
		FREEBSD_IMAGE_ONLY=$(FREEBSD_IMAGE_ONLY) \
		FORCE=$(FORCE) \
		bash $(FREEBSD_BUILD_SCRIPT)

sym-export-freebsd: $(FREEBSD_DISK) $(FREEBSD_BOOT_DEPS)
	@tools/gen/export_symbols.sh $(sym_dir) \
		"$(FREEBSD_SYM_KERNEL):bsd-kernel" \
		"$(UBOOT_DIR)/u-boot:bsd-uboot" \
		"$(UBOOT_FW_JUMP):bsd-opensbi"
phony += sym-export-freebsd

build-freebsd: $(FREEBSD_DISK) sym-export-freebsd
phony += build-freebsd
