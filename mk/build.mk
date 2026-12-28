# build.mk — 加速执行库、固件、initramfs 与符号导出.

# 由 Rust 侧 LLVM IR 的 DI 元数据生成 pyremu/lib/ffi_spec.json 与
# defs_gen.py. 生成物不入版本库; 修改 #[repr(C)] 结构体或 #[no_mangle]
# 导出的函数之后重跑本目标.
ffi-defs: __uv-check
	@uv run python $(native_dir)/defs_aux.py
phony += ffi-defs

config_gen_rs = $(native_dir)/cpu/src/configs_gen.rs

# 由 mk/ 下的配置生成 Rust 常量定义
$(config_gen_rs): $(wildcard mk/*-defs.mk) FORCE
	@mkdir -p $(dir $@)
	@PYTHONPATH=. uv run --quiet python tools/gen/render_rust_configs.py

# 变体构建参数变化时强制重建 native .so.
native_flags_stamp = $(native_dir)/target/native_flags.stamp
native_trace_flag = $(if $(filter 1,$(PYREMU_EXEC_TRACE)),--features trace)

$(native_flags_stamp): FORCE
	@mkdir -p $(@D)
	@tmp=$@.$$$$.tmp; printf '%s\n' '$(native_trace_flag)' > "$$tmp"; \
	cmp -s "$$tmp" "$@" 2>/dev/null && rm -f "$$tmp" || mv -f "$$tmp" "$@"

$(native_so): $(native_src) $(config_gen_rs) $(native_flags_stamp)
	@$(MAKE) -C pyremu
	cargo build --release --manifest-path $(native_dir)/Cargo.toml --workspace \
		$(cargo_flags) $(native_trace_flag)
	install -m 755 $(native_dir)/target/release/libdecode.so $(native_so)
	install -m 755 $(native_dir)/target/release/libtermio.so $(termio_so)
	@$(MAKE) --no-print-directory ffi-defs
	@echo "libdecode.so and libtermio.so have built"

########## 依赖构建项

# 加速执行库
build-native: $(native_so)
phony += build-native


# 各项以 ?= 给出默认值, 命令行覆盖优先生效.
ifeq ($(tee_is_custom),1)
include $(sittim_dir)/config.mk
sittim_cfg_vars := $(shell sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)[[:space:]]*?=.*/\1/p' $(sittim_dir)/config.mk)
sittim_cfg_vars += CARGO_FLAGS
sittim_cfg_stamp = $(tee_fw_stamp_dir)/sittim_cfg.stamp
$(sittim_cfg_stamp): FORCE
	@mkdir -p $(dir $@)
	@tmp=$@.$$$$.tmp; printf '%s\n' $(foreach v,$(sittim_cfg_vars),$(v)=$($(v))) > "$$tmp"; \
	cmp -s "$$tmp" "$@" 2>/dev/null && rm -f "$$tmp" || mv -f "$$tmp" "$@"

sittim_src_deps := $(shell find $(sittim_dir)/src -type f 2>/dev/null)
sittim_src_deps += $(sittim_dir)/config.mk
sittim_src_deps += $(sittim_dir)/Makefile
sittim_src_deps += $(sittim_dir)/link.ld.S
sittim_src_deps += $(sittim_dir)/Cargo.toml
sittim_src_deps += $(sittim_dir)/Cargo.lock
sittim_src_deps += $(sittim_dir)/.cargo/config.toml

# sittim 的 config.mk 不包含根目录的配置文件, 平台级取值在此经命令行传入: 经本文件构建
# 时采用 mk/ 下的取值, 单独在 bsp/sittim 下构建时采用其 config.mk 的默认值.
$(sittim_bin): $(sittim_src_deps) $(sittim_cfg_stamp)
	$(MAKE) -C $(sittim_dir) build \
	TIMER_FREQ=$(TIMER_FREQ) \
	UART_BASE=$(UART_BASE)

build-sittim: $(sittim_bin)
phony += build-sittim
endif


# fw_basic_flag 变化时强制重新构建
fw_cfg_stamp = $(fw_stamp_dir)/fw_cfg.stamp
$(fw_cfg_stamp): FORCE
	@if [ "$(tee_is_custom)" = 1 ] && [ -z "$(strip $(PHYS_MEM_END))" ]; then \
		echo "错误: TEE=1 需要 PHYS_MEM_END=<平台可达的最大物理地址上界>, 例如 0x180000000" >&2; \
		exit 2; \
	fi
	@mkdir -p $(dir $@)
	@tmp=$@.$$$$.tmp; printf '%s\n' $(fw_basic_flag) > "$$tmp"; \
	cmp -s "$$tmp" "$@" 2>/dev/null && rm -f "$$tmp" || mv -f "$$tmp" "$@"

# 固件源码清单以内容时间戳表示. 顶层 make 不再把数千个源文件列为前提,
# 避免解析隐式规则时为它们搜索. 时间戳文件在构建固件时才刷新.
fw_src_stamp = $(fw_stamp_dir)/fw_src.stamp
$(fw_src_stamp): FORCE
	@mkdir -p $(dir $@)
	@tmp=$@.$$$$.tmp; find $(fw_src_find) -type f -print0 2>/dev/null | \
		sort -z | xargs -0 -r sha256sum > "$$tmp"; \
	cmp -s "$$tmp" "$@" 2>/dev/null && rm -f "$$tmp" || mv -f "$$tmp" "$@"

fw_build_deps = $(fw_src_stamp) $(fw_cfg_stamp) $(fw_sittim_deps)

# 将 opensbi 构建产物复制到输出目录, 供模拟器加载
$(fw_build_dir)/fw_payload.elf: $(fw_build_deps) | fw-src-check
	@$(MAKE) --no-print-directory fw-distclean
	@$(MAKE) --no-print-directory fw-build-payload

$(fw_build_dir)/fw_jump.elf: $(fw_build_deps) | fw-src-check
	@$(MAKE) --no-print-directory fw-distclean
	@$(MAKE) --no-print-directory fw-build-jump

$(fw_payload_active): $(fw_build_dir)/fw_payload.elf
	@$(MAKE) --no-print-directory fw-copy-payload

$(fw_payload_linux_active): $(fw_build_deps) | fw-src-check
	@echo "build opensbi and Linux..."
	@$(MAKE) --no-print-directory fw-payload-distclean
	@$(MAKE) --no-print-directory fw-build-linux
	@$(MAKE) --no-print-directory fw-copy-linux

$(fw_jump_active): $(fw_build_dir)/fw_jump.elf
	@$(MAKE) --no-print-directory fw-copy-jump

ifeq ($(tee_is_custom),1)
build-fw: $(fw_build_dir)/fw_payload.elf
phony += build-fw
endif

build-fw-jump: $(fw_jump_active)
phony += build-fw-jump

ifeq ($(tee_is_custom),1)
# 依赖固件产物, 保证启动模拟器前固件已构建完成
kei-sav: $(fw_payload_active)
	$(MAKE) -C bsp/firm/kei-boot kei-sav firmbin_dir=$(abspath $(dir $(kei-sav)))
phony += kei-sav
endif

build-fw-linux: $(fw_payload_linux_active)
phony += build-fw-linux

sym_export_specs = \
	$(fw_jump_active):fw-jump \
	$(fw_payload_linux_active):fw-linux \
	$(elf_dir)/kernel.elf:kernel \
	$(elf_dir)/kernel_ab.elf:kernel-ab \
	$(elf_dir)/lottery_boot.elf:kernel-lottery \
	$(elf_dir)/u_mode_run_fib.elf:kernel-u-mode-fib \
	$(linux_vmlinux):vmlinux

ifeq ($(tee_is_custom),1)
sym_export_specs += \
	$(fw_payload_active):fw-payload \
	$(fw_dynamic_active):fw-dynamic \
	bsp/firm/kei-boot/kei.sav.elf:kei-sav \
	$(sittim_dir)/target/riscv64imac-unknown-none-elf/release/sittim:sittim
endif

sym-export:
	@tools/gen/export_symbols.sh $(sym_dir) $(sym_export_specs) bsp/eval-suites/fn_apps/bin:app-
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

$(proto_loader_init): bsp/trig_proto/loader.c bsp/trig_proto/endpoint_common.h
	@mkdir -p $(proto_payload_dir)
	@$(PROTO_CROSS_COMPILE)gcc -static -O2 -Wall -Wextra \
		-D_DEFAULT_SOURCE $< -o $@

$(proto_loader_initrd): $(proto_loader_init)
	@mkdir -p $(proto_payload_dir)/stage-loader
	@cp $(proto_loader_init) $(proto_payload_dir)/stage-loader/init
	@cd $(proto_payload_dir)/stage-loader && find . -print0 | \
		cpio --quiet --null -o -H newc | gzip -9 > ../$(notdir $@)

$(FREEBSD_PROTO_LOADER): bsp/trig_proto/loader.c bsp/trig_proto/endpoint_common.h
	@mkdir -p $(proto_payload_dir)
	@$(FREEBSD_CROSS_BINDIR)/clang --target=riscv64-unknown-freebsd \
		--sysroot=$(freebsd_machine_obj)/tmp -fuse-ld=lld -static \
		-O2 -Wall -Wextra -D_DEFAULT_SOURCE \
		-DRESULT_DEVICE='"/dev/vtbd1"' $< -o $@

$(FREEBSD_PROTO_DISK): $(FREEBSD_PROTO_LOADER)
	@FREEBSD_OBJ=$(abspath $(FREEBSD_OBJ)) \
		FREEBSD_DISK=$(FREEBSD_PROTO_DISK) \
		FREEBSD_PROTO_LOADER=$(abspath $(FREEBSD_PROTO_LOADER)) \
		FREEBSD_IMAGE_ONLY=1 FREEBSD_ROOT_RW=0 FREEBSD_BOOT_SHELL=0 \
		FREEBSD_KERNEL_CONFIG=$(FREEBSD_KERNEL_CONFIG) \
		FORCE=1 \
		bash $(FREEBSD_BUILD_SCRIPT)

ifneq ($(filter $(PROTOCOL),$(eth_protocols)),)
$(proto_tx_payload): FORCE
	@$(MAKE) --no-print-directory -C bsp/trig_proto/ethernet tx-payload BYTES=$(PROTO_BYTES) CHUNK_SIZE=$(PROTO_CHUNK_SIZE) \
		LAYER=$(PROTOCOL) OUT=$(proto_payload_dir) OS=$(PROTO_TX_OS) \
		FREEBSD_CROSS_BINDIR=$(FREEBSD_CROSS_BINDIR) \
		FREEBSD_SYSROOT=$(freebsd_machine_obj)/tmp \
		TX_MAC=$(PROTO_TX_MAC) RX_MAC=$(PROTO_RX_MAC) \
		TX_IP=$(PROTO_TX_IP) RX_IP=$(PROTO_RX_IP) \
		NETMASK=$(PROTO_NETMASK)

$(proto_rx_payload): FORCE
	@$(MAKE) --no-print-directory -C bsp/trig_proto/ethernet rx-payload BYTES=$(PROTO_BYTES) CHUNK_SIZE=$(PROTO_CHUNK_SIZE) \
		LAYER=$(PROTOCOL) OUT=$(proto_payload_dir) OS=$(PROTO_RX_OS) \
		FREEBSD_CROSS_BINDIR=$(FREEBSD_CROSS_BINDIR) \
		FREEBSD_SYSROOT=$(freebsd_machine_obj)/tmp \
		TX_MAC=$(PROTO_TX_MAC) RX_MAC=$(PROTO_RX_MAC) \
		TX_IP=$(PROTO_TX_IP) RX_IP=$(PROTO_RX_IP) \
		NETMASK=$(PROTO_NETMASK)
else
$(proto_tx_payload): FORCE
	@$(MAKE) --no-print-directory -C bsp/trig_proto/$(PROTOCOL) tx-payload \
		BYTES=$(PROTO_BYTES) CHUNK_SIZE=$(PROTO_CHUNK_SIZE) OUT=$(proto_payload_dir) \
		TX_MAC=$(PROTO_TX_MAC) RX_MAC=$(PROTO_RX_MAC)

$(proto_rx_payload): FORCE
	@$(MAKE) --no-print-directory -C bsp/trig_proto/$(PROTOCOL) rx-payload \
		BYTES=$(PROTO_BYTES) CHUNK_SIZE=$(PROTO_CHUNK_SIZE) OUT=$(proto_payload_dir) \
		TX_MAC=$(PROTO_TX_MAC) RX_MAC=$(PROTO_RX_MAC)
endif

$(uboot_config_stamp): $(uboot_config)
	@mkdir -p $(dir $@)
	@test -f $(uboot_dir)/Makefile || { \
		echo "缺少 U-Boot 子模块: $(uboot_dir)"; exit 1; }
	$(MAKE) -C $(uboot_dir) $(uboot_defconfig)
	$(uboot_dir)/scripts/kconfig/merge_config.sh -m -O $(uboot_dir) \
		$(uboot_dir)/.config $(uboot_config)
	$(MAKE) -C $(uboot_dir) olddefconfig
	@touch $@

$(uboot_bin): $(uboot_config_stamp)
	$(MAKE) -C $(uboot_dir) \
		CROSS_COMPILE=$(uboot_cross_compile) -j4

# 显式重建 U-Boot.
build-uboot: $(uboot_config_stamp)
	$(MAKE) -C $(uboot_dir) \
		CROSS_COMPILE=$(uboot_cross_compile)
phony += build-uboot


uboot_fw_src_stamp = $(bins_dir)/proto_diff/uboot_fw_src.stamp
$(uboot_fw_src_stamp): FORCE
	@mkdir -p $(dir $@)
	@tmp=$@.$$$$.tmp; find $(uboot_fw_src_dir)/firmware \
		$(uboot_fw_src_dir)/lib $(uboot_fw_src_dir)/include \
		$(uboot_fw_src_dir)/platform -type f -print0 2>/dev/null | \
		sort -z | xargs -0 -r sha256sum > "$$tmp"; \
	cmp -s "$$tmp" "$@" 2>/dev/null && rm -f "$$tmp" || mv -f "$$tmp" "$@"

$(uboot_fw_jump_elf): $(uboot_fw_src_stamp)
	$(MAKE) -C $(uboot_fw_src_dir) O=$(uboot_fw_build_dir) \
		$(uboot_fw_flags) -j4

$(uboot_fw_jump): $(uboot_fw_jump_elf)
	@mkdir -p $(elf_dir)
	cp $< $@
	@echo "copied firmware: $@"

build-fw-uboot: $(uboot_fw_jump)
phony += build-fw-uboot


$(FREEBSD_DISK):
	@FREEBSD_OBJ=$(abspath $(FREEBSD_OBJ)) \
		FREEBSD_DISK=$(FREEBSD_DISK) FREEBSD_JOBS=$(FREEBSD_BUILD_JOBS) \
		FREEBSD_ROOT_RW=$(FREEBSD_ROOT_RW) \
		FREEBSD_BOOT_SHELL=$(FREEBSD_BOOT_SHELL) \
		FREEBSD_IMAGE_ONLY=$(FREEBSD_IMAGE_ONLY) \
		FREEBSD_KERNEL_CONFIG=$(FREEBSD_KERNEL_CONFIG) \
		FORCE=$(FORCE) \
		bash $(FREEBSD_BUILD_SCRIPT)

sym-export-freebsd: $(FREEBSD_DISK) $(freebsd_boot_deps)
	@tools/gen/export_symbols.sh $(sym_dir) \
		"$(freebsd_sym_kernel):bsd-kernel" \
		"$(uboot_dir)/u-boot:bsd-uboot" \
		"$(uboot_fw_jump):bsd-opensbi"
phony += sym-export-freebsd

build-freebsd: $(FREEBSD_DISK) sym-export-freebsd
phony += build-freebsd
