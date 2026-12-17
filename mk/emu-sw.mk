# emu-sw.mk — 以模拟器启动固件与 Linux 的目标.

########## 主要功能项
ifeq ($(FW_IS_CUSTOM),1)
BOOT_DEPS = kei-sav
BOOT_ARGS = $(zsbl_args)
else
BOOT_DEPS =
BOOT_ARGS =
endif

# 完整依赖链: Rust 编译、固件编译、拷贝、kei.sav、模拟器
ifeq ($(FW_IS_CUSTOM),1)
emu: kei-sav __configs-gen __pyenv-check
	@$(MAKE) --no-print-directory sym-export
	uv run python -m pyremu.debugger --hart-logs=output/ $(pyargs)
else
emu:
	@echo "error: emu requires TEE=1 (custom-opensbi and kei-boot);"
	@echo "       use emu-linux-sh for standard OpenSBI"
	@false
endif
phony += emu

# fw_payload 模式，嵌入的是剥离符号了的vmlinux
emu-linux-payload: $(BOOT_DEPS) $(fw_payload_linux) __configs-gen __pyenv-check
	@$(MAKE) --no-print-directory sym-export
	uv run python -m pyremu.debugger \
		--hart-logs=output/ \
		--ram-base=0x80000000 \
		--ram-size 512M $(BOOT_ARGS) \
		--harts=$(NUM_HARTS) $(fw_payload_linux)
phony += emu-linux-payload

# 启动linux并调试整个调试系统与试验环境
emu-linux-sh: $(BOOT_DEPS) $(fw_jump) build-native __pyenv-check __configs-gen
	@$(MAKE) -C pyremu
	@$(MAKE) --no-print-directory sym-export
	PYTHON_GIL=0 uv run python -m pyremu.debugger \
		--hart-logs=output/ \
		--ram-base=0x80000000 \
		--ram-size=$(LINUX_BOOT_RAM_MB)M \
		--rom-base=$(ROM_BASE) \
		--rom-size=$(ROM_SIZE) \
		$(BOOT_ARGS) \
		--kernel=$(LINUX_IMG) \
		--sym-dir=$(abspath $(sym_dir)) \
		--fdt-addr=-1 \
		$(chip_dts_arg) \
		$(disk_args) \
		$(initrd_args) \
		$(bootargs_arg) \
		--harts=$(NUM_HARTS) \
		$(fw_jump)
phony += emu-linux-sh

emu-freebsd: $(FREEBSD_BOOT_DEPS) $(FREEBSD_DISK) build-native \
		__pyenv-check __configs-gen sym-export-freebsd
	@bash $(FREEBSD_BOOT_CHECK) \
		--boot-loader=$(BOOT_LOADER) \
		--disk=$(FREEBSD_DISK) \
		--uboot=$(UBOOT_BIN) \
		--firmware=$(UBOOT_FW_JUMP)
	@$(MAKE) -C pyremu
	PYTHON_GIL=0 uv run python -m pyremu.debugger \
		--hart-logs=output/ \
		--ram-base=0x80000000 \
		--ram-size=$(FREEBSD_RAM_MB)M \
		--rom-base=$(ROM_BASE) \
		--rom-size=$(ROM_SIZE) \
		$(FREEBSD_BOOT_ARGS) \
		--fdt-addr=-1 \
		--disk=$(FREEBSD_DISK) \
		--need-reserved-memory=$(FREEBSD_RESERVED_MEM) \
		--sym-dir=$(abspath $(sym_dir)) \
		--harts=$(FREEBSD_HARTS) \
		$(FREEBSD_BOOT_FW)
phony += emu-freebsd
