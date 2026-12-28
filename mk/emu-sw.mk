# emu-sw.mk — 以模拟器启动固件与 Linux 的目标.

########## 主要功能项
ifeq ($(tee_is_custom),1)
boot_deps = kei-sav
boot_args = $(zsbl_args)
else
boot_deps =
boot_args =
endif

# 各启动目标传给模拟器的 --ram-size 与 SBI 的 PHYS_MEM_END 取同一主存上界.
emu_ram_end := $(shell printf '0x%x' $$(( $(RAM_BASE) + $(emu_ram_mb) * 1048576 )))
emu_linux_sh_ram_end := $(shell printf '0x%x' $$(( $(RAM_BASE) + $(LINUX_BOOT_RAM_MB) * 1048576 )))
emu_freebsd_ram_end := $(shell printf '0x%x' $$(( $(RAM_BASE) + $(FREEBSD_RAM_MB) * 1048576 )))
emu_linux_payload_ram_end := $(shell printf '0x%x' $$(( $(RAM_BASE) + 512 * 1048576 )))

# 完整依赖链: Rust 编译、固件编译、拷贝、kei.sav、模拟器
ifeq ($(tee_is_custom),1)
emu: PHYS_MEM_END := $(emu_ram_end)
emu: kei-sav __configs-gen __pyenv-check
	@$(MAKE) --no-print-directory sym-export
	@$(release_make_lock)
	uv run python -m pyremu.debugger --hart-logs=output/ $(pyargs)
else
emu:
	@echo "error: emu requires TEE=1 (custom-opensbi and kei-boot);"
	@echo "       use emu-linux-sh for standard OpenSBI"
	@false
endif
phony += emu

# fw_payload 模式，嵌入的是剥离符号了的vmlinux
emu-linux-payload: PHYS_MEM_END := $(emu_linux_payload_ram_end)
emu-linux-payload: $(boot_deps) $(fw_payload_linux_active) __configs-gen __pyenv-check
	@$(MAKE) --no-print-directory sym-export
	@$(release_make_lock)
	uv run python -m pyremu.debugger \
		--hart-logs=output/ \
		--ram-base=$(RAM_BASE) \
		--ram-size 512M $(boot_args) \
		--harts=$(NUM_HARTS) $(fw_payload_linux_active)
phony += emu-linux-payload

# 启动linux并调试整个调试系统与试验环境
emu-linux-sh: PHYS_MEM_END := $(emu_linux_sh_ram_end)
emu-linux-sh: $(boot_deps) $(fw_jump_active) build-native __pyenv-check __configs-gen
	@$(MAKE) -C pyremu
	@$(MAKE) --no-print-directory sym-export
	@$(release_make_lock)
	PYTHON_GIL=0 uv run python -m pyremu.debugger \
		--hart-logs=output/ \
		--ram-base=$(RAM_BASE) \
		--ram-size=$(LINUX_BOOT_RAM_MB)M \
		--rom-base=$(ROM_BASE) \
		--rom-size=$(ROM_SIZE) \
		$(boot_args) \
		--kernel=$(linux_img) \
		--sym-dir=$(abspath $(sym_dir)) \
		--fdt-addr=-1 \
		$(chip_dts_arg) \
		$(disk_args) \
		$(initrd_args) \
		$(bootargs_arg) \
		--harts=$(NUM_HARTS) \
		$(fw_jump_active)
phony += emu-linux-sh

emu-freebsd: PHYS_MEM_END := $(emu_freebsd_ram_end)
emu-freebsd: $(freebsd_boot_deps) $(FREEBSD_DISK) build-native \
		__pyenv-check __configs-gen sym-export-freebsd
	@bash $(FREEBSD_BOOT_CHECK) \
		--boot-loader=$(BOOT_LOADER) \
		--disk=$(FREEBSD_DISK) \
		--uboot=$(uboot_bin) \
		--firmware=$(uboot_fw_jump)
	@$(MAKE) -C pyremu
	@$(release_make_lock)
	PYTHON_GIL=0 uv run python -m pyremu.debugger \
		--hart-logs=output/ \
		--ram-base=$(RAM_BASE) \
		--ram-size=$(FREEBSD_RAM_MB)M \
		--rom-base=$(ROM_BASE) \
		--rom-size=$(ROM_SIZE) \
		$(freebsd_boot_args) \
		--fdt-addr=-1 \
		--disk=$(FREEBSD_DISK) \
		--need-reserved-memory=$(freebsd_reserved_mem) \
		--sym-dir=$(abspath $(sym_dir)) \
		--harts=$(FREEBSD_HARTS) \
		$(freebsd_boot_fw)
phony += emu-freebsd
