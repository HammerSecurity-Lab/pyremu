# sbi.mk — opensbi 的编译与链接参数

# 源码目录与构建输出目录, 两者都可由命令行或环境变量给出.
# 默认使用 bsp/firm/opensbi 的标准固件; TEE=1 时由 tee-build.mk 改用 custom-opensbi.
fw_src_dir     ?= $(bsp_dir)/firm/opensbi
fw_build_dir   ?= $(fw_src_dir)/build/platform/generic/firmware

# 编译固件所需的源码组件
fw_src_components  = Makefile firmware lib include platform Kconfig scripts
fw_src_paths       = $(addprefix $(fw_src_dir)/,$(fw_src_components))
fw_src_missing     = $(filter-out $(wildcard $(fw_src_paths)),$(fw_src_paths))
fw_src_missing_name = $(patsubst $(fw_src_dir)/%,%,$(fw_src_missing))

# 拷贝到 $(elf_dir) 的固件产物
fw_payload     = $(elf_dir)/opensbi_fw_payload.elf
fw_jump        = $(elf_dir)/opensbi_fw_jump.elf
fw_dynamic     = $(elf_dir)/opensbi_fw_dynamic.elf
# 内嵌 Linux 内核的 fw_payload
fw_payload_linux = $(elf_dir)/opensbi_fw_payload_linux.elf

# 全量编译 opensbi.
# 依赖:
#   - Rust S-mode runtime (嵌入 .sittim 段)
#   - opensbi 自身全部源码, 以及顶层的 ext-configs.mk
# 源文件清单由 mk/build.mk 的内容戳 FW_SRC_STAMP 跟踪.

# 标准 OpenSBI 的构建参数
# 不传 custom-opensbi 的 CONFIG_* 扩展项.
fw_cross_compile ?= riscv64-linux-gnu-
fw_platform_flags = PLATFORM=generic
fw_platform_flags += PLATFORM_RISCV_XLEN=64
fw_platform_flags += PLATFORM_RISCV_ABI=lp64
fw_platform_flags += CROSS_COMPILE=$(fw_cross_compile)
fw_standard_jump_flags = $(fw_platform_flags)
fw_standard_jump_flags += FW_JUMP=y
fw_standard_jump_flags += FW_JUMP_ADDR=$(KERNEL_LOAD_ADDR)
fw_standard_jump_flags += FW_JUMP_OFFSET=0x400000
fw_standard_jump_flags += FW_TEXT_START=0x80000000
fw_standard_payload_flags = $(fw_platform_flags)
fw_standard_payload_flags += FW_PAYLOAD=y
fw_standard_payload_flags += FW_TEXT_START=0x80000000

# 参数覆盖 opensbi 默认值, 确保确定性构建
fw_basic_flag  = PLATFORM=generic
fw_basic_flag += PLATFORM_RISCV_XLEN=64
fw_basic_flag += PLATFORM_RISCV_ABI=lp64
# fw_basic_flag += FW_SKIP_BSS_ZERO=1
