# sbi.mk — opensbi 的编译与链接参数

# 源码目录与构建输出目录, 两者都可由命令行或环境变量给出.
# 默认使用 bsp/firm/opensbi 的标准固件; TEE=1 时由 tee.mk 改用 custom-opensbi.
FW_SRC_DIR     ?= $(bsp_dir)/firm/opensbi
FW_BUILD_DIR   ?= $(FW_SRC_DIR)/build/platform/generic/firmware
# 使用 custom-opensbi 时才会嵌入 sittim 与飞地扩展.
FW_IS_CUSTOM   ?= $(if $(filter custom-opensbi,$(notdir $(FW_SRC_DIR))),1,0)

# 编译固件所需的源码组件
fw_src_components  = Makefile firmware lib include platform Kconfig scripts
fw_src_paths       = $(addprefix $(FW_SRC_DIR)/,$(fw_src_components))
fw_src_missing     = $(filter-out $(wildcard $(fw_src_paths)),$(fw_src_paths))
fw_src_missing_name = $(patsubst $(FW_SRC_DIR)/%,%,$(fw_src_missing))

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
FW_CROSS_COMPILE ?= riscv64-linux-gnu-
FW_PLATFORM_FLAGS = PLATFORM=generic
FW_PLATFORM_FLAGS += PLATFORM_RISCV_XLEN=64
FW_PLATFORM_FLAGS += PLATFORM_RISCV_ABI=lp64
FW_PLATFORM_FLAGS += CROSS_COMPILE=$(FW_CROSS_COMPILE)
FW_STANDARD_JUMP_FLAGS = $(FW_PLATFORM_FLAGS)
FW_STANDARD_JUMP_FLAGS += FW_JUMP=y
FW_STANDARD_JUMP_FLAGS += FW_JUMP_ADDR=0x80400000
FW_STANDARD_JUMP_FLAGS += FW_JUMP_OFFSET=0x400000
FW_STANDARD_JUMP_FLAGS += FW_TEXT_START=0x80000000
FW_STANDARD_PAYLOAD_FLAGS = $(FW_PLATFORM_FLAGS)
FW_STANDARD_PAYLOAD_FLAGS += FW_PAYLOAD=y
FW_STANDARD_PAYLOAD_FLAGS += FW_TEXT_START=0x80000000

# 参数覆盖 opensbi 默认值, 确保确定性构建
fw_basic_flag  = PLATFORM=generic
fw_basic_flag += PLATFORM_RISCV_XLEN=64
fw_basic_flag += PLATFORM_RISCV_ABI=lp64
# fw_basic_flag += FW_SKIP_BSS_ZERO=1

## ---- fw_payload 构建 (内嵌 payload) ----
FW_MAKE_FLAGS  = $(fw_basic_flag)
FW_MAKE_FLAGS += FW_PAYLOAD=y

## ---- fw_jump 构建 (无内嵌 payload, mret 后跳转到 FW_JUMP_ADDR) ----
FW_JUMP_FLAGS  = $(fw_basic_flag)
FW_JUMP_FLAGS += FW_JUMP=y
# 该地址等于 FW_RESERVED_MEM_BASE + FW_RESERVED_MEM_SIZE,
# 即固件映像保留区的上界.
FW_JUMP_FLAGS += FW_JUMP_ADDR=0x80400000
