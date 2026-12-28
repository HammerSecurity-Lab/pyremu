# tee-build.mk — TEE 与标准固件的构建产物布局与可复用构建选项.
#
# 本文件不参与 configs_gen.py 与 configs_gen.rs 的配置导出, 只供 make 目标使用.
# TEE=1 时把 custom-opensbi 的产物、内容戳与符号目录放到 build/tee 下; 否则沿用
# opensbi-defs.mk 的标准固件路径.

ifeq ($(TEE),1)
tee_is_custom := 1
tee_dir := $(bins_dir)/tee
tee_elf_dir := $(tee_dir)/elf
tee_fw_src_dir := $(bsp_dir)/firm/custom-opensbi
tee_fw_build_dir := $(tee_fw_src_dir)/build/platform/generic/firmware
tee_fw_stamp_dir := $(tee_dir)/stamps

fw_payload_active := $(tee_elf_dir)/custom_opensbi_fw_payload.elf
fw_jump_active := $(tee_elf_dir)/custom_opensbi_fw_jump.elf
fw_dynamic_active := $(tee_elf_dir)/custom_opensbi_fw_dynamic.elf
fw_payload_linux_active := $(tee_elf_dir)/custom_opensbi_fw_payload_linux.elf
fw_src_dir := $(tee_fw_src_dir)
fw_build_dir := $(tee_fw_build_dir)
fw_stamp_dir := $(tee_fw_stamp_dir)
fw_src_extra_find := $(fw_src_dir)/ext-configs.mk
fw_payload_flags = $(fw_basic_flag) FW_PAYLOAD=y
fw_jump_flags = $(fw_basic_flag) FW_JUMP=y FW_JUMP_ADDR=$(KERNEL_LOAD_ADDR)
fw_sittim_flags = SITTIM_BIN_PATH=$(abspath $(sittim_bin))
fw_sittim_deps = $(sittim_bin)
fw_payload_distclean_flags = $(fw_payload_flags) $(fw_sittim_flags)
kei-sav := $(tee_dir)/firm-bin/kei.sav
sym_dir := $(tee_dir)/sym
else
tee_is_custom := 0
fw_payload_active := $(fw_payload)
fw_jump_active := $(fw_jump)
fw_dynamic_active := $(fw_dynamic)
fw_payload_linux_active := $(fw_payload_linux)
fw_stamp_dir := $(bins_dir)
fw_src_extra_find :=
fw_payload_flags = $(fw_standard_payload_flags)
fw_jump_flags = $(fw_standard_jump_flags)
fw_sittim_flags =
fw_sittim_deps =
fw_payload_distclean_flags =
endif

fw_src_paths = $(addprefix $(fw_src_dir)/,$(fw_src_components))
fw_src_missing = $(filter-out $(wildcard $(fw_src_paths)),$(fw_src_paths))
fw_src_missing_name = $(patsubst $(fw_src_dir)/%,%,$(fw_src_missing))
fw_src_find = $(fw_src_dir)/firmware $(fw_src_dir)/lib \
	$(fw_src_dir)/include $(fw_src_dir)/platform \
	$(fw_src_dir)/Kconfig $(fw_src_dir)/scripts $(fw_src_dir)/Makefile \
	$(fw_src_extra_find)
