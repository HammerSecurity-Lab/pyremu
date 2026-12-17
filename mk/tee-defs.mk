# tee.mk — 可信应用扩展的固件与内存池定义
#
# TEE=1 时改用 custom-opensbi 并嵌入 sittim; 默认的 emu-linux 与 emu-freebsd
# 使用 bsp/firm/opensbi 的标准固件, 不声明飞地内存池, 也不保留 net1.
# 本分片在 opensbi.mk 之后导入, 因此可以直接改写固件源码目录、产物名称与
# 编译参数.

TEE ?= 0

ifeq ($(TEE),1)
FW_SRC_DIR := $(bsp_dir)/firm/custom-opensbi
FW_BUILD_DIR := $(FW_SRC_DIR)/build/platform/generic/firmware
FW_IS_CUSTOM := 1

fw_payload := $(elf_dir)/custom_opensbi_fw_payload.elf
fw_jump := $(elf_dir)/custom_opensbi_fw_jump.elf
fw_dynamic := $(elf_dir)/custom_opensbi_fw_dynamic.elf
fw_payload_linux := $(elf_dir)/custom_opensbi_fw_payload_linux.elf

# 池的起始与大小在 pyremu 侧读同一对变量.
fw_basic_flag += CONFIG_POOL_BASE=$(RESERVED_MEM_BASE)
fw_basic_flag += CONFIG_POOL_SIZE=$(RESERVED_MEM_SIZE)
# net1 的基址与中断源编号取模拟器注册该实例时的同一取值. 基址取 0 即模拟器未
# 注册该实例, 固件据此不为它保留 PMP 条目, 飞地域的可分配条目上界随之回到
# PMP_COUNT - 2.
fw_basic_flag += CONFIG_ENCLAVE_NET_BASE=$(VIRTIO_NET1_BASE)
fw_basic_flag += CONFIG_ENCLAVE_NET_IRQ=$(VIRTIO_NET1_IRQ)
fw_basic_flag += CONFIG_ENCLAVE_NET_EIID=$(VIRTIO_NET1_EIID)
endif
