# tee.mk — 可信应用扩展的固件与内存池定义
#
# TEE=1 时改用 custom-opensbi 并嵌入 sittim; 默认的 emu-linux 与 emu-freebsd
# 使用 bsp/firm/opensbi 的标准固件, 不声明飞地内存池, 也不保留 net1.
# 可以直接改写固件源码目录、产物名称与编译参数.

ifeq ($(TEE),1)
# 池的起始与大小在 pyremu 侧从同一保留内存列表取得.
fw_basic_flag += CONFIG_POOL_BASE=$(call reserved_mem_base,2)
fw_basic_flag += CONFIG_POOL_SIZE=$(call reserved_mem_size,2)
# 宿主域覆盖的物理地址范围与模拟器的 --ram-base / --ram-size 对应. emu-* 目标
# 自动把主存上界写入 PHYS_MEM_END; 直接构建固件时必须显式给出.
fw_basic_flag += CONFIG_PHYS_MEM_START=$(RAM_BASE)
fw_basic_flag += CONFIG_PHYS_MEM_END=$(PHYS_MEM_END)
# net1 的基址与中断源编号取模拟器注册该实例时的同一取值. 基址取 0 即模拟器未
# 注册该实例, 固件据此不为它保留 PMP 条目, 飞地域的可分配条目上界随之回到
# PMP_COUNT - 2.
fw_basic_flag += CONFIG_ENCLAVE_NET_BASE=$(VIRTIO_NET1_BASE)
fw_basic_flag += CONFIG_ENCLAVE_NET_IRQ=$(VIRTIO_NET1_IRQ)
fw_basic_flag += CONFIG_ENCLAVE_NET_EIID=$(VIRTIO_NET1_EIID)

# 调试统计默认关闭; 经根目录 make 命令行传入 CONFIG_DBG_* 时转发给 Kconfig.
_dbg_flag = $(if $(filter command line environment,$(origin $(1))),$(1)=$($(1)),)
fw_basic_flag += $(call _dbg_flag,CONFIG_DBG_ENCLAVE_STATS)
fw_basic_flag += $(call _dbg_flag,CONFIG_DBG_CYCLE_COUNT)
fw_basic_flag += $(call _dbg_flag,CONFIG_DBG_MEM_INTERACT)
fw_basic_flag += $(call _dbg_flag,CONFIG_DBG_PMP_CACHE)
endif
