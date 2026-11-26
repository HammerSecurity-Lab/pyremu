# interrupt.mk — 中断控制器配置

# 生成到 pyremu/configs_gen.py, 作为 PlatformConfig 与 PeripheralConfig 的字段默认值.

## AIA 中断控制器相关
# AIA 模式下给出可用的默认基址; 关闭 AIA 时保持 0, 表示不注册.
ifneq ($(filter 1,$(PYREMU_AIA)),)
IMSIC_M_BASE         ?= 0x24000000
IMSIC_S_BASE         ?= 0x28000000
APLIC_S_BASE         ?= 0x0C000000
APLIC_M_BASE         ?= 0x0C008000
else
IMSIC_M_BASE         ?= 0
IMSIC_S_BASE         ?= 0
APLIC_S_BASE         ?= 0
APLIC_M_BASE         ?= 0
endif

# 传统中断控制器配置
CLINT_BASE           ?= 0x02000000
PLIC_BASE            ?= 0x0C000000
