# memory.mk — 主存布局
# 生成到 pyremu/configs_gen.py, 作为 PlatformConfig 的字段默认值.

# 物理 RAM 起始地址
RAM_BASE             ?= 0x80000000

### 内存容量相关定义 ####
# 平台默认主存大小 (字节); 调试器的 --ram-size 与芯片设备树可覆盖.
RAM_SIZE     ?= 0x08000000
# emu-linux-sh 传给模拟器的主存大小, 以 MiB 计: 覆盖内存池尾部, 并为内核、根文件
# 系统与 initramfs 留出空间. 平台默认值 RAM_SIZE 只覆盖设备树与测试载荷.
LINUX_BOOT_RAM_MB ?= 4096
###### 内存容量相关定义 #####

# 上电复位入口地址
PROG_CNT             ?= 0x80000000

# 设备树的位置由本次启动是否经过引导只读存储器决定. 当未注册rom或复位地址不在
# [rom_base, rom_base + rom_size) 这一范围内时,
# 	由模拟器把设备树设置到 RAM中，地址为 ram_base + ram_size - RAM_DTB_OFFSET
# 	initramfs 的默认放置上界为 ram_base + ram_size - RAM_INITRD_TOP_OFFSET,
# 	低于设备树的起始地址; 预加载载荷的位置由调用方给出, 调试器使用 --preload PATH:ADDR.
# 复位地址落在该窗口内时, 设备树随该存储器
# 的镜像位于 rom_base + ROM_DTB_OFFSET.
RAM_DTB_OFFSET        ?= 0x10000
RAM_INITRD_TOP_OFFSET ?= 0x20000

# 保留内存区间列表, 每项 BASE:SIZE:NAME:PURPOSE, 以空格分隔.
# 第一项为固件区, 第二项为飞地内存池.
# 固件区容量 4 MiB: 固件映像及其后须嵌入的驱动性代码的末尾终止于
# 0x80382F68, 故上界取下一个 2 MiB 边界.
# 内存池为 2.25 GiB; 启动 Linux 时主存上界取 6 GiB,
# 即 RAM 基址加 LINUX_BOOT_RAM_MB, 其余留给内核与根文件系统.
RESERVED_MEM ?= 0x80000000:0x400000:firmware:firmware \
	0x83000000:0xe0000000:pool:pool

# Linux Image 预载物理地址, 与 OpenSBI fw_jump 跳转地址一致.
KERNEL_LOAD_ADDR ?= 0x80400000

reserved_mem_item = $(word $(1),$(RESERVED_MEM))
reserved_mem_base = $(word 1,$(subst :, ,$(call reserved_mem_item,$(1))))
reserved_mem_size = $(word 2,$(subst :, ,$(call reserved_mem_item,$(1))))

# make emu 传给模拟器的主存大小, 以 MiB 计: 覆盖固件保留区与飞地内存池的上界,
# 即 [RAM_BASE, 内存池基址 + 内存池容量). 内存池须落在主存之内,
# 否则固件清零内存池时写出主存上界, 触发存储访问故障.
emu_ram_mb ?= $(shell echo $$(( ( $(call reserved_mem_base,2) + $(call reserved_mem_size,2) - $(RAM_BASE) + 1048575 ) / 1048576 )))
