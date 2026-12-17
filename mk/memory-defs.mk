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

# 确保 Linux 内核线性映射排除该区域, 避免内核分配器使用固件、可信应用所处物理内存区域而产生访问陷态.
RESERVED_MEM_BASE    ?= 0x83000000
# 2.25 GiB. ; 启动 Linux 时主存上界取 6 GiB,
# 即 RAM 基址加 LINUX_BOOT_RAM_MB, 其余留给内核与根文件系统.
RESERVED_MEM_SIZE    ?= 0xe0000000

# make emu 传给模拟器的主存大小, 以 MiB 计: 覆盖固件保留区与飞地内存池的上界,
# 即 [RAM_BASE, RESERVED_MEM_BASE + RESERVED_MEM_SIZE). 内存池须落在主存之内,
# 否则固件清零内存池时写出主存上界, 触发存储访问故障.
EMU_RAM_MB ?= $(shell echo $$(( ( $(RESERVED_MEM_BASE) + $(RESERVED_MEM_SIZE) - $(RAM_BASE) + 1048575 ) / 1048576 )))

# 固件所处内存基地址
FW_RESERVED_MEM_BASE ?= 0x80000000
# 容量 4 MiB: 固件映像及其后须嵌入的驱动性代码的末尾终止于 0x80382F68。
# 故上界取下一个 2 MiB 边界，确保这一范围内的区域能被设置为保留内存区域。
FW_RESERVED_MEM_SIZE ?= 0x400000
