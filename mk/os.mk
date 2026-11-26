# os.mk — 内核启动与根文件系统配置

# fw_payload 模式: Linux Image 嵌入 OpenSBI, 经 M 模式向 S 模式移交后直接启动 (ZSBL 设 coldboot_done=1)。
# fw_jump 模式: OpenSBI 经 mret 跳至 0x80400000, 内核 Image 预载该地址, vmlinux 供调试符号。
# 该地址等于 FW_RESERVED_MEM_BASE + FW_RESERVED_MEM_SIZE, 即固件映像保留区的上界。
LINUX_IMG        = $(linux_dir)/arch/riscv/boot/Image
LINUX_VMLINUX    = $(linux_dir)/vmlinux

# ---- initramfs / rootfs (debootstrap) ----
# ROOTFS_DIR: debootstrap 输出目录 (打包为 cpio.gz)。
# INITRD: 传给 emu-linux 的 initramfs 路径 (为空则不挂载 rootfs)。
#   用法: make emu-linux INITRD=$(INITRAMFS) NUM_HARTS=4 ram=2G
ROOTFS_DIR ?= $(bsp_dir)/rootfs
INITRAMFS   = $(bins_dir)/initramfs.cpio.gz
INITRD     ?=

# DISK: virtio-blk 磁盘镜像 (ext4/raw), 挂载为 /dev/vda。默认指向 debootstrap 生成的
#   rootfs; 文件不存在时自动跳过 (回退到无根文件系统, 即 VFS panic)。root 所有的镜像
#   自动只读打开。覆盖: make emu-linux DISK=/path/to/other.ext4
DISK       ?= $(bsp_dir)/setup-rootfs/debootstrap/riscv-sd.ext4
# ram / rdinit 可覆盖; 挂载 initramfs 时建议加大 RAM
# 6G: 飞地内存池自 0x83000000 起占用 2.25 GiB, 
# 尾部到 ~4.30 GiB, 其余留给内核、根文件系统与 initramfs.
ram        ?= 4G
rdinit     ?= /bin/bash

# ---- Kernel bootargs ----
# dyndbg: dynamic debug 控制, 可覆盖.
#   +p 启用全部, func NAME +p 按函数, file PATH +p 按文件, 留空关闭.
dyndbg         ?=
# func run_init_process +p
init           ?= /bin/zsh
bootargs_extra ?=
# norandmaps
# nokaslr norandmaps
_bootargs   = earlycon=sbi console=ttySIF0 irqaffinity=0
# _bootargs  += dyndbg="$(dyndbg)"
_bootargs  += root=/dev/vda rw
# 终端类型须与 termio 发给受调试程序的按键编码一致: Home 与 End 取 xterm
# 系列的 khome 与 kend, 即 ESC O H 与 ESC O F. 未给出时 zsh 读不到 terminfo
# 的这两个键, 按键没有任何作用.
_bootargs  += TERM=xterm-256color
_bootargs  += $(if $(init),init=$(init))
_bootargs  += $(if $(INITRD),rdinit=$(rdinit)) $(bootargs_extra)
bootargs_arg    = --bootargs='$(_bootargs)'
# CHIP_DTS: 芯片设备树源文件. 非空时模拟器按该树装配平台, 并把同一棵树的 blob
#   交给受调试程序; 为空时按 configs_gen 的默认配置装配, 设备树由模拟器生成.
#   覆盖: make emu-linux-sh chip_dts=output/chip.dts
chip_dts       ?=
chip_dts_arg    = $(if $(chip_dts),--chip-dts=$(chip_dts))
# INITRD 非空时追加 --initrd (rdinit 已在 bootargs 中).
initrd_args     = $(if $(INITRD),--initrd=$(INITRD))
# DISK 指向的镜像存在时追加 --disk.
disk_args       = $(if $(wildcard $(DISK)),--disk=$(DISK))
