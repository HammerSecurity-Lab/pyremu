# os.mk — 内核启动与根文件系统配置

# fw_payload 模式: Linux Image 嵌入 OpenSBI, 经 M 模式向 S 模式移交后直接启动 (ZSBL 设 coldboot_done=1)。
# fw_jump 模式: OpenSBI 经 mret 跳至 KERNEL_LOAD_ADDR, 内核 Image 预载该地址, vmlinux 供调试符号。
linux_img        = $(linux_dir)/arch/riscv/boot/Image
linux_vmlinux    = $(linux_dir)/vmlinux

# ROOTFS_DIR: debootstrap 输出目录 (打包为 cpio.gz)。
# INITRD: 传给 emu-linux{-sh} 的 initramfs 路径 (为空则不挂载 rootfs)。
#   用法: make emu-linux{-sh} INITRD=$(INITRAMFS) NUM_HARTS=4 LINUX_BOOT_RAM_MB=2048
ROOTFS_DIR ?= $(bsp_dir)/rootfs
INITRAMFS   = $(bins_dir)/initramfs.cpio.gz
INITRD     ?=

# DISK: virtio-blk 磁盘镜像 (ext4/raw), 挂载为 /dev/vda。默认指向 debootstrap 生成的
#   rootfs; 文件不存在时自动跳过 (回退到无根文件系统, 即 VFS panic)。root 所有的镜像
#   自动只读打开。覆盖: make emu-linux{-sh} DISK=/path/to/other.ext4
DISK       ?= $(bsp_dir)/setup-rootfs/debootstrap/riscv-sd.ext4
# rdinit 可覆盖; 挂载 initramfs 时建议加大 LINUX_BOOT_RAM_MB
rdinit     ?= /bin/bash

# dyndbg: dynamic debug 控制, 可覆盖.
#   +p 启用全部, func NAME +p 按函数, file PATH +p 按文件, 留空关闭.
dyndbg         ?=
# func run_init_process +p
init           ?= /bin/zsh
bootargs_extra ?=
# norandmaps nokaslr norandmaps
_bootargs   = earlycon=sbi console=ttySIF0 irqaffinity=0
# _bootargs  += dyndbg="$(dyndbg)"
# 根文件系统挂载模式. 默认 ro 适用于不可写的镜像; 镜像可写时可 root_mode=rw.
root_mode  ?= ro
_bootargs  += root=/dev/vda $(root_mode)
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

# ---- 可选引导阶段 ----
# BOOT_LOADER 取 none 或 uboot. 取 uboot 时, OpenSBI 跳转到 0x80200000 的
# U-Boot, 由 U-Boot 经 EFI 装载磁盘上的操作系统; 取 none 时沿用原有的
# fw_jump 直接跳转路径. FreeBSD 的 EFI 引导阶段由 U-Boot 提供, 故缺省取 uboot.
BOOT_LOADER ?= uboot

uboot_dir          ?= $(bsp_dir)/firm/u-boot
uboot_bin          ?= $(uboot_dir)/u-boot.bin
uboot_config       ?= $(bsp_dir)/configs/.uboot-config
uboot_defconfig    ?= qemu-riscv64_smode_defconfig
uboot_cross_compile ?= riscv64-linux-gnu-
uboot_load_addr    ?= 0x80200000
uboot_config_stamp  = $(bins_dir)/proto_diff/uboot-config.stamp

# OpenSBI fw_jump: 运行于 0x80000000, mret 后切换PC到 UBOOT_LOAD_ADDR.
uboot_fw_src_dir   ?= $(bsp_dir)/firm/opensbi
uboot_fw_build_dir  = $(abspath $(bins_dir)/proto_diff/opensbi-uboot)
uboot_fw_jump       = $(elf_dir)/opensbi_fw_jump_uboot.elf
uboot_fw_jump_elf   = $(uboot_fw_build_dir)/platform/generic/firmware/fw_jump.elf
uboot_fw_flags      = PLATFORM=generic PLATFORM_RISCV_XLEN=64 \
	PLATFORM_RISCV_ABI=lp64 CROSS_COMPILE=$(uboot_cross_compile) \
	FW_JUMP=y FW_JUMP_ADDR=$(uboot_load_addr) FW_JUMP_OFFSET=0x200000 \
	FW_TEXT_START=0x80000000

ifeq ($(BOOT_LOADER),uboot)
freebsd_boot_deps = $(uboot_bin) $(uboot_fw_jump)
freebsd_boot_fw   = $(uboot_fw_jump)
freebsd_boot_args = --kernel=$(uboot_bin):$(uboot_load_addr)
else
freebsd_boot_deps =
freebsd_boot_fw   =
freebsd_boot_args =
endif

# FreeBSD 的磁盘镜像由调用方提供: 官方 RISC-V memstick 镜像, 或由
# bsp/build-freebsd.sh 在宿主侧用引导构建的 makefs/mkimg 生成的 UFS/ESP 镜像.
# 默认路径缺少镜像时, emu-freebsd 调用该脚本交叉构建. 该目标要求 U-Boot 作为
# EFI 引导阶段, 即 BOOT_LOADER=uboot.
FREEBSD_DISK   ?= $(bins_dir)/freebsd.img
FREEBSD_OBJ    ?= $(bins_dir)/freebsd-obj
FREEBSD_RAM_MB ?= 1024
# FreeBSD 启动只验证引导路径与基本 SMP, 不需要全部 hart.
FREEBSD_HARTS  ?= 2
# 调试镜像: 根文件系统可写, 跳过 rc 服务与安装程序, 直接进入 root shell.
FREEBSD_ROOT_RW    ?= 1
FREEBSD_BOOT_SHELL ?= 1
FREEBSD_IMAGE_ONLY ?= 0
FREEBSD_KERNEL_CONFIG ?= GENERIC-PROTO
# 构建产物中的符号文件.
freebsd_machine_obj = $(FREEBSD_OBJ)$(abspath $(freebsd_dir))/riscv.riscv64
freebsd_sym_kernel = $(freebsd_machine_obj)/sys/$(FREEBSD_KERNEL_CONFIG)/kernel.full
# FreeBSD 不使用飞地内存池, 保留区止于 U-Boot 装载地址; OpenSBI 占用其下
# 区间, U-Boot 自行维护自身内存.
freebsd_reserved_mem_size ?= $(shell printf '0x%x' $$(( $(uboot_load_addr) - $(call reserved_mem_base,1) )))
freebsd_reserved_mem ?= $(call reserved_mem_base,1):$(freebsd_reserved_mem_size):firmware:firmware
FREEBSD_BOOT_CHECK ?= tools/run/check-freebsd-boot.sh
FREEBSD_BUILD_SCRIPT ?= bsp/build-freebsd.sh
FREEBSD_BUILD_JOBS ?= 8
FREEBSD_CROSS_BINDIR ?= /opt/custom-llvm/bin
