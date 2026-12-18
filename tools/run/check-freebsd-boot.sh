#!/usr/bin/env bash
# 检查 FreeBSD 的 UEFI 引导阶段是否完整: U-Boot 已选定、U-Boot 二进制、
# OpenSBI fw_jump 与 FreeBSD 磁盘镜像均存在.
set -euo pipefail

usage() {
	cat <<'USAGE'
用法: check-freebsd-boot.sh --boot-loader <none|uboot> \
          --disk <镜像> --uboot <u-boot.bin> --firmware <fw_jump.elf>
USAGE
}

BOOT_LOADER=
DISK=
UBOOT=
FIRMWARE=

while [ "$#" -gt 0 ]; do
	case "$1" in
		--boot-loader=*)
			BOOT_LOADER=${1#*=}
			shift
			;;
		--disk=*)
			DISK=${1#*=}
			shift
			;;
		--uboot=*)
			UBOOT=${1#*=}
			shift
			;;
		--firmware=*)
			FIRMWARE=${1#*=}
			shift
			;;
		--boot-loader)
			[ "$#" -ge 2 ] || { usage; exit 2; }
			BOOT_LOADER=$2
			shift 2
			;;
		--disk)
			[ "$#" -ge 2 ] || { usage; exit 2; }
			DISK=$2
			shift 2
			;;
		--uboot)
			[ "$#" -ge 2 ] || { usage; exit 2; }
			UBOOT=$2
			shift 2
			;;
		--firmware)
			[ "$#" -ge 2 ] || { usage; exit 2; }
			FIRMWARE=$2
			shift 2
			;;
		-h | --help)
			usage
			exit 0
			;;
		*)
			echo "未知参数: $1" >&2
			usage >&2
			exit 2
			;;
	esac
done

if [ -z "$BOOT_LOADER" ]; then
	usage >&2
	exit 2
fi

if [ "$BOOT_LOADER" != "uboot" ]; then
	echo "FreeBSD 需要 EFI 引导阶段: 以 BOOT_LOADER=uboot 重试" >&2
	exit 1
fi

if [ -z "$DISK" ] || [ ! -f "$DISK" ]; then
	echo "缺少 FreeBSD 磁盘镜像: ${DISK:-<未指定>}" >&2
	echo "以 FREEBSD_DISK=<镜像> 指定官方 RISC-V 镜像或自制镜像" >&2
	exit 1
fi

if [ -z "$UBOOT" ] || [ ! -f "$UBOOT" ]; then
	echo "缺少 U-Boot 二进制: ${UBOOT:-<未指定>}" >&2
	exit 1
fi

if [ -z "$FIRMWARE" ] || [ ! -f "$FIRMWARE" ]; then
	echo "缺少 OpenSBI fw_jump: ${FIRMWARE:-<未指定>}" >&2
	exit 1
fi

if [ ! -s "$DISK" ]; then
	echo "FreeBSD 磁盘镜像为空: $DISK" >&2
	exit 1
fi
