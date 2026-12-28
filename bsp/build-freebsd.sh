#!/usr/bin/env bash
# 交叉编译 bsp/os/freebsd 的 riscv64 world 与 GENERIC 内核, 并生成可引导的
# memstick 镜像. 产物默认写到 build/freebsd.img, 供 make emu-freebsd 使用.
#
# 首次构建需要编译完整的 FreeBSD world, 耗时较长.
# 前置: python3、宿主 C 工具链与 libarchive 开发头文件; 交叉工具链默认取
# /opt/custom-llvm/bin.
set -euo pipefail

usage() {
	cat <<'EOF'
用法: build-freebsd.sh

环境变量:
    FREEBSD_SRC           FreeBSD 源码树, 默认 bsp/os/freebsd
    FREEBSD_OBJ           构建目录, 默认 build/freebsd-obj
    FREEBSD_DISK          镜像输出路径, 默认 build/freebsd.img
    FREEBSD_CROSS_BINDIR  交叉工具链目录, 默认 /opt/custom-llvm/bin
    FREEBSD_JOBS          并行数, 默认 8
    FREEBSD_KERNEL_CONFIG 内核配置名, 默认 GENERIC-PROTO
    FREEBSD_ROOT_RW       取 1 时根文件系统挂载为可写, 默认只读
    FREEBSD_BOOT_SHELL    取 1 时跳过 rc 服务与安装程序, 直接进入 root shell
    FREEBSD_PROTO_LOADER  指定 FreeBSD 端点装载器 ELF 时, 以该程序作为 /init
                          并把根文件系统挂载为只读
    FREEBSD_IMAGE_ONLY    取 1 时跳过 world 与内核构建, 只重新生成镜像
    FORCE                 取 1 时覆盖已存在的镜像
EOF
}

for arg in "$@"; do
	case "$arg" in
		-h | --help)
			usage
			exit 0
			;;
		*)
			echo "未知参数: $arg" >&2
			usage >&2
			exit 2
			;;
	esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/toolchain.sh"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
FREEBSD_SRC="${FREEBSD_SRC:-$ROOT/bsp/os/freebsd}"
FREEBSD_OBJ="${FREEBSD_OBJ:-$ROOT/build/freebsd-obj}"
FREEBSD_DISK="${FREEBSD_DISK:-$ROOT/build/freebsd.img}"
FREEBSD_CROSS_BINDIR="${FREEBSD_CROSS_BINDIR:-/opt/custom-llvm/bin}"
FREEBSD_JOBS="${FREEBSD_JOBS:-8}"
FREEBSD_KERNEL_CONFIG="${FREEBSD_KERNEL_CONFIG:-GENERIC-PROTO}"
FREEBSD_ROOT_RW="${FREEBSD_ROOT_RW:-0}"
FREEBSD_BOOT_SHELL="${FREEBSD_BOOT_SHELL:-0}"
FREEBSD_IMAGE_ONLY="${FREEBSD_IMAGE_ONLY:-0}"
FREEBSD_PROTO_LOADER="${FREEBSD_PROTO_LOADER:-}"

if [ ! -f "$FREEBSD_SRC/Makefile" ]; then
	echo "错误: 缺少 FreeBSD 源码树 $FREEBSD_SRC" >&2
	exit 1
fi
if [ ! -x "$FREEBSD_SRC/tools/build/make.py" ]; then
	echo "错误: 缺少 FreeBSD 交叉构建入口 tools/build/make.py" >&2
	exit 1
fi
check_freebsd_toolchain "$FREEBSD_CROSS_BINDIR"
if [ -s "$FREEBSD_DISK" ] && [ "${FORCE:-0}" != "1" ]; then
	echo "已存在 $FREEBSD_DISK; 设置 FORCE=1 重建" >&2
	exit 0
fi

mkdir -p "$FREEBSD_OBJ" "$(dirname "$FREEBSD_DISK")"

MAKE_ARGS=(
	"$FREEBSD_SRC/tools/build/make.py"
	--cross-bindir="$FREEBSD_CROSS_BINDIR"
	--no-clean
	-j"$FREEBSD_JOBS"
	TARGET=riscv
	TARGET_ARCH=riscv64
)

config_source="$ROOT/bsp/configs/freebsd/$FREEBSD_KERNEL_CONFIG"
if [ -f "$config_source" ]; then
	cp "$config_source" "$FREEBSD_SRC/sys/riscv/conf/$FREEBSD_KERNEL_CONFIG"
fi
if [ ! -f "$FREEBSD_SRC/sys/riscv/conf/$FREEBSD_KERNEL_CONFIG" ]; then
	echo "错误: 缺少 FreeBSD 内核配置 $FREEBSD_KERNEL_CONFIG" >&2
	exit 1
fi

if [ "$FREEBSD_IMAGE_ONLY" != "1" ]; then
	echo "==> 构建 FreeBSD world 与内核 (riscv64)"
	MAKEOBJDIRPREFIX="$FREEBSD_OBJ" "${MAKE_ARGS[@]}" \
		buildworld buildkernel KERNCONF="$FREEBSD_KERNEL_CONFIG" \
		MK_TESTS=no MK_DEBUG_FILES=no \
		MK_DISK_IMAGE_TOOLS_BOOTSTRAP=yes
fi

machine_obj="$FREEBSD_OBJ$(realpath "$FREEBSD_SRC")/riscv.riscv64"
# installworld 与 distributeworld 需要 FreeBSD 的 xinstall 才能处理
# -M METALOG 与 -l 符号链接选项; 宿主 GNU install 不接受这些选项.
xinstall="$machine_obj/tmp/obj-tools/usr.bin/xinstall/xinstall"
if [ ! -x "$xinstall" ]; then
	xinstall="$(
		find "$FREEBSD_OBJ" -type f \
			-path '*tmp/obj-tools/usr.bin/xinstall/xinstall' \
			-print -quit
	)"
fi
if [ -z "$xinstall" ] || [ ! -x "$xinstall" ]; then
	echo "错误: 未找到交叉构建的 xinstall" >&2
	exit 1
fi
makefs="$machine_obj/tmp/legacy/bin/makefs"
if [ ! -x "$makefs" ]; then
	makefs="$(
		find "$FREEBSD_OBJ" -type f \
			\( -path '*/tmp/legacy/bin/makefs' \
			-o -path '*/tmp/usr/bin/makefs' \) \
			-print -quit
	)"
fi
mkimg="$machine_obj/tmp/legacy/bin/mkimg"
if [ ! -x "$mkimg" ]; then
	mkimg="$(
		find "$FREEBSD_OBJ" -type f \
			\( -path '*/tmp/legacy/bin/mkimg' \
			-o -path '*/tmp/usr/bin/mkimg' \) \
			-print -quit
	)"
fi
if [ -z "$makefs" ] || [ ! -x "$makefs" ]; then
	echo "错误: 未找到宿主侧 makefs" >&2
	exit 1
fi
if [ -z "$mkimg" ] || [ ! -x "$mkimg" ]; then
	echo "错误: 未找到宿主侧 mkimg" >&2
	exit 1
fi

# etcupdate 会直接调用 chflags; Linux 没有该命令, 用源码树中的兼容脚本.
# release/riscv/make-memstick.sh 的 make_esp_file 按裸命令名调用 makefs,
# 因此把宿主侧工具链接到 PATH 中的目录. 该脚本还假定 FreeBSD sh 对 shift
# 失败不终止; dash 是特殊内建命令失败即退出, 用 bash 充当 sh.
host_bin="$FREEBSD_OBJ/host-bin"
mkdir -p "$host_bin"
ln -sf "$(realpath "$makefs")" "$host_bin/makefs"
ln -sf "$(realpath "$mkimg")" "$host_bin/mkimg"
ln -sf "$(command -v bash)" "$host_bin/sh"
find "$FREEBSD_OBJ" -type f \
	\( -name mini-memstick.img -o -name mini-memstick.img.part \) \
	-delete
cat > "$host_bin/chflags" <<EOF
#!/bin/sh
exec sh "$FREEBSD_SRC/tools/build/cross-build/fake_chflags/chflags" "\$@"
EOF
chmod +x "$host_bin/chflags"
export PATH="$host_bin:$PATH"

build_configured_image() {
	local stage metalog esp part image
	stage="$(
		find "$FREEBSD_OBJ" -type d -name bootonly-memstick -print -quit
	)"
	if [ -z "$stage" ] || [ ! -f "$stage/METALOG" ]; then
		echo "错误: 未找到 bootonly-memstick 目录" >&2
		exit 1
	fi
	metalog="$(mktemp /tmp/freebsd-metalog.XXXXXX)"
	cp "$stage/METALOG" "$metalog"
	for entry in \
		'./etc/fstab type=file uname=root gname=wheel mode=0644' \
		'./etc/rc.conf.local type=file uname=root gname=wheel mode=0644' \
		'./boot/loader.conf.local type=file uname=root gname=wheel mode=0644' \
		'./boot/entropy type=file uname=root gname=wheel mode=0600' \
		'./etc/hostid type=file uname=root gname=wheel mode=0644'; do
		printf '%s\n' "$entry" >>"$metalog"
	done
	if [ -n "$FREEBSD_PROTO_LOADER" ]; then
		if [ ! -f "$FREEBSD_PROTO_LOADER" ]; then
			echo "错误: FreeBSD 端点装载器不存在: $FREEBSD_PROTO_LOADER" >&2
			exit 1
		fi
		printf '%s\n' \
			'./init type=file uname=root gname=wheel mode=0755' \
			>>"$metalog"
		cp "$FREEBSD_PROTO_LOADER" "$stage/init"
		chmod 0755 "$stage/init"
		printf '/dev/ufs/FreeBSD_Install / ufs ro,noatime 1 1\n' \
			>"$stage/etc/fstab"
		printf 'root_rw_mount="NO"\n' >"$stage/etc/rc.conf.local"
	else
		printf '/dev/ufs/FreeBSD_Install / ufs rw,noatime 1 1\n' \
			>"$stage/etc/fstab"
		printf 'root_rw_mount="YES"\n' >"$stage/etc/rc.conf.local"
	fi
	head -c 4096 /dev/urandom >"$stage/boot/entropy"
	head -c 4 /dev/urandom >"$stage/etc/hostid"
	{
		printf 'autoboot_delay="0"\n'
		printf 'beastie_disable="YES"\n'
		printf 'loader_logo="none"\n'
		printf 'loader_color="NO"\n'
		printf 'splash=""\n'
		printf 'shutdown_splash=""\n'
		printf 'splash_bmp_load="NO"\n'
		printf 'splash_pcx_load="NO"\n'
		printf 'splash_txt_load="NO"\n'
		printf 'bitmap_load="NO"\n'
		printf 'vfs.mountroot.timeout="0"\n'
		printf 'vm.redzone.panic="1"\n'
		if [ -n "$FREEBSD_PROTO_LOADER" ]; then
			printf 'init_path="/init"\n'
		elif [ "$FREEBSD_BOOT_SHELL" = "1" ]; then
			printf 'init_path="/bin/sh"\n'
		fi
	} >"$stage/boot/loader.conf.local"
	part="$stage/../mini-memstick.img.part"
	image="$stage/../mini-memstick.img"
	rm -f "$part" "$image"
	(
		cd "$stage"
		"$makefs" -D -N "$stage/etc" -B little \
			-o label=FreeBSD_Install -o version=2 \
			"$part" "$metalog"
	)
	esp="$(mktemp /tmp/freebsd-esp.XXXXXX)"
	stage_dir="$(mktemp -d /tmp/freebsd-esp-stage.XXXXXX)"
	mkdir -p "$stage_dir/EFI/BOOT"
	cp "$stage/boot/loader.efi" "$stage_dir/EFI/BOOT/bootriscv64.efi"
	makefs -t msdos -o fat_type=32 -o sectors_per_cluster=1 \
		-o volume_label=EFISYS -s 33292k "$esp" "$stage_dir"
	rm -rf "$stage_dir"
	"$mkimg" -s gpt \
		-p efi:="$esp" \
		-p freebsd-ufs:="$part" \
		-o "$image"
	rm -f "$esp" "$metalog" "$stage/etc/fstab" \
		"$stage/etc/rc.conf.local" "$stage/boot/loader.conf.local" \
		"$stage/boot/entropy" "$stage/etc/hostid" "$part"
	if [ -n "$FREEBSD_PROTO_LOADER" ]; then
		rm -f "$stage/init"
	fi
}

release_target=mini-memstick
if [ "$FREEBSD_ROOT_RW" = "1" ] || [ "$FREEBSD_BOOT_SHELL" = "1" ] ||
	[ -n "$FREEBSD_PROTO_LOADER" ]; then
	release_target=bootonly-memstick
fi

echo "==> 生成 mini-memstick 镜像"
PATH="$host_bin:$PATH" MAKEFS="$makefs" MKIMG="$mkimg" \
	MAKEOBJDIRPREFIX="$FREEBSD_OBJ" \
	"${MAKE_ARGS[@]}" \
	"INSTALL_CMD=$xinstall" \
	KERNCONF="$FREEBSD_KERNEL_CONFIG" \
	-C "$FREEBSD_SRC/release" \
	NOPKGBASE=1 NOPKG=1 NOPORTS=1 NOSRC=1 \
	MK_TESTS=no MK_DEBUG_FILES=no \
	WORLDDIR="$FREEBSD_SRC" \
	"$release_target"

if [ "$FREEBSD_ROOT_RW" = "1" ] || [ "$FREEBSD_BOOT_SHELL" = "1" ] ||
	[ -n "$FREEBSD_PROTO_LOADER" ]; then
	build_configured_image
fi

image="$(
	find "$FREEBSD_OBJ" -type f -name mini-memstick.img \
		-printf '%T@ %p\n' | sort -n | tail -n 1 | cut -d' ' -f2-
)"
if [ -z "$image" ] || [ ! -s "$image" ]; then
	echo "错误: 未找到 mini-memstick.img" >&2
	exit 1
fi

mv -f "$image" "$FREEBSD_DISK"
echo "已生成 $FREEBSD_DISK"
