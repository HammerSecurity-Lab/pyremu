#!/usr/bin/env sh
# 构建脚本共用的编译工具链检查.
#
# 由 bsp/build-*.sh 与 bsp/setup-rootfs/debootstrap/local-build.sh 以
# `. bsp/toolchain.sh` 引入; 调用方按所选工具链调用对应的检查函数.
# 本文件只做检查, 不修改调用方的编译参数.

CUSTOM_LLVM_BIN="${CUSTOM_LLVM_BIN:-/opt/custom-llvm/bin}"

die() {
	echo "错误: $*" >&2
	exit 1
}

require_commands() {
	local tool
	for tool in "$@"; do
		command -v "$tool" >/dev/null 2>&1 || die "缺少工具 $tool"
	done
}

require_cross_prefix() {
	local prefix="$1"
	command -v "${prefix}gcc" >/dev/null 2>&1 ||
		die "缺少 ${prefix}gcc; 用 CROSS_COMPILE 指定工具链前缀"
}

compiler_matches_version() {
	local compiler="$1" version="$2"
	if ! command -v "${compiler}" >/dev/null 2>&1 &&
		[ ! -x "${compiler}" ]; then
		return 1
	fi
	[ "$("${compiler}" --version 2>/dev/null | head -n 1)" = "${version}" ]
}

check_llvm_bindir() {
	local bindir="$1"
	[ -x "$bindir/clang" ] || die "缺少可执行文件 $bindir/clang"
	[ -x "$bindir/clang++" ] || die "缺少可执行文件 $bindir/clang++"
	[ -x "$bindir/clang-cpp" ] || die "缺少可执行文件 $bindir/clang-cpp"
	[ -x "$bindir/ld.lld" ] || die "缺少可执行文件 $bindir/ld.lld"
}

check_freebsd_toolchain() {
	local bindir="$1"
	check_llvm_bindir "$bindir"
	require_commands python3 cc c++ cpp
	[ -f /usr/include/archive.h ] ||
		die "缺少 libarchive 开发头文件; 安装 libarchive-dev 后重试"
}
