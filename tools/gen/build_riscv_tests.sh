#!/usr/bin/env bash
# SPDX-LICENSE-IDENTIFIER: MIT
# 编译选中的 riscv-tests 用例.
#
# 用法:
#   build_riscv_tests.sh <vendor 目录> <输出目录> <交叉编译器> <并发数> <用例名>...
# 并发数取 0 表示不向 make 传 -j.

set -euo pipefail

if [ "$#" -lt 5 ]; then
	echo "用法: $0 <vendor 目录> <输出目录> <交叉编译器> <并发数> <用例名>..." >&2
	exit 2
fi

vendor_dir=$1
output_dir=$2
compiler=$3
jobs=$4
shift 4

case "$jobs" in
	'' | *[!0-9]*)
		echo "无效的并发数: $jobs" >&2
		exit 2
		;;
esac

if ! command -v make >/dev/null 2>&1; then
	echo "错误: 找不到 make" >&2
	exit 127
fi

make_args=(
	-C "$output_dir"
	-f "$vendor_dir/Makefile"
	"src_dir=$vendor_dir"
	"RISCV_GCC=$compiler"
)
if [ "$jobs" -gt 0 ]; then
	make_args+=("-j$jobs")
fi

exec make "${make_args[@]}" "$@"
