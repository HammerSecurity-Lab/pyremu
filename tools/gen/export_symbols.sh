#!/usr/bin/env bash
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026
#
# 把带符号表的 ELF 汇集到一个目录, 供 rvdbg 的 sym chdir / sym ls / sym load 使用。

set -euo pipefail

usage() {
	cat <<EOF
用法: $0 [--strip-debug] <输出目录> <源>[:<名称>] ...

源为普通文件时建立一项, 名称省略时取文件名.
源为目录时链接目录内每个普通文件, 名称为 <名称><文件名>, 名称省略时取文件名.
默认建立指向构建产物的相对符号链接: 产物重新链接后, 目录中的内容随之更新.
给出 --strip-debug 时, ELF 源以 llvm-objcopy --strip-debug 写入输出目录,
去掉调试信息并保留可执行段与符号表; 非 ELF 源仍建立符号链接.
源不存在时报告未构建并继续, 不视为错误.

    -h, --help      显示本说明
    --strip-debug   生成去掉调试信息的 ELF, 环境变量 OBJCOPY 可替换 objcopy
EOF
}

strip_debug=0
if [ "${1:-}" = "--strip-debug" ]; then
	strip_debug=1
	shift
fi

case "${1:-}" in
	-h | --help)
		usage
		exit 0
		;;
esac

out_dir=${1:?did not properly set the output directory}
shift

mkdir -p "$out_dir"

objcopy=${OBJCOPY:-llvm-objcopy}
if [ "$strip_debug" = "1" ] && ! command -v "$objcopy" >/dev/null 2>&1; then
	echo "错误: 找不到 ${objcopy}" >&2
	exit 1
fi

linked=0
not_built=0
tmp_files=()
cleanup() {
	local tmp
	for tmp in "${tmp_files[@]}"; do
		rm -f "$tmp"
	done
}
trap cleanup EXIT

is_elf() {
	[ "$(od -An -N4 -tx1 "$1" | tr -d ' \n')" = "7f454c46" ]
}

write_stripped() {
	local src=$1
	local dst=$2
	local tmp
	tmp=$(mktemp "${out_dir}/.symbols.XXXXXX")
	tmp_files+=("$tmp")
	"$objcopy" --strip-debug "$src" "$tmp"
	chmod 0644 "$tmp"
	mv -f "$tmp" "$dst"
}

export_one() {
	local src=$1
	local dst_name=$2
	if [ ! -f "$src" ]; then
		echo "  not built: ${src} (symbol ${dst_name})"
		not_built=$((not_built + 1))
		return
	fi
	if [ "$strip_debug" = "1" ] && is_elf "$src"; then
		write_stripped "$src" "$out_dir/$dst_name"
		linked=$((linked + 1))
		return
	fi
	local rel
	rel=$(realpath --relative-to="$out_dir" -- "$src")
	ln -sfn "$rel" "$out_dir/$dst_name"
	linked=$((linked + 1))
}

for spec in "$@"; do
	src=${spec%%:*}
	name=${spec#*:}
	if [ "$src" = "$name" ]; then
		name=""
	fi
	if [ -d "$src" ]; then
		for f in "$src"/*; do
			[ -f "$f" ] || continue
			export_one "$f" "${name}$(basename "$f")"
		done
	else
		export_one "$src" "${name:-$(basename "$src")}"
	fi
done

tmp_files=()

echo "export [${linked}] symbols file(s) to  ${out_dir}, ${not_built} source(s) not built"
