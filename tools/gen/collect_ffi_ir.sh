#!/usr/bin/env bash
# SPDX-LICENSE-IDENTIFIER: MIT
# 为指定的 Cargo 包生成含调试元数据的 LLVM IR, 供 defs_aux.py 解析 FFI 定义.
#
# 用法:
#   collect_ffi_ir.sh <包名> <输出文件> [特性名...]

set -euo pipefail

if [ "$#" -lt 2 ]; then
	echo "用法: $0 <包名> <输出文件> [特性名...]" >&2
	exit 2
fi

package=$1
output=$2
shift 2
features=("$@")

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)
native_dir="$repo_root/pyremu/lib"
output=$(realpath --canonicalize-missing -- "$output")

if ! command -v cargo >/dev/null 2>&1; then
	echo "错误: 找不到 cargo; 请安装 Rust 工具链" >&2
	exit 127
fi

feature_list=
for feature in "${features[@]}"; do
	feature_list="${feature_list:+$feature_list,}${feature}"
done

cargo_args=(rustc -p "$package")
if [ -n "$feature_list" ]; then
	cargo_args+=(--features "$feature_list")
fi
cargo_args+=(--release -- --emit=llvm-ir="$output" -C debuginfo=2)

cd "$native_dir"
exec cargo "${cargo_args[@]}"
