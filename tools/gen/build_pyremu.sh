#!/usr/bin/env bash
# SPDX-LICENSE-IDENTIFIER: MIT
# setup.py 构建轮子时使用的配置生成、FFI 定义生成与原生库编译步骤.
#
# 用法:
#   build_pyremu.sh configs-py
#   build_pyremu.sh configs-rs
#   build_pyremu.sh ffi-defs
#   build_pyremu.sh native-libs [--offline] [--trace]
#
# ffi-defs 使用环境变量 PYREMU_PYTHON 指定的 Python 解释器, 未设置时取 python3.

set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)
native_dir="$repo_root/pyremu/lib"

show_usage() {
	cat <<EOF
用法: $(basename "$0") <步骤> [选项]
步骤:
  configs-py    生成 pyremu/configs_gen.py
  configs-rs    生成 pyremu/lib/cpu/src/configs_gen.rs
  ffi-defs      生成 pyremu/lib/ffi_spec.json 与 defs_gen.py
  native-libs   构建并安装 libdecode.so 与 libtermio.so
选项 (native-libs):
  --offline     给 cargo build 传 --offline
  --trace       给 cargo build 传 --features trace
EOF
}

if [ "$#" -lt 1 ]; then
	show_usage >&2
	exit 2
fi

step=$1
shift

require_make() {
	if ! command -v make >/dev/null 2>&1; then
		echo "错误: 找不到 make" >&2
		exit 127
	fi
}

case "$step" in
	configs-py)
		if [ "$#" -ne 0 ]; then
			show_usage >&2
			exit 2
		fi
		require_make
		exec make -C "$repo_root" __configs-gen
		;;
	configs-rs)
		if [ "$#" -ne 0 ]; then
			show_usage >&2
			exit 2
		fi
		require_make
		exec make -C "$repo_root" pyremu/lib/cpu/src/configs_gen.rs
		;;
	ffi-defs)
		if [ "$#" -ne 0 ]; then
			show_usage >&2
			exit 2
		fi
		python=${PYREMU_PYTHON:-python3}
		cd "$repo_root"
		exec env PYTHONPATH="$repo_root" \
			"$python" "$native_dir/defs_aux.py"
		;;
	native-libs)
		is_offline=0
		is_trace=0
		while [ "$#" -gt 0 ]; do
			case "$1" in
				--offline)
					is_offline=1
					;;
				--trace)
					is_trace=1
					;;
				*)
					echo "未知选项: $1" >&2
					show_usage >&2
					exit 2
					;;
			esac
			shift
		done
		if ! command -v cargo >/dev/null 2>&1; then
			echo "错误: 找不到 cargo; 请安装 Rust 工具链" >&2
			exit 127
		fi
		cargo_args=(build --release --manifest-path "$native_dir/Cargo.toml" --workspace)
		if [ "$is_offline" -eq 1 ]; then
			cargo_args+=(--offline)
		fi
		if [ "$is_trace" -eq 1 ]; then
			cargo_args+=(--features trace)
		fi
		cargo "${cargo_args[@]}"
		release_dir="$native_dir/target/release"
		install -m 755 "$release_dir/libdecode.so" "$native_dir/libdecode.so"
		install -m 755 "$release_dir/libtermio.so" "$native_dir/libtermio.so"
		;;
	*)
		echo "未知步骤: $step" >&2
		show_usage >&2
		exit 2
		;;
esac
