#!/usr/bin/env bash
# SPDX-LICENSE-IDENTIFIER: MIT
# 使用 PyInstaller 将配置固定的协议测试 Python 部分打包为可执行文件.
#
# 用法:
#   build_proto_executable.sh <输出目录> <Python 解释器>

set -euo pipefail

if [ "$#" -ne 2 ]; then
	echo "用法: $0 <输出目录> <Python 解释器>" >&2
	exit 2
fi

runtime_dir=$(realpath --canonicalize-missing -- "$1")
python_bin=$(realpath -- "$2")
if [ ! -x "$python_bin" ]; then
	echo "错误: Python 解释器不可执行: $python_bin" >&2
	exit 1
fi
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)

for required in \
	pyremu/configs_gen.py \
	pyremu/lib/defs_gen.py \
	pyremu/lib/libdecode.so \
	pyremu/lib/libtermio.so; do
	if [ ! -f "$repo_root/$required" ]; then
		echo "错误: 缺少冻结可执行文件输入: $required" >&2
		exit 1
	fi
done

work_dir="$runtime_dir/.pyinstaller"
dist_dir="$runtime_dir/dist"
rm -rf "$work_dir" "$dist_dir" "$runtime_dir/pyremu-proto"

cd "$repo_root"
# PyInstaller 分析阶段会导入目标包, 关闭 GIL 以抑制 _libfdt 的提示.
PYTHON_GIL=0 uv run --with pyinstaller==6.22.3 pyinstaller \
	--noconfirm --clean --onedir \
	--name pyremu-proto \
	--distpath "$dist_dir" \
	--workpath "$work_dir" \
	--specpath "$work_dir" \
	--paths "$repo_root" \
	--python-option 'X gil=0' \
	--collect-submodules pyremu \
	--collect-submodules bsp.trig_proto \
	--collect-all lief \
	--runtime-hook "$repo_root/tools/hooks/proto_frozen_hook.py" \
	--add-binary "$repo_root/pyremu/lib/libdecode.so:pyremu/lib" \
	--add-binary "$repo_root/pyremu/lib/libtermio.so:pyremu/lib" \
	--add-data "$repo_root/assets/toml:assets/toml" \
	--add-data "$repo_root/assets/yaml:assets/yaml" \
	--add-data "$repo_root/assets/network-symbols.txt:assets" \
	--add-data "$repo_root/tools/gen/extract_proto_ranges.sh:tools/gen" \
	"$repo_root/tools/gen/proto_frozen_entry.py"

bundle_dir="$dist_dir/pyremu-proto"
internal_dir="$bundle_dir/_internal"
chmod 755 "$internal_dir/tools/gen/extract_proto_ranges.sh"
mkdir -p "$internal_dir/bsp"
ln -s "$repo_root/build" "$internal_dir/build"
ln -s "$repo_root/bsp/os" "$internal_dir/bsp/os"
ln -s "$repo_root/bsp/firm" "$internal_dir/bsp/firm"

rm -rf "$runtime_dir/pyremu-proto"
mv "$bundle_dir" "$runtime_dir/pyremu-proto"
rm -rf "$work_dir" "$dist_dir"
