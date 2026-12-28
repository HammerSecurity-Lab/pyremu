#!/usr/bin/env bash
# SPDX-LICENSE-IDENTIFIER: MIT
# 检查 C/C++ 源码的格式.
#
# 用法:
#   c.sh          检查全部维护的 C/C++ 源码.
#   c.sh --staged 只检查已暂存的文件, 格式化不合规的文件并重新加入索引.

set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
. "$script_dir/common.sh"

cd "$(git rev-parse --show-toplevel)" || exit 1

C_CHECK_DIRS="bsp/eval-suites/app-loader bsp/eval-suites/basic-test bsp/eval-suites/cache-sidechannel/host bsp/eval-suites/cache-sidechannel/payload bsp/eval-suites/cache-sidechannel/type-share bsp/eval-suites/common bsp/tee-tools/linux-driver bsp/trig_proto/endpoint_common.c bsp/trig_proto/endpoint_common.h bsp/trig_proto/ethernet bsp/trig_proto/hci/init.c bsp/trig_proto/ieee802154 bsp/trig_proto/loader.c tests/src-env tools/mem-interact-info"
C_EXT_RE='\.(c|h|cc|cpp|hpp)$'

lint_all() {
	require_tool clang-format
	echo "==> clang-format..."
	find $C_CHECK_DIRS -type f \
		\( -name '*.c' -o -name '*.cpp' -o -name '*.h' -o -name '*.hpp' \) \
		-exec clang-format --dry-run --Werror {} +
}

lint_staged() {
	init_staged

	staged_in "$C_CHECK_DIRS" "$C_EXT_RE" > "$WORK/c_files"
	if [ ! -s "$WORK/c_files" ]; then
		exit 0
	fi

	require_tool clang-format
	echo "==> clang-format..."
	while IFS= read -r f; do
		if clang-format --dry-run --Werror "$f" >/dev/null 2>&1; then
			continue
		fi
		if ! clang-format -i "$f"; then
			echo "" >&2
			echo "clang-format failed on $f." >&2
			exit 1
		fi
		printf '%s\n' "$f" >> "$FORMATTED"
	done < "$WORK/c_files"

	stage_formatted
}

if [ "${1:-}" = "--staged" ]; then
	[ "$#" -eq 1 ] || usage
	lint_staged
	exit 0
fi

[ "$#" -eq 0 ] || usage
lint_all
