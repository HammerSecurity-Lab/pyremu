#!/usr/bin/env bash
# SPDX-LICENSE-IDENTIFIER: MIT
# 检查 Rust 源码的格式.
#
# 用法:
#   rs.sh          检查全部维护的 Rust 源码.
#   rs.sh --staged 只检查已暂存的文件, 格式化不合规的文件并重新加入索引.

set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
. "$script_dir/common.sh"

cd "$(git rev-parse --show-toplevel)" || exit 1

RS_CHECK_DIRS="pyremu/lib bsp/sittim"
RS_EXT_RE='\.rs$'

# 由文件所在目录向上查找最近的 Cargo.toml, 取其 edition; 找不到时取 2021.
crate_edition() {
	local dir edition
	dir=$(dirname "$1")
	while [ "$dir" != "." ] && [ "$dir" != "/" ]; do
		if [ -f "$dir/Cargo.toml" ]; then
			edition=$(sed -n \
				's/^edition[[:space:]]*=[[:space:]]*"\([0-9][0-9]*\)".*/\1/p' \
				"$dir/Cargo.toml" | head -n 1)
			if [ -n "$edition" ]; then
				echo "$edition"
				return 0
			fi
		fi
		dir=$(dirname "$dir")
	done
	echo 2021
}

lint_all() {
	require_tool rustfmt
	echo "==> rustfmt..."
	local failed=0
	local file edition
	while IFS= read -r file; do
		[[ $file =~ $RS_EXT_RE ]] || continue
		edition=$(crate_edition "$file")
		if ! rustfmt --check --config skip_children=true \
			--edition "$edition" "$file"; then
			failed=1
		fi
	done < <(git -c core.quotePath=false ls-files -- $RS_CHECK_DIRS)
	if [ "$failed" -ne 0 ]; then
		exit 1
	fi
}

lint_staged() {
	init_staged

	staged_in "$RS_CHECK_DIRS" "$RS_EXT_RE" > "$WORK/rs_files"
	if [ ! -s "$WORK/rs_files" ]; then
		exit 0
	fi

	require_tool rustfmt
	echo "==> rustfmt..."
	while IFS= read -r f; do
		edition=$(crate_edition "$f")
		if rustfmt --check --config skip_children=true --edition "$edition" \
			"$f" >/dev/null 2>&1; then
			continue
		fi
		if ! rustfmt --config skip_children=true --edition "$edition" "$f"; then
			echo "" >&2
			echo "rustfmt failed on $f (edition $edition)." >&2
			exit 1
		fi
		printf '%s\n' "$f" >> "$FORMATTED"
	done < "$WORK/rs_files"

	stage_formatted
}

if [ "${1:-}" = "--staged" ]; then
	[ "$#" -eq 1 ] || usage
	lint_staged
	exit 0
fi

[ "$#" -eq 0 ] || usage
lint_all
