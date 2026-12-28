#!/usr/bin/env bash
# SPDX-LICENSE-IDENTIFIER: MIT
# 检查 Python 源码的静态规则与格式.
#
# 用法:
#   py.sh          检查全部维护的 Python 源码.
#   py.sh --staged 只检查已暂存的文件, 格式化不合规的文件并重新加入索引.

set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
. "$script_dir/common.sh"

cd "$(git rev-parse --show-toplevel)" || exit 1

PY_CHECK_DIRS="pyremu tests tools ex. setup.py"
PY_EXT_RE='\.py$'

TAB=$(printf '\t')

lint_all() {
	require_tool uv
	echo "==> ruff check..."
	uv run ruff check .
	echo "==> ruff format..."
	uv run ruff format --check .
}

lint_staged() {
	init_staged

	staged_in "$PY_CHECK_DIRS" "$PY_EXT_RE" > "$WORK/py_files"
	if [ ! -s "$WORK/py_files" ]; then
		exit 0
	fi

	require_tool uv
	echo "==> ruff check..."
	if ! xargs -r -d '\n' uv run ruff check < "$WORK/py_files"; then
		echo "" >&2
		echo "ruff check failed." >&2
		exit 1
	fi
	echo "==> ruff format..."
	if ! xargs -r -d '\n' uv run ruff format --check \
		< "$WORK/py_files" >/dev/null 2>&1; then
		git hash-object --stdin-paths < "$WORK/py_files" \
			> "$WORK/py_before" || exit 1
		if ! xargs -r -d '\n' uv run ruff format < "$WORK/py_files"; then
			echo "ruff format failed." >&2
			exit 1
		fi
		git hash-object --stdin-paths < "$WORK/py_files" \
			> "$WORK/py_after" || exit 1
		paste -d "$TAB" "$WORK/py_files" "$WORK/py_before" "$WORK/py_after" \
			| awk -F "$TAB" '$2 != $3 { print $1 }' >> "$FORMATTED"
		if ! xargs -r -d '\n' uv run ruff format --check \
			< "$WORK/py_files" >/dev/null 2>&1; then
			echo "ruff format left files unformatted:" >&2
			xargs -r -d '\n' uv run ruff format --check \
				< "$WORK/py_files" >&2
			exit 1
		fi
	fi

	stage_formatted
}

if [ "${1:-}" = "--staged" ]; then
	[ "$#" -eq 1 ] || usage
	lint_staged
	exit 0
fi

[ "$#" -eq 0 ] || usage
lint_all
