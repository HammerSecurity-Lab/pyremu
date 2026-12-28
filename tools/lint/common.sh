#!/usr/bin/env bash
# SPDX-LICENSE-IDENTIFIER: MIT
# lint 脚本共用的函数, 由 py.sh、rs.sh 与 c.sh 加载.

usage() {
	echo "用法: $0 [--staged]" >&2
	exit 2
}

require_tool() {
	if ! command -v "$1" >/dev/null 2>&1; then
		echo "lint: $1 not found in PATH" >&2
		exit 1
	fi
}

# 准备本次已暂存路径的列表与格式化文件的临时清单.
init_staged() {
	STAGED=$(git -c core.quotePath=false diff --cached --name-only \
		--diff-filter=ACM)
	if [ -z "$STAGED" ]; then
		exit 0
	fi
	WORK=$(mktemp -d) || exit 1
	trap 'rm -rf "$WORK"' EXIT
	FORMATTED="$WORK/formatted"
	: > "$FORMATTED"
}

# 从暂存路径中取出落在给定路径内、扩展名匹配且存在于工作区的文件.
# $1 为以空格分隔的目录或文件列表, $2 为扩展名的正则.
staged_in() {
	local prefix
	prefix=$(printf '%s' "$1" | tr ' ' '|')
	printf '%s\n' "$STAGED" \
		| grep -E "^($prefix)(/|$)" \
		| grep -E "$2" \
		| while IFS= read -r f; do
			if [ -f "$f" ]; then
				printf '%s\n' "$f"
			fi
		done || true
}

stage_formatted() {
	if [ -s "$FORMATTED" ]; then
		echo "==> formatted files will be staged:"
		sed 's/^/    /' "$FORMATTED"
		while IFS= read -r f; do
			git add -- "$f"
		done < "$FORMATTED"
	fi
}
