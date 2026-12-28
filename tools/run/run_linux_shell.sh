#!/usr/bin/env bash
# SPDX-LICENSE-IDENTIFIER: MIT
# 启动 emu-linux-sh 交互会话.
#
# 用法:
#   run_linux_shell.sh <aia|legacy> [主存大小]

set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
	echo "用法: $0 <aia|legacy> [主存大小]" >&2
	exit 2
fi

mode=$1
ram=${2:-3G}
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)

case "$mode" in
	aia)
		exec make -C "$repo_root" PYREMU_AIA=1 emu-linux-sh "ram=$ram"
		;;
	legacy)
		exec make -C "$repo_root" emu-linux-sh "ram=$ram"
		;;
	*)
		echo "未知模式: $mode" >&2
		exit 2
		;;
esac
