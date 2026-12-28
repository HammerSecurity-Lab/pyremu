#!/usr/bin/env bash
# SPDX-LICENSE-IDENTIFIER: MIT
# perf 采样与解析入口, 供 tools/profile/perf.py 调用.
#
# 用法:
#   perf.sh record <perf 路径> <输出文件> <采样频率> <pid>
#   perf.sh script <perf 路径> <perf.data 路径>

set -euo pipefail

if [ "$#" -lt 1 ]; then
	echo "用法: $0 record|script ..." >&2
	exit 2
fi

command_name=$1
shift

case "$command_name" in
	record)
		if [ "$#" -ne 4 ]; then
			echo "用法: $0 record <perf 路径> <输出文件> <采样频率> <pid>" >&2
			exit 2
		fi
		perf=$1
		data=$2
		rate=$3
		pid=$4
		exec "$perf" record -o "$data" -e cpu-clock -F "$rate" -g \
			--call-graph dwarf,16384 -p "$pid"
		;;
	script)
		if [ "$#" -ne 2 ]; then
			echo "用法: $0 script <perf 路径> <perf.data 路径>" >&2
			exit 2
		fi
		perf=$1
		data=$2
		exec "$perf" script -i "$data"
		;;
	*)
		echo "未知子命令: $command_name" >&2
		exit 2
		;;
esac
