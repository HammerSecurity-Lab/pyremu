#!/usr/bin/env bash
# SPDX-LICENSE-IDENTIFIER: MIT
# 按字节数与分块大小组合准备协议测试载荷、启动快照或运行测试.
#
# 用法:
#   run_proto_cases.sh prepare "<字节数列表>" "<分块大小列表>" <输出目录> <是否梯度>
#   run_proto_cases.sh test "<字节数列表>" "<分块大小列表>" <输出目录> <是否梯度>
# 协议、传输方式与端点映像由 MAKEFLAGS 中的命令行变量传给子 make.

set -euo pipefail

if [ "$#" -ne 5 ]; then
	echo "用法: $0 prepare|test <字节数列表> <分块大小列表> <输出目录> <是否梯度>" >&2
	exit 2
fi

stage=$1
sizes=$2
chunks=$3
out_dir=$4
is_gradient=$5
root=$(cd "$(dirname "$0")/../.." && pwd)

trap 'exit 130' INT TERM

case "$stage" in
	prepare | test) ;;
	*)
		echo "未知阶段: $stage" >&2
		exit 2
		;;
esac

# 外层 make 会导出按字节数算出的端点映像变量; 清除后由子 make 重新计算.
unset PROTO_TX_INITRD PROTO_RX_INITRD PROTO_TIMEOUT \
	PROTO_TX_PAYLOAD PROTO_RX_PAYLOAD PROTO_CORPUS_DIR PROTO_OUTPUT

validate_number() {
	local value=$1
	local label=$2

	case "$value" in
		'' | *[!0-9]*)
			echo "无效的${label}: $value" >&2
			exit 2
			;;
	esac
}

jobs=${PROTO_JOBS:-1}
if [ "$jobs" = auto ]; then
	jobs=$(nproc 2>/dev/null || echo 1)
	case "$jobs" in
		'' | *[!0-9]* | 0) jobs=1 ;;
	esac
	mem_kb=$(awk '/^MemAvailable:/ {print $2; exit}' /proc/meminfo 2>/dev/null || true)
	case "$mem_kb" in
		'' | *[!0-9]*) mem_kb=0 ;;
	esac
	if [ "$mem_kb" -gt 0 ]; then
		by_mem=$((mem_kb / 1048576))
		if [ "$by_mem" -lt 1 ]; then
			by_mem=1
		fi
		if [ "$jobs" -gt "$by_mem" ]; then
			jobs=$by_mem
		fi
	fi
	if [ "$jobs" -gt 2 ]; then
		jobs=2
	fi
else
	validate_number "$jobs" "并发数"
	if [ "$jobs" -eq 0 ]; then
		echo "无效的并发数: $jobs" >&2
		exit 2
	fi
fi
if [ "$stage" != test ] || [ "$is_gradient" != 1 ]; then
	jobs=1
fi

failed=0
declare -A running=()

run_test_job() {
	local size=$1
	local chunk=$2
	local output=$3
	if make --no-print-directory -C "$root" test-proto-one \
		PROTO_PHASE=run \
		PROTO_BYTES="$size" \
		PROTO_CHUNK_SIZE="$chunk" \
		PROTO_OUTPUT="$output"; then
		return 0
	fi
	return 1
}

wait_one() {
	local finished_pid=""
	if wait -n -p finished_pid; then
		:
	else
		failed=$((failed + 1))
	fi
	if [ -n "$finished_pid" ]; then
		unset 'running[$finished_pid]'
	fi
}

for size in $sizes; do
	validate_number "$size" "字节数"
	if [ "$size" -eq 0 ] && [ "${PROTO_FUZZ_TIME:-0}" != 0 ]; then
		if [ "$stage" = test ]; then
			echo "test-proto: skip zero-length fuzz payload"
		fi
		continue
	fi
	for chunk in $chunks; do
		validate_number "$chunk" "分块大小"
		if [ "$chunk" -eq 0 ]; then
			echo "无效的分块大小: $chunk" >&2
			exit 2
		fi
		output=$out_dir
		if [ "$is_gradient" = 1 ]; then
			output="$out_dir/size-$size-chunk-$chunk"
		fi
		if [ "$stage" = prepare ]; then
			if ! make --no-print-directory -C "$root" test-proto-one \
				PROTO_PHASE=payload \
				PROTO_BYTES="$size" \
				PROTO_CHUNK_SIZE="$chunk"; then
				exit 1
			fi
			if ! make --no-print-directory -C "$root" test-proto-one \
				PROTO_PHASE=snapshot \
				PROTO_BYTES="$size" \
				PROTO_CHUNK_SIZE="$chunk" \
				PROTO_OUTPUT="$output"; then
				exit 1
			fi
			continue
		fi
		if [ "$jobs" -gt 1 ]; then
			while [ "${#running[@]}" -ge "$jobs" ]; do
				wait_one
			done
			run_test_job "$size" "$chunk" "$output" &
			running[$!]=1
			continue
		fi
		if ! make --no-print-directory -C "$root" test-proto-one \
			PROTO_PHASE=run \
			PROTO_BYTES="$size" \
			PROTO_CHUNK_SIZE="$chunk" \
			PROTO_OUTPUT="$output"; then
			failed=$((failed + 1))
		fi
	done
done

while [ "${#running[@]}" -gt 0 ]; do
	wait_one
done

if [ "$failed" -ne 0 ]; then
	echo "test-proto: ${failed} 个用例失败" >&2
	exit 1
fi
