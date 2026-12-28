#!/usr/bin/env bash
# SPDX-LICENSE-IDENTIFIER: MIT
# 按字节数与分块大小组合准备协议测试载荷、启动快照或运行测试.
#
# 用法:
#   run_proto_cases.sh prepare "<字节数列表>" "<分块大小列表>" <输出目录> <是否梯度> \
#     ["<发送端 OS 列表>"] ["<接收端 OS 列表>"]
#   run_proto_cases.sh test "<字节数列表>" "<分块大小列表>" <输出目录> <是否梯度> \
#     ["<发送端 OS 列表>"] ["<接收端 OS 列表>"]
# 协议、传输方式与端点映像由 MAKEFLAGS 中的命令行变量传给子 make.

set -euo pipefail

if [ "$#" -ne 5 ] && [ "$#" -ne 7 ]; then
	echo "用法: $0 prepare|test <字节数列表> <分块大小列表> <输出目录> <是否梯度> [<发送端 OS> <接收端 OS>]" >&2
	exit 2
fi

stage=$1
sizes=$2
chunks=$3
out_dir=$4
is_gradient=$5
tx_os_list=${6:-linux}
rx_os_list=${7:-linux}
root=$(cd "$(dirname "$0")/../.." && pwd)
case "$out_dir" in
	/*) ;;
	*) out_dir="$root/$out_dir" ;;
esac
payload_dir=${proto_payload_dir:-${PROTO_PAYLOAD_DIR:-$root/build/proto_diff}}
cleanup_done=0

clean_after_test() {
	local status=$1
	[ "$cleanup_done" -eq 1 ] && return 0
	if [ "$stage" = test ] || [ "$status" -ne 0 ]; then
		cleanup_done=1
		"$root/tools/clean/clean_proto.sh" \
			"$payload_dir" "$out_dir" "$status" || true
	fi
}
trap 'clean_after_test $?' EXIT

# 收到中断时等待后台 make 作业先完成清理再退出: 立即退出会让外层 make 提前
# 返回, 后台子进程的清理与提示符交错, 看起来需要再次中断.
on_interrupt() {
	trap '' INT TERM
	local pid
	for pid in "${!running[@]}"; do
		wait "$pid" 2>/dev/null || true
	done
	exit 130
}

case "$stage" in
	prepare | test) ;;
	*)
		echo "未知阶段: $stage" >&2
		exit 2
		;;
esac

# 外层 make 会导出按字节数算出的端点映像变量; 清除后由子 make 重新计算.
unset proto_tx_initrd proto_rx_initrd proto_tx_payload proto_rx_payload \
	proto_corpus_dir proto_output proto_run_args proto_run_sizes \
	proto_loader_initrd proto_loader_init proto_bsd_deps \
	PROTO_TX_INITRD PROTO_RX_INITRD PROTO_TIMEOUT \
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

os_pairs=()
for tx_os in $tx_os_list; do
	for rx_os in $rx_os_list; do
		os_pairs+=("$tx_os $rx_os")
	done
done
if [ "${#os_pairs[@]}" -eq 0 ]; then
	echo "无效的操作系统列表: $tx_os_list / $rx_os_list" >&2
	exit 2
fi
pair_count=${#os_pairs[@]}

is_diff_check=${PROTO_DIFF_CHECK:-0}
case "$is_diff_check" in
	0 | 1) ;;
	*)
		echo "无效的 PROTO_DIFF_CHECK: $is_diff_check" >&2
		exit 2
		;;
esac

endpoint_ram_mb() {
	local os_name=$1
	local role=$2
	local value=""
	if [ "$role" = tx ]; then
		value=${PROTO_TX_RAM_MB:-}
	else
		value=${PROTO_RX_RAM_MB:-}
	fi
	case "$value" in
		'' | *[!0-9]*) ;;
		*)
			if [ "$value" -gt 0 ]; then
				echo "$value"
				return
			fi
			;;
	esac
	if [ "$os_name" = bsd ]; then
		echo 1024
	else
		echo 128
	fi
}

max_job_mb=0
for pair in "${os_pairs[@]}"; do
	tx_os=${pair%% *}
	rx_os=${pair#* }
	tx_mb=$(endpoint_ram_mb "$tx_os" tx)
	rx_mb=$(endpoint_ram_mb "$rx_os" rx)
	job_mb=$((tx_mb + rx_mb + 64))
	if [ "$job_mb" -gt "$max_job_mb" ]; then
		max_job_mb=$job_mb
	fi
done

size_count=0
for _size in $sizes; do
	size_count=$((size_count + 1))
done
chunk_count=0
for _chunk in $chunks; do
	chunk_count=$((chunk_count + 1))
done
case_count=$((pair_count * size_count * chunk_count))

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
	if [ "$mem_kb" -gt 0 ] && [ "$max_job_mb" -gt 0 ]; then
		by_mem=$((mem_kb * 3 / 4 / ($max_job_mb * 1024)))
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
if [ "$stage" != test ] || [ "$case_count" -le 1 ]; then
	jobs=1
fi

failed=0
declare -A running=()
trap on_interrupt INT
trap 'exit 130' TERM

case_output() {
	local tx_os=$1
	local rx_os=$2
	local size=$3
	local chunk=$4
	local base=$out_dir
	if [ "$pair_count" -gt 1 ]; then
		base="$out_dir/os-$tx_os-$rx_os"
	fi
	if [ "$is_gradient" = 1 ] || [ "$pair_count" -gt 1 ]; then
		echo "$base/size-$size-chunk-$chunk"
		return
	fi
	echo "$base"
}

run_case() {
	local phase=$1
	local tx_os=$2
	local rx_os=$3
	local size=$4
	local chunk=$5
	local output=$6
	local target=test-proto-one
	if [ "$phase" = run ]; then
		target=test-proto-run-one
	fi
	if [ "$phase" = payload ]; then
		PROTO_DEFER_PAYLOAD_CLEANUP=1 \
		PYTHON_GIL=0 \
		make --no-print-directory -C "$root" "$target" \
			PROTO_PHASE="$phase" \
			PROTO_TX_OS="$tx_os" \
			PROTO_RX_OS="$rx_os" \
			PROTO_BYTES="$size" \
			PROTO_CHUNK_SIZE="$chunk"
		return
	fi
	PROTO_DEFER_PAYLOAD_CLEANUP=1 \
	PYTHON_GIL=0 \
	make --no-print-directory -C "$root" "$target" \
		PROTO_PHASE="$phase" \
		PROTO_TX_OS="$tx_os" \
		PROTO_RX_OS="$rx_os" \
		PROTO_BYTES="$size" \
		PROTO_CHUNK_SIZE="$chunk" \
		PROTO_OUTPUT="$output"
}

run_test_job() {
	local tx_os=$1
	local rx_os=$2
	local size=$3
	local chunk=$4
	local output=$5
	if run_case run "$tx_os" "$rx_os" "$size" "$chunk" "$output"; then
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

for pair in "${os_pairs[@]}"; do
	tx_os=${pair%% *}
	rx_os=${pair#* }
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
			output=$(case_output "$tx_os" "$rx_os" "$size" "$chunk")
			if [ "$stage" = prepare ]; then
				if ! run_case payload "$tx_os" "$rx_os" \
					"$size" "$chunk" "$output"; then
					exit 1
				fi
				if ! run_case snapshot "$tx_os" "$rx_os" \
					"$size" "$chunk" "$output"; then
					exit 1
				fi
				continue
			fi
			if [ "$jobs" -gt 1 ]; then
				while [ "${#running[@]}" -ge "$jobs" ]; do
					wait_one
				done
				run_test_job "$tx_os" "$rx_os" "$size" "$chunk" "$output" &
				running[$!]=1
				continue
			fi
			if ! run_test_job "$tx_os" "$rx_os" "$size" "$chunk" "$output"; then
				failed=$((failed + 1))
			fi
		done
	done
done

while [ "${#running[@]}" -gt 0 ]; do
	wait_one
done

if [ "$failed" -ne 0 ]; then
	echo "test-proto: ${failed} 个用例失败" >&2
	exit 1
fi
if [ "$stage" = test ] && [ "$is_diff_check" = 1 ]; then
	runtime_report="$payload_dir/runtime/pyremu-proto/pyremu-proto"
	if [ ! -x "$runtime_report" ]; then
		echo "test-proto: 缺少冻结报告可执行文件: $runtime_report" >&2
		exit 1
	fi
	(cd "$root" && PYTHON_GIL=0 "$runtime_report" -u -m bsp.trig_proto.report \
		"$out_dir" --os-diff \
		--reference "${PROTO_DIFF_REFERENCE:-linux-linux}") || exit $?
fi
