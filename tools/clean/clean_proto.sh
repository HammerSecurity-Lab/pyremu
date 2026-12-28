#!/usr/bin/env bash
# 清理 test-proto 在 build/proto_diff 下生成的端点载荷产物.
#
# 用法:
#   clean_proto.sh PAYLOAD_DIR OUTPUT_DIR STATUS
#   clean_proto.sh --force PAYLOAD_DIR
#
# 只有端点日志中检测到内核崩溃 (panic、Oops、无法处理的缺页等) 时才保留产物;
# 用户态失败、超时或正常结束都删除产物. --force 无条件清理.

set -u

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
	warn_color=$'\033[1;33m'
	alert_color=$'\033[1;31m'
	reset_color=$'\033[0m'
else
	warn_color=
	alert_color=
	reset_color=
fi

payload_dir=
output_dir=
status=
is_forced=0

if [ "${1:-}" = "--force" ]; then
	is_forced=1
	payload_dir="${2:?缺少载荷目录}"
else
	payload_dir="${1:?缺少载荷目录}"
	output_dir="${2:?缺少输出目录}"
	status="${3:?缺少退出码}"
fi

clean_payloads() {
	rm -rf "$payload_dir"/stage-* \
		"$payload_dir"/init-tx* \
		"$payload_dir"/init-rx* \
		"$payload_dir"/initramfs-tx-* \
		"$payload_dir"/initramfs-rx-* \
		"$payload_dir"/init-loader \
		"$payload_dir"/freebsd-init-loader \
		"$payload_dir"/initramfs-loader* \
		"$payload_dir"/stage-loader
}

warn() {
	printf '%s%s%s\n' "$warn_color" "$*" "$reset_color"
}

alert() {
	printf '%s%s%s\n' "$alert_color" "$*" "$reset_color"
}

has_timeout() {
	local summary
	while IFS= read -r summary; do
		if grep -Eq '"timed_out"[[:space:]]*:[[:space:]]*true' "$summary"; then
			return 0
		fi
	done < <(find "$output_dir" -name summary.json -type f 2>/dev/null)
	return 1
}

has_kernel_crash() {
	local log
	while IFS= read -r log; do
		if grep -Eq \
			'Kernel panic|Oops|Unable to handle kernel|Internal error|sbi_trap_error|BUG: unable to handle|general protection fault|Fatal exception' \
			"$log"; then
			return 0
		fi
	done < <(find "$output_dir" \( -name tx.log -o -name rx.log \) -type f 2>/dev/null)
	return 1
}

if [ "$is_forced" -eq 1 ]; then
	clean_payloads
	echo "已清理 $payload_dir 下的端点载荷产物"
	exit 0
fi

if has_kernel_crash; then
	if has_timeout; then
		alert "test-proto 运行超时并检测到内核崩溃, 保留 $payload_dir 下的构建产物"
	else
		alert "检测到内核崩溃, 保留 $payload_dir 下的构建产物"
	fi
	exit 0
fi

clean_payloads
if has_timeout; then
	warn "test-proto 运行超时, 未检测到内核崩溃, 已清理 $payload_dir 下的端点载荷产物"
elif [ "$status" -ne 0 ]; then
	warn "test-proto 退出码 $status, 已清理 $payload_dir 下的端点载荷产物"
fi
