#!/usr/bin/env bash
# 从内核 ELF 符号表提取网络协议栈函数的地址偏移区间.
#
# 输出文件每行两个十六进制偏移量 <start> <end>, 相对于 ELF 首个 LOAD 段的
# 虚地址. 调用方在过滤基本块轨迹后负责删除该临时结果文件.

set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)
default_patterns="$repo_root/assets/network-symbols.txt"

usage() {
	cat <<EOF
用法: $(basename "$0") [选项] <elf> <output>
EOF
}

show_help() {
	cat <<EOF
从 <elf> 的符号表提取网络协议栈函数区间并写入 <output>.

选项:
  -h, --help              显示本帮助并退出
  --usage                 显示简短用法并退出
  -p, --patterns <file>   符号前缀文本列表, 默认:
                          $default_patterns
  -n, --nm <cmd>          列出符号的命令, 默认: nm
  -r, --readelf <cmd>     读取程序头的命令, 默认: readelf

依赖:
  nm -n -S --defined-only 与 readelf -lW; 同时需要 awk 与 sort.
  nm 输出每行包含地址、大小、类型与函数名; readelf -lW 输出首个 LOAD 段
  的虚地址, 用作偏移量基准. <output> 每行输出 "start end", 均为十六进制
  偏移量, 仅包含文本列表中前缀匹配的函数符号. 符号前缀列表可由
  --patterns 按目标操作系统替换.

EOF
}

patterns_file=$default_patterns
nm_cmd=${NM:-nm}
readelf_cmd=${READELF:-readelf}

while [ "$#" -gt 0 ]; do
	case "$1" in
		-h | --help)
			show_help
			exit 0
			;;
		--usage)
			usage
			exit 0
			;;
		-p | --patterns)
			patterns_file=${2:?--patterns 需要参数}
			shift 2
			;;
		--patterns=*)
			patterns_file=${1#*=}
			shift
			;;
		-n | --nm)
			nm_cmd=${2:?--nm 需要参数}
			shift 2
			;;
		--nm=*)
			nm_cmd=${1#*=}
			shift
			;;
		-r | --readelf)
			readelf_cmd=${2:?--readelf 需要参数}
			shift 2
			;;
		--readelf=*)
			readelf_cmd=${1#*=}
			shift
			;;
		--)
			shift
			break
			;;
		-*)
			echo "未知选项: $1" >&2
			usage >&2
			exit 2
			;;
		*)
			break
			;;
	esac
done

if [ "$#" -ne 2 ]; then
	usage >&2
	exit 2
fi

binary=$1
output=$2

if [ ! -f "$patterns_file" ]; then
	echo "错误: 找不到符号前缀列表: $patterns_file" >&2
	exit 1
fi

if [ ! -f "$binary" ]; then
	echo "错误: 找不到 ELF 文件: $binary" >&2
	exit 1
fi

for tool in "$nm_cmd" "$readelf_cmd" awk sort; do
	if ! command -v "$tool" >/dev/null 2>&1; then
		echo "错误: 缺少命令: $tool" >&2
		exit 1
	fi
done

combined=
while IFS= read -r line || [ -n "$line" ]; do
	line=${line%%#*}
	line=${line//[[:space:]]/}
	[ -n "$line" ] || continue
	if [[ ! "$line" =~ ^[A-Za-z0-9_]+$ ]]; then
		echo "错误: 非法的符号前缀: $line" >&2
		exit 1
	fi
	combined="${combined:+$combined|}${line}"
done < "$patterns_file"

if [ -z "$combined" ]; then
	echo "错误: 符号前缀列表为空: $patterns_file" >&2
	exit 1
fi
network_pattern="^($combined)"

load_vaddr=$("$readelf_cmd" -lW "$binary" | awk '$1 == "LOAD" { print $3; exit }')
if [ -z "$load_vaddr" ]; then
	echo "错误: 无法读取 ELF LOAD 段: $binary" >&2
	exit 1
fi
load_vaddr=${load_vaddr#0x}
if [[ ! "$load_vaddr" =~ ^[0-9A-Fa-f]+$ ]]; then
	echo "错误: ELF LOAD 虚地址非法: $load_vaddr" >&2
	exit 1
fi

tmp=$(mktemp "${output}.tmp.XXXXXX")
trap 'rm -f "$tmp"' EXIT
base=$((0x$load_vaddr))

while read -r address size type name; do
	[ -n "${address:-}" ] || continue
	case "$type" in
		t | T) ;;
		*) continue ;;
	esac
	[[ "$name" =~ $network_pattern ]] || continue
	[ -n "${size:-}" ] || continue
	address=${address#0x}
	size=${size#0x}
	if [[ ! "$address" =~ ^[0-9A-Fa-f]+$ ]] ||
		[[ ! "$size" =~ ^[0-9A-Fa-f]+$ ]]; then
		continue
	fi
	start=$((0x$address))
	length=$((0x$size))
	(( length > 0 )) || continue
	(( offset_start = start - base ))
	(( offset_start >= 0 )) || continue
	(( offset_end = offset_start + length ))
	printf '%x %x\n' "$offset_start" "$offset_end" >> "$tmp"
done < <(
	"$nm_cmd" -n -S --defined-only "$binary" |
		awk -v pattern="$network_pattern" \
			'($3 == "t" || $3 == "T") && $4 ~ pattern { print }'
)

if [ ! -s "$tmp" ]; then
	echo "错误: 未找到网络协议栈符号: $binary" >&2
	exit 1
fi

mkdir -p "$(dirname "$output")"
sort -k1,1 "$tmp" > "$output"
