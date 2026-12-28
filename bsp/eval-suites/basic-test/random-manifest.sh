#!/bin/sh
# 从已安装的 fn_apps 载荷中随机选取若干项, 生成两类签名清单与项名列表.
#
# 载荷目录是映像内的 /eval/fn_apps. 清单记录各载荷的长度与 SHA-256, 签署一次
# 即可在飞地内逐项校验. 项名列表按清单顺序写出一行一个名称, 由 regress.sh 在
# 运行时拼成 /eval/fn_apps/<名称>.
#
# 两类清单使用不同的拼接策略:
#
#   单飞地多载荷: 选中项每项只出现一次, 按选中顺序直接签名. 项名列表与清单的
#   项一一对应, 由 tee_multi_payload 逐项装载为同一飞地内的进程.
#
#   批量飞地: 先生成选中项的一个随机排列, 再把该排列按顺序反复拼接, 截断到
#   目标项数后签名. 清单保存完整的拼接序列; 项名列表保存这次排列, 批量工具按
#   同一排列循环交付成员, 因此第 i 名成员拿到的载荷与清单第 i 项一致, 且相邻
#   成员不总是同一份载荷. 500 项在基础布局下可提交, 1000 项验证 540 的原子
#   拒绝, 清单本身仍按同一规则生成.
#
# 不参与随机的载荷:
#   - 需要专用参数或输入文件:
#     chibicc, cfrac,
#     malloc_churn, stress_ng;
#     nc_udp;
#   - 单次运行时间过长: ising, linalg, linalg_*, Lfunc.
# 这些载荷仍由顺序测试逐一运行.
# 已被 will-not-test.txt 移出的载荷不在目录内, 不会被选中.

set -eu

usage() {
	cat <<EOF
usage: random-manifest.sh <signer> <private_key> <payload_dir> <count> <out_dir>

  signer       签名工具路径
  private_key  attestation 私钥
  payload_dir  已安装的 fn_apps 目录
  count        预期集合的载荷数
  out_dir      清单与项名列表的输出目录

生成:
  tee_multi_payload.random.manifest  单飞地多载荷, 每项一次
  tee_multi_payload.random.items     对应的项名列表
  tee_batch_enclaves_<n>.manifest    批量飞地, 随机排列循环拼接并截断到 n 项
  tee_batch_enclaves_<n>.items       该排列的项名列表, 由批量工具循环交付
EOF
}

if [ "$#" -eq 1 ] && { [ "$1" = "-h" ] || [ "$1" = "--help" ]; }; then
	usage
	exit 0
fi
if [ "$#" -ne 5 ]; then
	usage >&2
	exit 2
fi

signer=$1
key=$2
pool=$3
count=$4
out=$5

case "$count" in
'' | *[!0-9]*)
	echo "random-manifest: count must be a positive integer" >&2
	exit 2
	;;
esac
if [ "$count" -le 0 ]; then
	echo "random-manifest: count must be a positive integer" >&2
	exit 2
fi

exclude="chibicc cfrac malloc_churn stress_ng nc_udp ising linalg Lfunc"

tmpdir=$(mktemp -d)
trap 'rm -f "$tmpdir/all" "$tmpdir/selected" "$tmpdir/perm" \
	"$tmpdir/cycle" "$tmpdir/seq"; rmdir "$tmpdir"' EXIT

# 收集候选载荷: 排除不适用项, 只接受 ELF 文件.
: >"$tmpdir/all"
for path in "$pool"/*; do
	[ -f "$path" ] || continue
	name=${path##*/}
	case " $exclude " in
	*" $name "*) continue ;;
	esac
	# linalg_2m 这类按内存规模命名的变体不在 exclude 的精确名单内.
	case "$name" in
	linalg_*) continue ;;
	esac
	[ "$(head -c 4 "$path" | od -An -tx1 | tr -d ' \n')" = "7f454c46" ] || continue
	printf '%s\n' "$name" >>"$tmpdir/all"
done

total=$(wc -l <"$tmpdir/all")
if [ "$total" -lt "$count" ]; then
	echo "random-manifest: only $total eligible payloads, need $count" >&2
	exit 1
fi

# 预期集合: 不放回地随机选取, 名称互不相同.
shuf -n "$count" "$tmpdir/all" >"$tmpdir/selected"

# 按名称文件的顺序签名清单: 每行一个名称, 逐个拼接为载荷路径.
sign_names() {
	manifest=$1
	names=$2
	set --
	while IFS= read -r name; do
		set -- "$@" "$pool/$name"
	done <"$names"
	"$signer" manifest "$key" "$manifest" "$@"
}

# 批量清单的序列: 随机排列一次, 顺序循环拼接, 截断到目标项数.
# 结果写入 $tmpdir/seq, 排列本身留在 $tmpdir/perm 供项名列表使用.
make_batch_cycle() {
	size=$1
	shuf "$tmpdir/selected" >"$tmpdir/perm"
	: >"$tmpdir/cycle"
	filled=0
	while [ "$filled" -lt "$size" ]; do
		cat "$tmpdir/perm" >>"$tmpdir/cycle"
		filled=$((filled + count))
	done
	head -n "$size" "$tmpdir/cycle" >"$tmpdir/seq"
}

mkdir -p "$out"

# 策略一: 单飞地多载荷, 每项只出现一次.
sign_names "$out/tee_multi_payload.random.manifest" "$tmpdir/selected"
cp "$tmpdir/selected" "$out/tee_multi_payload.random.items"

# 策略二: 批量飞地, 随机排列后顺序循环拼接并截断.
for size in 3 10 100 256 500 1000; do
	make_batch_cycle "$size"
	sign_names "$out/tee_batch_enclaves_${size}.manifest" "$tmpdir/seq"
	cp "$tmpdir/perm" "$out/tee_batch_enclaves_${size}.items"
done

echo "random-manifest: $(tr '\n' ' ' <"$tmpdir/selected")"
