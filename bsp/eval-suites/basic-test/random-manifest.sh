#!/bin/sh
# 从已安装的 fn_apps 载荷中随机选取若干项, 生成多载荷飞地以及批量飞地的签名
# 清单与项名列表.
#
# 用法: random-manifest.sh <签名工具> <私钥> <载荷目录> <项数> <输出目录>
#
# 载荷目录是映像内的 /eval/fn_apps. 清单记录选中文件各自的长度与 SHA-256,
# 签署一次即可在飞地内逐项校验. 项名列表按清单顺序写出一行一个名称, 由
# regress.sh 在运行时拼成 /eval/fn_apps/<名称>.
#
# 批量飞地的清单按 3 项生成, 从选中的项循环取用: 第 i 项取第(i 对选中项数取模)项.
# 项名列表只写选中的项, 运行时由批量工具按同一顺序循环交付.
#   10、100 与 1000 项档沿用同一份载荷:
#     前者用于容量与并发调度,
#     后者只验证提交被拒绝, 不引入额外载荷的结束条件.
# 不参与随机的载荷:
#   - 需要专用参数或输入文件:
#     chibicc, cfrac,
#     malloc_churn, stress_ng;
#     nc_udp;
#   - 单次运行时间过长: ising, linalg, linalg_*, Lfunc.
# 这些载荷仍由顺序测试逐一运行.
# 已被 will-not-test.txt 移出的载荷不在目录内, 不会被选中.
set -eu

signer=$1
key=$2
pool=$3
count=$4
out=$5

exclude="chibicc cfrac malloc_churn stress_ng nc_udp ising linalg Lfunc"

tmpdir=$(mktemp -d)
trap 'rm -f "$tmpdir/all" "$tmpdir/selected" "$tmpdir/cycle"; rmdir "$tmpdir"' EXIT

: >"$tmpdir/all"
for path in "$pool"/*; do
	[ -f "$path" ] || continue
	name=${path##*/}
	case " $exclude " in
	*" $name "*) continue ;;
	esac
	case "$name" in
	linalg_*) continue ;;
	esac
	# 只接受 ELF 载荷; 目录内的 test/ 等非载荷文件不参与选择.
	[ "$(head -c 4 "$path" | od -An -tx1 | tr -d ' \n')" = "7f454c46" ] || continue
	printf '%s\n' "$name" >>"$tmpdir/all"
done

total=$(wc -l <"$tmpdir/all")
if [ "$total" -lt "$count" ]; then
	echo "random-manifest: only $total eligible payloads, need $count" >&2
	exit 1
fi

shuf -n "$count" "$tmpdir/all" >"$tmpdir/selected"

mkdir -p "$out"
set --
while IFS= read -r name; do
	set -- "$@" "$pool/$name"
done <"$tmpdir/selected"
"$signer" manifest "$key" "$out/tee_multi_payload.random.manifest" "$@"
cp "$tmpdir/selected" "$out/tee_multi_payload.random.items"

awk -v n=6 '{names[NR] = $0} END {
	for (i = 1; i <= n; i++)
		print names[((i - 1) % NR) + 1]
}' "$tmpdir/selected" >"$tmpdir/cycle"
set --
while IFS= read -r name; do
	set -- "$@" "$pool/$name"
done <"$tmpdir/cycle"
"$signer" manifest "$key" "$out/tee_batch_enclaves_3.manifest" "$@"
cp "$tmpdir/selected" "$out/tee_batch_enclaves_3.items"

echo "random-manifest: $(tr '\n' ' ' <"$tmpdir/selected")"
