#!/usr/bin/env bash
# 从 vendor/musl 重建 bsp/musl-gc-sysroot.
# 目标为 riscv64gc/lp64d 静态 musl sysroot.
#
# bsp/eval-suites/fn_apps/*/Makefile 用它交叉编译飞地载荷.
# libc.a 与 libm.a 及 crt 目标文件来自 musl 构建.
# libgcc.a 与 crtbeginT.o 及 crtend.o 来自 glibc 交叉 GCC.
# libgcc_s.a 来自裸机 riscv64-unknown-elf GCC.
# rustc 对 musl 目标追加 -lgcc_s 以解析 _Unwind_*.
# glibc 版 libgcc_eh.a 依赖 _dl_find_object, musl 无此符号.
#
# 必须使用 -march=rv64gc -mabi=lp64d.
# 该 ABI 与载荷 printf("%f") 的传参约定一致.
# 退化为软浮点 lp64 会使浮点参数错位.
#
# 全新 clone 需先执行 git submodule update --init vendor/musl.
set -euo pipefail

usage() {
    cat <<EOF
用法: $0

从 vendor/musl 重建 bsp/musl-gc-sysroot.
目标为 riscv64gc/lp64d 静态 musl sysroot.
无参数, 无选项.

前置: git submodule update --init vendor/musl.
需要 clang, llvm-ar, llvm-ranlib, riscv64-linux-gnu-gcc 与
riscv64-unknown-elf-gcc.
EOF
}

case "${1:-}" in
    -h | --help)
        usage
        exit 0
        ;;
esac

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MUSL_SRC="$ROOT/vendor/musl"
SYSROOT="$ROOT/bsp/musl-gc-sysroot"

# 标准 clang, llvm-ar 与 llvm-ranlib.
CLANG="clang"
LLVM_AR="llvm-ar"
LLVM_RANLIB="llvm-ranlib"

# 交叉 GCC 的运行时目录.
# 由 -print-file-name 取得 libgcc.a 的实际位置, 不硬编码版本号.
GCC="riscv64-linux-gnu-gcc"
GCC_DIR="$(dirname "$("$GCC" -print-file-name=libgcc.a)")"

# 裸机 riscv64-unknown-elf GCC 的 rv64iafd/lp64d multilib.
# 该 libgcc.a 含基础算术与 _Unwind_* 符号, 且不依赖 glibc 专有符号.
# 用 -march 与 -mabi 选中该 multilib 后再定位 libgcc.a 目录.
# multilib 目录名随工具链构建参数变化, 不可硬编码.
ELF_GCC="riscv64-unknown-elf-gcc"
ELF_GCC_DIR="$(dirname "$("$ELF_GCC" -march=rv64iafd -mabi=lp64d -print-file-name=libgcc.a)")"

MUSL_CFLAGS="--target=riscv64-linux-musl -march=rv64gc -mabi=lp64d -fuse-ld=lld"

# 前置检查, 工具链缺一即报错.
for cc in "$CLANG" "$LLVM_AR" "$LLVM_RANLIB" "$GCC" "$ELF_GCC"; do
    if ! command -v "$cc" >/dev/null 2>&1; then
        echo "错误: 缺少工具链 $cc" >&2
        echo "  安装: apt install clang lld gcc-riscv64-linux-gnu gcc-riscv64-unknown-elf" >&2
        exit 1
    fi
done

cd "$MUSL_SRC"

# 清掉上次配置与构建产物, 避免残留旧 ABI 的对象.
make distclean >/dev/null 2>&1 || true

./configure \
    --target=riscv64 \
    --prefix=/ \
    --disable-shared \
    CC="$CLANG" \
    CFLAGS="$MUSL_CFLAGS" \
    AR="$LLVM_AR" \
    RANLIB="$LLVM_RANLIB"

make -j"$(nproc)"

# 安装 musl 静态库与 crt 到 sysroot.
# 目标文件位于 lib/libc.a, lib/libm.a, lib/crt*.o 与 lib/Scrt1.o.
rm -rf "$SYSROOT"
make install DESTDIR="$SYSROOT"

# 头文件沿用源码树 vendor/musl/include 与 arch bits.
# sysroot 内的 include 冗余, 删除.
rm -rf "$SYSROOT/include"

# 复制 GCC 运行时, 满足 clang -static 的隐式 -lgcc_eh 与 crtbeginT 及 crtend.
mkdir -p "$SYSROOT/lib"
cp "$GCC_DIR/libgcc.a"    "$SYSROOT/lib/libgcc.a"
cp "$ELF_GCC_DIR/libgcc.a" "$SYSROOT/lib/libgcc_s.a"
cp "$GCC_DIR/crtbeginT.o" "$SYSROOT/lib/crtbeginT.o"
cp "$GCC_DIR/crtend.o"    "$SYSROOT/lib/crtend.o"

echo "已生成 sysroot: $SYSROOT/lib"
ls -1 "$SYSROOT/lib"
