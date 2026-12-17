#!/usr/bin/env bash
# 编译 bsp/os/linux 内核树 (riscv64), 产出 Image 与 vmlinux。
#
#   - 配置来源: bsp/configs/linux/base.config
#               叠加 bsp/configs/linux/*.config 的配置分片
#   - 产物:     arch/riscv/boot/Image
#               vmlinux
#
# 工具链三种
#   gcc          标准 Debian 交叉 gcc
#   clang        标准 clang + lld, 内核无厂商私有指令, 无需 custom-llvm
#   custom-llvm  厂商定制 clang 22 + lld
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/toolchain.sh"

usage() {
    cat <<EOF
用法: $0 [make 目标 ...]

    $0                      按内核默认目标构建 (gcc)
    TOOLCHAIN=clang $0      标准 clang 构建
    TOOLCHAIN=custom-llvm $0
    $0 Image                只构建 Image

无参数时按内核的默认目标构建; 参数原样传给 make.
环境变量:
    TOOLCHAIN   工具链, 取 gcc、clang 或 custom-llvm, 默认 gcc
    JOBS        并行数, 默认 8
EOF
}

for arg in "$@"; do
    case "$arg" in
        -h | --help)
            usage
            exit 0
            ;;
    esac
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LINUX="$ROOT/bsp/os/linux"
CONFIG_REF="$ROOT/bsp/configs/linux/base.config"

# 默认 8 路并行, 与 base.config 头注释的 -j8 一致; 可 JOBS=N ./build-linux.sh 覆盖。
JOBS="${JOBS:-8}"
# 默认 gcc
TOOLCHAIN="${TOOLCHAIN:-gcc}"

# 前置检查: 内核源码树与参考配置缺一不可。
if [ ! -f "$LINUX/Makefile" ]; then
    echo "错误: 缺少内核源码树 $LINUX 需自行配置" >&2
    exit 1
fi
if [ ! -f "$CONFIG_REF" ]; then
    echo "错误: 缺少参考配置 $CONFIG_REF" >&2
    exit 1
fi

case "$TOOLCHAIN" in
    gcc)
        require_commands riscv64-linux-gnu-gcc riscv64-linux-gnu-ld
        MAKE_FLAGS=(HOSTCC=gcc ARCH=riscv CROSS_COMPILE=riscv64-linux-gnu-)
        ;;
    clang)
        require_commands clang clang++ ld.lld
        MAKE_FLAGS=(LLVM=1 HOSTCC=gcc ARCH=riscv CROSS_COMPILE=riscv64-linux-gnu-)
        ;;
    custom-llvm)
        check_llvm_bindir "$CUSTOM_LLVM_BIN"
        MAKE_FLAGS=(LLVM=1 HOSTCC=gcc ARCH=riscv \
            "LLVM_PREFIX=$CUSTOM_LLVM_BIN/" \
            "PATH=$CUSTOM_LLVM_BIN:$PATH" \
            CROSS_COMPILE=riscv64-unknown-linux-gnu-)
        ;;
    *)
        echo "错误: 缺乏已知的编译工具链 (当前: $TOOLCHAIN)" >&2
        exit 1
        ;;
esac

cd "$LINUX"

# olddefconfig 重跑 Kconfig, 使编译器探测
# 符号如CONFIG_CC_IS_GCC / CONFIG_CC_IS_CLANG 等与所选工具链一致。
cp "$CONFIG_REF" .config
# 配置分片按文件名顺序追加; Kconfig 以最后一次赋值为准.
for fragment in "$ROOT"/bsp/configs/linux/*.config; do
    [ -f "$fragment" ] || continue
    if [ "$fragment" = "$CONFIG_REF" ]; then
        continue
    fi
    cat "$fragment" >> .config
done
make "${MAKE_FLAGS[@]}" olddefconfig

# 编译内核。
# 与 base.config 头注释的命令一致
# 传参则透传给 make，例如 `./build-linux.sh Image`。
make "${MAKE_FLAGS[@]}" -j"$JOBS" "$@"

ls -l arch/riscv/boot/Image vmlinux
