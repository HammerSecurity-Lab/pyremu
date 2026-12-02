#!/usr/bin/env bash
# SPDX-LICENSE-IDENTIFIER: MIT
#
# 构建 vendor 下的对照固件:
#   - Penglai: OpenSBI 1.3 (PMP 后端) 与 sPMP 后端
#   - Keystone: OpenSBI 1.1 + Keystone 安全监视器
#
# 产物只有固件本身, 直接位于对应目录下:
#   build/vendor/penglai/fw_{dynamic,jump,payload}.{elf,bin}
#   build/vendor/penglai-spmp/fw_{dynamic,jump,payload}.{elf,bin}
#   build/vendor/keystone/fw_{dynamic,jump,payload}.{elf,bin}
# 构建中间物统一放在 build/vendor/.work/ 下, 不改动 vendor 下的源码树.
#
# 用法:
#   tools/build-vendor-tee.sh [all|penglai|penglai-spmp|keystone]
#
# 环境变量:
#   CROSS_COMPILE         交叉工具链前缀, 默认 riscv64-linux-gnu-
#   PENGLAI_SPMP_SRC      完整的 sPMP 版 OpenSBI 源码目录; 缺省用 vendor 下的 1.3
#   KEYSTONE_OPENSBI_SRC  供 Keystone 使用的 OpenSBI 源码目录; 缺省按顺序查找
#   KEYSTONE_PAYLOAD      作为 FW_PAYLOAD 的 Linux Image; 缺省用 bsp/linux 的构建产物

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PENGLAI_DIR="${REPO_ROOT}/vendor/Penglai-Enclave-sPMP"
PENGLAI_OSBI="${PENGLAI_DIR}/opensbi-1.3"
KEYSTONE_DIR="${REPO_ROOT}/vendor/keystone"
OUT_ROOT="${REPO_ROOT}/build/vendor"

CROSS_COMPILE="${CROSS_COMPILE:-riscv64-linux-gnu-}"
PENGLAI_SPMP_SRC="${PENGLAI_SPMP_SRC:-${PENGLAI_OSBI}}"
PENGLAI_OUT="${OUT_ROOT}/penglai"
PENGLAI_SPMP_OUT="${OUT_ROOT}/penglai-spmp"
KEYSTONE_OUT="${OUT_ROOT}/keystone"
WORK_ROOT="${OUT_ROOT}/.work"
PENGLAI_WORK="${WORK_ROOT}/penglai"
KEYSTONE_WORK="${WORK_ROOT}/keystone"
PENGLAI_JOBS="$(nproc)"

info() { printf '>> %s\n' "$*"; }
warn() { printf '>> WARN: %s\n' "$*" >&2; }
die() { printf '>> ERROR: %s\n' "$*" >&2; exit 1; }

# 检查一个 git 工作树中的子模块是否都已拉取. 未初始化的子模块只报告, 由调用方
# 决定是否为本次构建所需.
check_submodules() {
    local repo="$1"
    [ -d "${repo}/.git" ] || return 0
    local uninit
    uninit="$(git -C "${repo}" submodule status | awk '/^-/ { print $2 }')"
    if [ -n "${uninit}" ]; then
        warn "${repo} 存在未拉取的子模块:"
        printf '     %s\n' ${uninit} >&2
    fi
}

require_dir() {
    [ -d "$1" ] || die "缺少目录 $1"
}

check_toolchain() {
    command -v "${CROSS_COMPILE}gcc" >/dev/null 2>&1 ||
        die "找不到 ${CROSS_COMPILE}gcc; 用 CROSS_COMPILE 指定工具链前缀"
}

# 只把三种固件载荷拷贝到产物目录, 不复制中间物.
copy_firmware() {
    local src="$1" dst="$2" f
    mkdir -p "${dst}"
    for f in fw_dynamic.elf fw_jump.elf fw_payload.elf \
        fw_dynamic.bin fw_jump.bin fw_payload.bin; do
        if [ -f "${src}/${f}" ]; then
            cp -v "${src}/${f}" "${dst}/"
        fi
    done
}

# ---- Penglai: PMP 后端 ----
build_penglai() {
    require_dir "${PENGLAI_OSBI}"
    info "构建 Penglai (PMP) ..."
    rm -rf "${PENGLAI_OUT}"
    make -C "${PENGLAI_OSBI}" \
        O="${PENGLAI_WORK}/opensbi" \
        PLATFORM=generic \
        CROSS_COMPILE="${CROSS_COMPILE}" \
        -j"${PENGLAI_JOBS}"
    copy_firmware \
        "${PENGLAI_WORK}/opensbi/platform/generic/firmware" \
        "${PENGLAI_OUT}"
}

# sPMP 后端的源码完整性检查. 该后端的若干依赖在 vendor 的 1.3 快照中不存在,
# 这里只报告缺失项, 不自行补齐.
check_spmp_sources() {
    local src="$1"
    local missing=()

    [ -f "${src}/include/sm/ipi.h" ] ||
        missing+=("include/sm/ipi.h")
    grep -q "copy_to_host" "${src}/lib/sbi/sm/platform/spmp/enclave_mm.c" 2>/dev/null ||
        missing+=("lib/sbi/sm/platform/spmp/enclave_mm.c 的 copy_to_host/copy_from_host")
    if [ "${#missing[@]}" -ne 0 ]; then
        warn "sPMP 后端源码不完整, 缺少:"
        printf '     %s\n' "${missing[@]}" >&2
        return 1
    fi
    return 0
}

# ---- Penglai: sPMP 后端 ----
build_penglai_spmp() {
    rm -rf "${PENGLAI_SPMP_OUT}"
    require_dir "${PENGLAI_SPMP_SRC}"
    if ! check_spmp_sources "${PENGLAI_SPMP_SRC}"; then
        warn "跳过 sPMP 构建; 等补齐源码后重试, 或用 PENGLAI_SPMP_SRC 指向完整源码树"
        return 1
    fi
    info "构建 Penglai (sPMP) ..."
    local src="${PENGLAI_WORK}/src-spmp"
    rm -rf "${src}"
    cp -a "${PENGLAI_SPMP_SRC}" "${src}"
    sed -i 's#sm/platform/pmp/platform.o#sm/platform/spmp/platform.o#' \
        "${src}/lib/sbi/objects.mk"
    make -C "${src}" \
        O="${PENGLAI_WORK}/opensbi-spmp" \
        PLATFORM=generic \
        CROSS_COMPILE="${CROSS_COMPILE}" \
        -j"${PENGLAI_JOBS}"
    copy_firmware \
        "${PENGLAI_WORK}/opensbi-spmp/platform/generic/firmware" \
        "${PENGLAI_SPMP_OUT}"
}

# ---- Keystone ----
# Keystone 的 README 要求把 OpenSBI 作为子模块拉取; 本树没有该子模块, 按以下
# 顺序取 OpenSBI 1.1: 显式指定 > vendor 下的 opensbi 子模块 > 已解压的源码 >
# 下载归档.
keystone_opensbi_src() {
    local src=""
    if [ -n "${KEYSTONE_OPENSBI_SRC:-}" ]; then
        src="${KEYSTONE_OPENSBI_SRC}"
    elif [ -d "${KEYSTONE_DIR}/opensbi" ]; then
        src="${KEYSTONE_DIR}/opensbi"
    elif [ -d "${KEYSTONE_WORK}/ossrc/opensbi-1.1" ]; then
        src="${KEYSTONE_WORK}/ossrc/opensbi-1.1"
    fi
    printf '%s' "${src}"
}

prepare_keystone_opensbi() {
    local base="$1"
    local dst="${KEYSTONE_WORK}/ossrc/opensbi-1.1"
    local is_prepared=0

    if [ "${base}" = "${dst}" ]; then
        is_prepared=1
    elif [ -n "${base}" ]; then
        info "使用 OpenSBI 源码: ${base}"
        rm -rf "${dst}"
        cp -a "${base}" "${dst}"
    else
        local dl="${KEYSTONE_WORK}/dl"
        mkdir -p "${dl}"
        if [ ! -f "${dl}/opensbi-1.1.tar.gz" ]; then
            info "下载 OpenSBI 1.1 ..."
            curl -L --fail --max-time 120 \
                -o "${dl}/opensbi-1.1.tar.gz" \
                "https://codeload.github.com/riscv/opensbi/tar.gz/refs/tags/v1.1" ||
                die "下载失败; 用 KEYSTONE_OPENSBI_SRC 指定本地 OpenSBI 1.1 源码"
        fi
        rm -rf "${dst}"
        mkdir -p "${dst}"
        tar -xzf "${dl}/opensbi-1.1.tar.gz" -C "${dst}" --strip-components=1
    fi

    # 已经准备好的源码树不再重复施加补丁.
    [ "${is_prepared}" -eq 1 ] && return 0

    # Keystone 的两份 OpenSBI 补丁由 buildroot 的全局补丁目录施加.
    local patchdir="${KEYSTONE_DIR}/overlays/keystone/patches/opensbi"
    for p in "${patchdir}"/*.patch; do
        [ -e "${p}" ] || continue
        patch -p1 -N -s -d "${dst}" < "${p}" ||
            die "补丁施加失败: ${p}"
    done
}

# Keystone 的安全监视器源码中仍使用旧 CSR 别名 sbadaddr. 现代工具链只认 stval,
# 副本内做等价改名, 不改动 vendor 源码.
prepare_keystone_sm() {
    local src="${KEYSTONE_DIR}/sm"
    local dst="${KEYSTONE_WORK}/sm"
    rm -rf "${dst}"
    cp -a "${src}" "${dst}"
    sed -i 's/LOCAL_SWAP_CSR(sbadaddr);/LOCAL_SWAP_CSR(stval);/' \
        "${dst}/src/thread.c"
    sed -i 's/prev_csrs.sbadaddr/prev_csrs.stval/g' "${dst}/src/thread.c"
    sed -i 's/uintptr_t sbadaddr;   \/\/Supervisor bad address./uintptr_t stval;   \/\/Supervisor bad address./' \
        "${dst}/src/thread.h"
}

build_keystone() {
    check_submodules "${KEYSTONE_DIR}"
    require_dir "${KEYSTONE_DIR}/sm"
    require_dir "${KEYSTONE_DIR}/sdk/include/shared"

    local base dst out payload
    base="$(keystone_opensbi_src)"
    prepare_keystone_opensbi "${base}"
    dst="${KEYSTONE_WORK}/ossrc/opensbi-1.1"
    out="${KEYSTONE_WORK}/out"
    prepare_keystone_sm

    payload="${KEYSTONE_PAYLOAD:-${REPO_ROOT}/bsp/linux/arch/riscv/boot/Image}"
    local payload_arg=()
    if [ -f "${payload}" ]; then
        payload_arg=(FW_PAYLOAD_PATH="${payload}" FW_PAYLOAD=y)
    else
        warn "未找到 ${payload}, 只构建 fw_jump 与 fw_dynamic"
    fi

    info "构建 Keystone ..."
    rm -rf "${KEYSTONE_OUT}"
    make -C "${dst}" O="${out}" \
        PLATFORM_DIR="${KEYSTONE_WORK}/sm/plat/generic" \
        KEYSTONE_SM="${KEYSTONE_WORK}/sm" \
        KEYSTONE_SDK_DIR="${KEYSTONE_DIR}/sdk" \
        KEYSTONE_PLATFORM=generic \
        CROSS_COMPILE="${CROSS_COMPILE}" \
        "${payload_arg[@]}" \
        -j"${PENGLAI_JOBS}"
    copy_firmware \
        "${out}/platform/generic/firmware" \
        "${KEYSTONE_OUT}"
}

main() {
    local target="${1:-all}"
    check_toolchain
    mkdir -p "${OUT_ROOT}" "${WORK_ROOT}"

    local rc=0
    case "${target}" in
        all)
            check_submodules "${PENGLAI_DIR}"
            build_penglai || rc=1
            build_penglai_spmp || rc=1
            build_keystone || rc=1
            ;;
        penglai) build_penglai ;;
        penglai-spmp) build_penglai_spmp || rc=1 ;;
        keystone) build_keystone ;;
        -h | --help)
            sed -n '3,20p' "$0"
            exit 0
            ;;
        *) die "未知目标: ${target}" ;;
    esac

    if [ "${rc}" -ne 0 ]; then
        warn "部分固件未生成; 产物见 ${OUT_ROOT}"
    else
        info "全部固件已生成: ${OUT_ROOT}"
    fi
    exit "${rc}"
}

main "$@"
