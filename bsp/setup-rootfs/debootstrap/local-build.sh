#!/usr/bin/env bash
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026
# Created at 2026/07/09 星期四 17:57:40
# Last modified at 2026/07/09 星期四 22:25:08
set -euo pipefail

SUITE="${SUITE:-trixie}"
ROOTFS_DIR="./tmp-rootfs" # relative path to this shell script
MIRROR="${MIRROR:-https://mirrors.tuna.tsinghua.edu.cn/debian}"
EXT4_IMG_SIZE_MB=4096
EXT4_IMG_FILE="./riscv-sd.ext4"
CPIO_OUT="./debian-riscv-initrd.cpio.gz"
HOSTNAME="riscv-trixie-sd"
ROOT_PASSWD="Password..."

# Colors are disabled when stdout is not a terminal or NO_COLOR is set, so
# redirected logs do not receive escape sequences.
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    RED='\033[31m'
    GREEN='\033[32m'
    YELLOW='\033[33m'
    CYAN='\033[36m'
    NC='\033[0m' # No Color
else
    RED=''
    GREEN=''
    YELLOW=''
    CYAN=''
    NC=''
fi

# One helper per message class, so no call site repeats an escape sequence.
say_info() { echo -e "${CYAN}>> $*${NC}"; }
say_ok() { echo -e "${GREEN}>> $*${NC}"; }
say_skip() { echo -e "${YELLOW}>> SKIP $*${NC}"; }
say_warn() { echo -e "${YELLOW}>> WARN: $*${NC}" >&2; }
say_error() { echo -e "${RED}>> ERROR: $*${NC}" >&2; }
say_stage() { echo -e "${GREEN}>> STAGE $*${NC}"; }

GCC_CROSS="riscv64-linux-gnu-gcc"
QEMU_BIN="/usr/bin/qemu-riscv64-static"

# Source trees: this script sits at bsp/setup-rootfs/debootstrap, so the repository
# root is three levels up. Resolve both once and derive every other directory from
# them; a path that does not exist yet must not be resolved with cd, since a failed
# cd ends the script under set -e.
CURR_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "${CURR_DIR}/../../.." && pwd)"

TOY_SRC="${REPO_DIR}/tests/src-rv8"
TOY_DEST="${ROOTFS_DIR}/eval/toy-progs"
FNAPP_SRC="${REPO_DIR}/bsp/eval-suites/fn_apps"
SIDECHANNEL_DEST="${ROOTFS_DIR}/eval/cache-sidechannel"
FNAPP_DEST="${ROOTFS_DIR}/eval/fn_apps"
# Optional selection list of fn_apps payload names. When the file exists, each
# listed payload is moved out of ${FNAPP_DEST} into /eval/will-not-test, so the
# regression does not pick it up. Names match installed payload file names
# exactly; entries that match nothing are ignored.
WILL_NOT_TEST_LIST="${REPO_DIR}/bsp/eval-suites/will-not-test.txt"
WILL_NOT_TEST_DEST="${ROOTFS_DIR}/eval/will-not-test"
BASIC_SRC="${REPO_DIR}/bsp/eval-suites/basic-test"
BASIC_DEST="${ROOTFS_DIR}/eval/basic-test"
# Headless regression entry, installed as /eval/regress.sh and booted as the
# kernel init by the headless test. It lives with the suites it drives.
REGRESS_SRC="${REPO_DIR}/bsp/eval-suites/regress.sh"
# Enclave modules: the images are installed into /modules; the id-to-file mapping is
# compiled into the regression tool and the module loader.
MODULE_SRC="${REPO_DIR}/bsp/sittim/modules"
MODULE_DEST="${ROOTFS_DIR}/modules"
# The module build invokes the signer as its last step, so that tree receives build
# products from this script too.
MODULE_SIGN_SRC="${REPO_DIR}/bsp/tee-tools/signer"
# Application loader: a host program, deployed as /eval/app-loader together with its
# eval.mk (installed as that directory's Makefile).
EXT_APP_SRC="${REPO_DIR}/bsp/eval-suites/app-loader"
EXT_APP_DEST="${ROOTFS_DIR}/eval/app-loader"
# Bodies kept next to this script: the in-chroot setup and the top-level
# /eval/Makefile, which delegates to the per-tool makefiles.
CHROOT_SETUP_SRC="${CURR_DIR}/chroot-setup.sh"
EVAL_MK_SRC="${CURR_DIR}/eval.mk"
TEE_DRV_SRC="${REPO_DIR}/bsp/tee-tools/linux-driver"
SIDECHANNEL_SRC="${REPO_DIR}/bsp/eval-suites/cache-sidechannel"
KDIR="${REPO_DIR}/bsp/os/linux"
CARGO_BIN="$(command -v cargo 2>/dev/null || true)"
LANGLANDS_SYSROOT="${FNAPP_SRC}/Langlands/build/sysroot/lib/libflint.a"

STAMP_DIR="${CURR_DIR}/.stamps"
STAGES=(rootfs tools driver payloads image)
# Source trees that the running stage hands to root; restored to the invoking
# user when the stage fails before its own restoration loop runs.
STAGE_OWNED_DIRS=()
CURRENT_STAGE=""
CURRENT_STAGE_NO=0
CHECK_DEPS=0
# Cross-compiler candidates, in priority order; the dependency checks and the
# tools stage use the same list.
TOY_COMPILERS=(clang-19 clang-18 clang-17 clang-16 clang riscv64-linux-gnu-gcc)

cleanup_mount() {
    local m is_unmounted=0
    for m in tmp dev/pts dev sys proc; do
        if mountpoint -q "${ROOTFS_DIR}/${m}"; then
            umount -l "${ROOTFS_DIR}/${m}" || true
            is_unmounted=1
        fi
    done
    if [ "${is_unmounted}" -eq 1 ]; then
        say_info "unmount done"
    fi
    return 0
}

on_exit() {
    local status=$? d
    cleanup_mount || true
    if [ "${status}" -ne 0 ]; then
        for d in "${STAGE_OWNED_DIRS[@]}"; do
            [ -e "${d}" ] && restore_ownership "${d}"
        done
        if [ -n "${CURRENT_STAGE}" ]; then
            say_error "stage ${CURRENT_STAGE_NO}/${#STAGES[@]} (${CURRENT_STAGE}) failed (status ${status})"
        fi
    fi
}

usage() {
    cat <<EOF
usage: $0 [--start-from-stage=<stage>]

Use debootstrap to build rootfs and its corresponding ext4-img.
Requires root privilege.

stages, in order:
    1 - rootfs      host packages, debootstrap and in-chroot setup
    2 - tools       toy programs, side-channel, app-loader, regress, basic tests
    3 - driver      TEE enclave kernel module
    4 - payloads    fn_apps, Langlands, enclave modules
    5 - image       initramfs and ext4 image

--start-from-stage accepts a stage name or its number, and runs that stage
and every stage after it. No argument is the same as --start-from-stage=1 or
--start-from-stage=rootfs.

Every stage checks its own dependencies before it starts: host commands,
source trees and the outputs of earlier stages. Missing items are listed and
the build stops; run the earlier stages first or install what is reported.
--check-deps only performs these checks for the start stage, without running
anything and without root privilege.

The rootfs stage is skipped when its stamp exists.
FORCE=1 $0 will rebuild it.
All other stages rely on make/cargo incremental builds.
Environment overrides: MIRROR=<debian mirror>, SUITE=<suite>.

files to be generated:
    debian-riscv-initrd.cpio.gz   rootfs in cpio
    riscv-sd.ext4                 virtual block device
EOF
}

require_rootfs() {
    if [ ! -d "${ROOTFS_DIR}/bin" ]; then
        say_error "${ROOTFS_DIR} is missing; run --start-from-stage=rootfs"
        return 1
    fi
}

select_driver_toolchain() {
    local config="${KDIR}/.config" version
    if [ ! -f "${config}" ]; then
        return 1
    fi
    version=$(sed -n 's/^CONFIG_CC_VERSION_TEXT="\(.*\)"$/\1/p' "${config}")
    if grep -qx 'CONFIG_CC_IS_GCC=y' "${config}"; then
        command -v "${GCC_CROSS}" >/dev/null 2>&1 || return 1
        [ "$("${GCC_CROSS}" --version | head -n 1)" = "${version}" ] || return 1
        printf '%s\n' gcc
        return 0
    fi
    if ! grep -qx 'CONFIG_CC_IS_CLANG=y' "${config}"; then
        return 1
    fi
    if [ -x /opt/custom-llvm/bin/clang ] &&
        [ "$(/opt/custom-llvm/bin/clang --version | head -n 1)" = "${version}" ]; then
        printf '%s\n' custom-llvm
        return 0
    fi
    if command -v clang >/dev/null 2>&1 &&
        [ "$(clang --version | head -n 1)" = "${version}" ]; then
        printf '%s\n' clang
        return 0
    fi
    return 1
}

restore_ownership() {
    if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
        chown -R "${SUDO_USER}:${SUDO_USER}" "$@"
        say_info "ownership returned to ${SUDO_USER}: $*"
    fi
}

## dependency checks
# Collect and report what a stage is missing before it starts; any missing item
# refuses the stage. The list holds the minimum the stage needs to make progress
# as written: outputs not installed yet come from an earlier stage, so a missing
# one means the build has to start from an earlier stage.
STAGE_MISSING=()

# When --check-deps runs without root, PATH usually lacks sbin while commands
# such as mkfs.ext4 live there; accept those absolute paths as found.
has_cmd() {
    local p
    command -v "$1" >/dev/null 2>&1 && return 0
    for p in /sbin /usr/sbin /usr/local/sbin; do
        [ -x "${p}/$1" ] && return 0
    done
    return 1
}

need_cmd() {
    local c
    for c in "$@"; do
        has_cmd "${c}" || STAGE_MISSING+=("command: ${c}")
    done
}

need_any_cmd() {
    local c
    for c in "$@"; do
        has_cmd "${c}" && return 0
    done
    STAGE_MISSING+=("command, any of: $*")
}

need_dir() {
    local d
    for d in "$@"; do
        [ -d "${d}" ] || STAGE_MISSING+=("directory: ${d}")
    done
}

need_file() {
    local f
    for f in "$@"; do
        [ -f "${f}" ] || STAGE_MISSING+=("file: ${f}")
    done
}

has_toy_compiler() {
    local c
    for c in "${TOY_COMPILERS[@]}"; do
        command -v "${c}" >/dev/null 2>&1 && return 0
    done
    return 1
}

has_prebuilt_toys() {
    compgen -G "${TOY_SRC}/bin/riscv64/*_stripped.o" >/dev/null
}

resolve_cargo() {
    local invoker_home="" cargo_bin="${CARGO_BIN}"
    if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
        invoker_home="$(getent passwd "${SUDO_USER}" | cut -d: -f6)"
    fi
    if [ -z "${cargo_bin}" ] && [ -n "${invoker_home}" ] &&
        [ -x "${invoker_home}/.cargo/bin/cargo" ]; then
        cargo_bin="${invoker_home}/.cargo/bin/cargo"
    fi
    printf '%s\n' "${cargo_bin}"
}

check_deps_rootfs() {
    # The rootfs stage is skipped once its stamp exists, so its build
    # dependencies are not checked then.
    if [ -f "${STAMP_DIR}/rootfs" ] && [ -d "${ROOTFS_DIR}/bin" ] &&
        [ "${FORCE:-0}" != "1" ]; then
        return 0
    fi
    need_cmd apt debootstrap chroot mount
    need_file "${CHROOT_SETUP_SRC}"
}

check_deps_tools() {
    need_dir "${ROOTFS_DIR}/bin" "${TOY_SRC}" "${SIDECHANNEL_SRC}" \
        "${EXT_APP_SRC}" "${BASIC_SRC}"
    need_file "${REGRESS_SRC}" "${EVAL_MK_SRC}" \
        "${SIDECHANNEL_SRC}/eval.mk" "${EXT_APP_SRC}/eval.mk" \
        "${BASIC_SRC}/eval.mk"
    need_cmd make
    if ! has_toy_compiler && ! has_prebuilt_toys; then
        STAGE_MISSING+=(
            "cross compiler for ${TOY_SRC} or prebuilt ${TOY_SRC}/bin/riscv64/*_stripped.o"
        )
    fi
    if ! command -v "${GCC_CROSS}" >/dev/null 2>&1; then
        say_warn "${GCC_CROSS} not found; side-channel, app-loader and basic tests will be skipped"
    fi
}

check_deps_driver() {
    need_dir "${ROOTFS_DIR}/bin" "${KDIR}" "${TEE_DRV_SRC}"
    need_file "${KDIR}/.config" "${TEE_DRV_SRC}/build-driver.sh"
    need_cmd make
    if [ -f "${KDIR}/.config" ] && ! select_driver_toolchain >/dev/null 2>&1; then
        STAGE_MISSING+=(
            "compiler matching CONFIG_CC_VERSION_TEXT in ${KDIR}/.config"
        )
    fi
}

check_deps_payloads() {
    need_dir "${ROOTFS_DIR}/bin" "${FNAPP_SRC}" "${MODULE_SRC}" \
        "${MODULE_SIGN_SRC}"
    need_file "${FNAPP_SRC}/Makefile" "${MODULE_SRC}/Makefile"
    need_cmd make
    if [ -z "$(resolve_cargo)" ]; then
        STAGE_MISSING+=("command: cargo, or <invoker home>/.cargo/bin/cargo")
    fi
    if [ ! -f "${LANGLANDS_SYSROOT}" ]; then
        say_warn "${LANGLANDS_SYSROOT} not found; Langlands payloads will be skipped"
    fi
}

check_deps_image() {
    need_dir "${ROOTFS_DIR}/bin"
    need_cmd cpio dd find mkfs.ext4 mount umount
    need_any_cmd pigz gzip
    if [ ! -d "${ROOTFS_DIR}/eval" ]; then
        say_warn "${ROOTFS_DIR}/eval is missing; tools, driver and payloads have not been installed"
    fi
}

check_stage_deps() {
    local stage="$1" item

    STAGE_MISSING=()
    "check_deps_${stage}"
    if [ "${#STAGE_MISSING[@]}" -eq 0 ]; then
        return 0
    fi
    say_error "stage ${CURRENT_STAGE_NO}/${#STAGES[@]} (${stage}) cannot start, missing:"
    for item in "${STAGE_MISSING[@]}"; do
        echo "  - ${item}" >&2
    done
    echo ">> install or generate the items above, then retry" >&2
    return 1
}

require_host() {
    if [ "$(id -u)" -ne 0 ]; then
        echo -e "${RED}require root privilege${NC}"
        exit 1
    fi
    if [ ! -f "/etc/os-release" ]; then
        echo -e "${RED}[ERROR] require debian-distribution. /etc/os-release is lacked.${NC}"
        exit 1
    fi
    # shellcheck disable=SC1091
    . "/etc/os-release"
    if [[ "${ID}" != "debian" && ! "${ID_LIKE:-}" =~ debian ]]; then
        echo -e "${RED}[ERROR] unable to execute this shell script${NC}"
        echo "recognize distribution as: ${PRETTY_NAME}"
        echo "only support Debian / Ubuntu / Kali / PopOS"
        exit 1
    fi
}

stage_rootfs() {
    local stamp="${STAMP_DIR}/rootfs"

    if [ -f "${stamp}" ] && [ -d "${ROOTFS_DIR}/bin" ] && [ "${FORCE:-0}" != "1" ]; then
        say_skip "rootfs: ${stamp} exists (FORCE=1 to rebuild)"
        return 0
    fi

    # Keep the host-side bootstrap tools current; an outdated debootstrap can
    # reject the current package index. This runs only when the rootfs is rebuilt.
    apt update
    apt install -y debootstrap qemu-user-static binfmt-support e2fsprogs \
        util-linux cpio gzip

    echo ">> clean up pre-existed ${ROOTFS_DIR}"
    rm -rf "${ROOTFS_DIR}"
    mkdir -p "${ROOTFS_DIR}"

    if [ ! -f "${QEMU_BIN}" ]; then
        QEMU_BIN="$(command -v qemu-riscv64-static 2>/dev/null || true)"
    fi
    if [ -z "${QEMU_BIN}" ] || [ ! -f "${QEMU_BIN}" ]; then
        echo -e "${RED}[ERROR] qemu-riscv64-static not found.${NC}"
        echo "Install it with: apt install qemu-user-static"
        exit 1
    fi
    say_info "qemu-riscv64-static: ${QEMU_BIN}"

    if ! debootstrap --arch=riscv64 --foreign --variant=minbase "${SUITE}" \
        "${ROOTFS_DIR}" "${MIRROR}"; then
        say_warn "debootstrap failed; retrying once with ${MIRROR}"
        rm -rf "${ROOTFS_DIR}"
        mkdir -p "${ROOTFS_DIR}"
        debootstrap --arch=riscv64 --foreign --variant=minbase "${SUITE}" \
            "${ROOTFS_DIR}" "${MIRROR}"
    fi
    install -D -m755 "${QEMU_BIN}" "${ROOTFS_DIR}/usr/bin/qemu-riscv64-static"

    DEBIAN_FRONTEND=noninteractive LANG=C \
        chroot "${ROOTFS_DIR}" /debootstrap/debootstrap --second-stage

    mount -t proc none "${ROOTFS_DIR}/proc"
    mount -t sysfs none "${ROOTFS_DIR}/sys"
    mount --bind /dev "${ROOTFS_DIR}/dev"
    mount --bind /dev/pts "${ROOTFS_DIR}/dev/pts"
    mount --bind /tmp "${ROOTFS_DIR}/tmp"

    LANG=C \
    DEBIAN_FRONTEND=noninteractive \
    MIRROR="${MIRROR}" ROOT_PASSWD="${ROOT_PASSWD}" \
    HOSTNAME="${HOSTNAME}" \
        chroot "${ROOTFS_DIR}" /bin/bash -s < "${CHROOT_SETUP_SRC}"

    cleanup_mount
    mkdir -p "${STAMP_DIR}"
    touch "${stamp}"
}

stage_tools() {
    local cross_cc="" cc cxx="" cargo_bin invoker_home=""
    local -a cargo_env=()

    require_rootfs || exit 1
    mkdir -p "${ROOTFS_DIR}/eval" "${TOY_DEST}" "${SIDECHANNEL_DEST}" \
        "${EXT_APP_DEST}" "${BASIC_DEST}"

    # cargo is not on root's PATH under sudo; resolve the invoker's toolchain and
    # run it with the invoker's HOME so that rustup finds the toolchain.
    cargo_bin="$(resolve_cargo)"
    if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
        invoker_home="$(getent passwd "${SUDO_USER}" | cut -d: -f6)"
    fi
    if [ -n "${invoker_home}" ]; then
        cargo_env=(env HOME="${invoker_home}" RUSTUP_HOME="${invoker_home}/.rustup" \
            CARGO_HOME="${invoker_home}/.cargo")
    fi
    # Source trees that this stage may write as root; restore them on success and
    # on failure. The signer is built here to produce the signed manifests.
    STAGE_OWNED_DIRS=("${TOY_SRC}" "${SIDECHANNEL_SRC}" "${EXT_APP_SRC}" \
        "${BASIC_SRC}" "${REPO_DIR}/bsp/tee-tools/signer")

    # Toy benchmark programs -> /eval/toy-progs.
    # Prefer clang >=16, fall back to riscv64-linux-gnu-gcc.
    for cc in "${TOY_COMPILERS[@]}"; do
        if command -v "${cc}" >/dev/null 2>&1; then
            cross_cc="${cc}"
            break
        fi
    done

    if [ -n "${cross_cc}" ] && [ -f "${TOY_SRC}/Makefile" ]; then
        echo ">> Cross-compiling toy programs with ${cross_cc} ..."
        # clang 默认以宿主为目标, 须显式给出目标三元组才会产出 RISC-V 目标文件;
        # 先清掉旧产物, 避免上一次以宿主目标构建的文件被当成最新结果安装.
        make -C "${TOY_SRC}" clean
        case "${cross_cc}" in
        clang*)
            # C++ 目标文件须由 C++ 驱动链接, 否则 libstdc++ 与
            # __gxx_personality_v0 不会一并链入.
            cxx="clang++"
            if command -v "${cross_cc}++" >/dev/null 2>&1; then
                cxx="${cross_cc}++"
            fi
            make -C "${TOY_SRC}" -j"$(nproc)" \
                CC="${cross_cc} --target=riscv64-linux-gnu" \
                CXX="${cxx} --target=riscv64-linux-gnu" \
                STRIP="llvm-strip"
            ;;
        *)
            make -C "${TOY_SRC}" -j"$(nproc)" \
                CC="${cross_cc}" CXX="${cross_cc/cc/++}" \
                STRIP="${cross_cc/gcc/strip}"
            ;;
        esac

        for f in "${TOY_SRC}/bin/riscv64/"*_stripped.o; do
            [ -f "$f" ] || continue
            name="$(basename "$f" .o)"
            install -m755 "$f" "${TOY_DEST}/${name}"
        done
        for f in "${TOY_SRC}/bin/riscv64/"*.o; do
            [ -f "$f" ] || continue
            case "$(basename "$f")" in
            *_stripped.o)
                continue
                ;;
            esac
            name="$(basename "$f" .o)"
            [ -f "${TOY_DEST}/${name}_stripped" ] || install -m755 "$f" "${TOY_DEST}/${name}"
        done
    else
        echo ">> No cross-compiler, installing prebuilt binaries ..."
        if ! has_prebuilt_toys; then
            say_error "no cross compiler and no prebuilt toy objects in ${TOY_SRC}/bin/riscv64"
            exit 1
        fi
        cp -v "${TOY_SRC}/bin/riscv64/"*_stripped.o "${TOY_DEST}/"
    fi
    say_ok "Toy programs installed:"
    ls -la "${TOY_DEST}"

    if command -v "${GCC_CROSS}" >/dev/null 2>&1; then
        make -C "${SIDECHANNEL_SRC}" -j"$(nproc)" CROSS_CC="${GCC_CROSS}" all musl
        install -m755 "${SIDECHANNEL_SRC}"/bin/* "${SIDECHANNEL_DEST}/"
        cp -v "${SIDECHANNEL_SRC}/eval.mk" "${SIDECHANNEL_DEST}/Makefile"
        # The ecall regression, concurrent test and benign lifecycle test moved
        # to basic-test; drop the copies left here by an earlier build.
        rm -f "${SIDECHANNEL_DEST}/tee_ecall_regress" \
            "${SIDECHANNEL_DEST}/tee_concurrent" "${SIDECHANNEL_DEST}/tee_test"

        make -C "${EXT_APP_SRC}" CROSS_CC="${GCC_CROSS}" all
        install -m755 "${EXT_APP_SRC}/bin/app-loader" "${EXT_APP_DEST}/"
        cp -v "${EXT_APP_SRC}/eval.mk" "${EXT_APP_DEST}/Makefile"

        make -C "${BASIC_SRC}" -j"$(nproc)" CROSS_CC="${GCC_CROSS}" all
        # The batch tests need manifests signed on the build host; without cargo
        # the tools are still installed and the regression skips those stages.
        if [ -n "${cargo_bin}" ]; then
            "${cargo_env[@]}" make -C "${BASIC_SRC}" CARGO="${cargo_bin}" manifest
        else
            say_skip "basic-test manifests: cargo not found"
        fi
        # Drop the artifacts of the former test name, so an incremental rootfs
        # does not keep them beside the renamed multi-payload test.
        rm -f "${BASIC_DEST}/tee_batch" "${BASIC_DEST}/tee_batch.manifest" \
            "${BASIC_DEST}/batch_payload"
        install -m755 "${BASIC_SRC}"/bin/* "${BASIC_DEST}/"
        cp -v "${BASIC_SRC}/eval.mk" "${BASIC_DEST}/Makefile"
    else
        say_skip "side-channel, app-loader and basic tests: ${GCC_CROSS} not found"
    fi

    install -m755 "${REGRESS_SRC}" "${ROOTFS_DIR}/eval/regress.sh"
    install -D -m 0644 "${EVAL_MK_SRC}" "${ROOTFS_DIR}/eval/Makefile"
    say_ok "tools installed"

    for d in "${STAGE_OWNED_DIRS[@]}"; do
        [ -e "${d}" ] && restore_ownership "${d}"
    done
}

stage_driver() {
    local toolchain

    require_rootfs || exit 1
    mkdir -p "${ROOTFS_DIR}/eval"

    if [ ! -d "${KDIR}" ]; then
        say_skip "driver build: kdir=${KDIR}"
        return 0
    fi
    toolchain=$(select_driver_toolchain) || {
        say_error "no compiler matches the kernel config ${KDIR}/.config"
        exit 1
    }
    say_info "Driver toolchain: ${toolchain}"
    TOOLCHAIN="${toolchain}" bash "${TEE_DRV_SRC}/build-driver.sh"
    cp -v "${TEE_DRV_SRC}/tee_enclave_drv.ko" "${ROOTFS_DIR}/eval/"
}

# Move every payload named in ${WILL_NOT_TEST_LIST} out of ${FNAPP_DEST}.
# Blank lines, CR line endings and lines starting with '#' are ignored. A name
# that has no installed payload is ignored as well, so the list may name
# payloads whose optional build was skipped.
move_will_not_test_payloads() {
    local line name
    local is_moved=0

    [ -f "${WILL_NOT_TEST_LIST}" ] || return 0
    while IFS= read -r line || [ -n "${line}" ]; do
        line="${line%$'\r'}"
        # Trim leading and trailing whitespace.
        name="${line#"${line%%[![:space:]]*}"}"
        name="${name%"${name##*[![:space:]]}"}"
        if [ -z "${name}" ]; then
            continue
        fi
        case "${name}" in
        '#'*)
            continue
            ;;
        esac
        if [ ! -f "${FNAPP_DEST}/${name}" ]; then
            continue
        fi
        mkdir -p "${WILL_NOT_TEST_DEST}"
        mv -f "${FNAPP_DEST}/${name}" "${WILL_NOT_TEST_DEST}/"
        say_info "will-not-test: ${name}"
        is_moved=1
    done < "${WILL_NOT_TEST_LIST}"
    if [ "${is_moved}" -eq 1 ]; then
        say_ok "fn_apps payloads moved to /eval/will-not-test"
    fi
}

stage_payloads() {
    local invoker_home="" cargo_bin
    local -a cargo_env=()

    require_rootfs || exit 1

    if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
        invoker_home="$(getent passwd "${SUDO_USER}" | cut -d: -f6)"
    fi
    cargo_bin="$(resolve_cargo)"
    if [ -n "${invoker_home}" ]; then
        cargo_env=(env HOME="${invoker_home}" RUSTUP_HOME="${invoker_home}/.rustup" \
            CARGO_HOME="${invoker_home}/.cargo")
    fi

    STAGE_OWNED_DIRS=("${FNAPP_SRC}" "${MODULE_SRC}" "${MODULE_SIGN_SRC}" \
        "${REPO_DIR}/bsp/musl-gc-sysroot")

    if [ -n "${cargo_bin}" ]; then
        local fn_log="${REPO_DIR}/build/fn_apps-build.log"
        say_info "Building fn_apps enclave payloads (cargo=${cargo_bin}) ..."
        mkdir -p "$(dirname "${fn_log}")"
        if ! "${cargo_env[@]}" make -C "${FNAPP_SRC}" CARGO="${cargo_bin}" all \
            >"${fn_log}" 2>&1; then
            say_error "fn_apps build failed; full log: ${fn_log}"
            tail -40 "${fn_log}" >&2
            exit 1
        fi
        tail -4 "${fn_log}"
        mkdir -p "${FNAPP_DEST}/test"
        install -m755 "${FNAPP_SRC}"/bin/* "${FNAPP_DEST}/"
        install -m644 "${FNAPP_SRC}/chibicc/test/inp_src.c" \
            "${FNAPP_DEST}/test/inp_src.c"
        say_ok "fn_apps payloads installed"
    else
        say_skip "fn_apps: cargo not found"
    fi

    if [ -f "${LANGLANDS_SYSROOT}" ]; then
        local lg_log="${REPO_DIR}/build/langlands-build.log"
        say_info "Building Langlands payloads ..."
        mkdir -p "$(dirname "${lg_log}")"
        if ! make -C "${FNAPP_SRC}" langlands >"${lg_log}" 2>&1; then
            say_error "Langlands build failed; full log: ${lg_log}"
            tail -40 "${lg_log}" >&2
            exit 1
        fi
        tail -4 "${lg_log}"
        mkdir -p "${FNAPP_DEST}"
        for f in Lfunc modular_form; do
            if [ ! -f "${FNAPP_SRC}/bin/${f}" ]; then
                say_error "Langlands build produced no ${FNAPP_SRC}/bin/${f}"
                exit 1
            fi
        done
        install -m755 "${FNAPP_SRC}/bin/Lfunc" "${FNAPP_SRC}/bin/modular_form" \
            "${FNAPP_DEST}/"
        say_ok "Langlands payloads installed"
    else
        say_skip "Langlands: run bsp/eval-suites/fn_apps/Langlands/build-deps.sh first"
    fi

    move_will_not_test_payloads

    # Batch sizes 3, 10, 100, 256 and 1000 start from the fixed manifests installed by
    # the tools stage. Drop item lists and manifests left by earlier builds; the
    # random step below replaces every size with cycled fn_apps items.
    for n in 3 10 100 256 1000; do
        rm -f "${BASIC_DEST}/tee_batch_enclaves_${n}.items"
        if [ -f "${BASIC_SRC}/bin/tee_batch_enclaves_${n}.manifest" ]; then
            install -m644 "${BASIC_SRC}/bin/tee_batch_enclaves_${n}.manifest" \
                "${BASIC_DEST}/tee_batch_enclaves_${n}.manifest"
        fi
    done

    # The random multi-payload manifest draws its items from the installed fn_apps
    # set, which exists only after this stage. It is regenerated on every run so
    # the selection and the digests always match the payloads now in the image.
    if [ -n "${cargo_bin}" ] && [ -d "${FNAPP_DEST}" ] &&
        [ -d "${BASIC_DEST}" ] && [ -x "${BASIC_DEST}/tee_multi_payload" ]; then
        # make runs in the basic-test directory, so both paths must be absolute.
        local random_pool random_out
        random_pool="$(cd "${FNAPP_DEST}" && pwd)"
        random_out="$(cd "${BASIC_DEST}" && pwd)"
        if "${cargo_env[@]}" make -C "${BASIC_SRC}" CARGO="${cargo_bin}" \
            random-manifest RANDOM_POOL_DIR="${random_pool}" \
            RANDOM_OUT_DIR="${random_out}" RANDOM_COUNT=3; then
            say_ok "random multi-payload and batch manifests installed"
        else
            say_skip "random manifests: generation failed"
        fi
    else
        say_skip "multi-payload random manifest: basic-test tools not installed"
    fi

    if [ -n "${cargo_bin}" ]; then
        say_info "Building enclave modules (cargo=${cargo_bin}) ..."
        "${cargo_env[@]}" make -C "${MODULE_SRC}" CARGO="${cargo_bin}" dist mod-tbl
        mkdir -p "${MODULE_DEST}"
        install -m644 "${MODULE_SRC}"/dist/* "${MODULE_DEST}/"
        say_ok "Enclave modules installed:"
        ls -la "${MODULE_DEST}"
    else
        say_skip "enclave modules: cargo not found"
    fi

    for d in "${STAGE_OWNED_DIRS[@]}"; do
        [ -e "${d}" ] && restore_ownership "${d}"
    done
}

stage_image() {
    local m
    local -a compressor

    require_rootfs || exit 1

    rm -f "${ROOTFS_DIR}/usr/bin/qemu-riscv64-static"
    cleanup_mount
    for m in proc sys dev dev/pts tmp; do
        if mountpoint -q "${ROOTFS_DIR}/${m}"; then
            say_error "${ROOTFS_DIR}/${m} is still mounted"
            exit 1
        fi
    done

    if command -v pigz >/dev/null 2>&1; then
        compressor=(pigz -1)
    else
        compressor=(gzip -1)
    fi
    say_info "compressing initramfs with ${compressor[*]} ..."
    pushd "${ROOTFS_DIR}" >/dev/null
    find . -xdev -print0 | cpio --null -o --quiet --format=newc | "${compressor[@]}" > "../${CPIO_OUT}"
    popd >/dev/null
    say_info "initramfs: ${CPIO_OUT}"
    ls -lh "${CPIO_OUT}"

    say_info "creating ext4 image (${EXT4_IMG_SIZE_MB} MiB) ..."
    dd if=/dev/zero of="${EXT4_IMG_FILE}" bs=1M count="${EXT4_IMG_SIZE_MB}" status=none
    mkfs.ext4 -F "${EXT4_IMG_FILE}"

    if mountpoint -q mnt-tmp; then
        umount mnt-tmp
    fi
    rm -rf mnt-tmp
    mkdir -p mnt-tmp
    mount -o loop "${EXT4_IMG_FILE}" ./mnt-tmp
    cp -r "${ROOTFS_DIR}"/* ./mnt-tmp/
    umount ./mnt-tmp
    rmdir mnt-tmp

    if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
        chown "${SUDO_USER}:${SUDO_USER}" "${EXT4_IMG_FILE}" "${CPIO_OUT}"
        say_info "ownership of output files returned to ${SUDO_USER}"
    fi
    say_ok "well done..."
}

main() {
    local start_stage="rootfs" arg i start_index=-1

    for arg in "$@"; do
        case "${arg}" in
        -h | --help)
            usage
            exit 0
            ;;
        --start-from-stage=*)
            start_stage="${arg#*=}"
            ;;
        --check-deps)
            CHECK_DEPS=1
            ;;
        *)
            echo "unknown argument: ${arg}" >&2
            usage
            exit 2
            ;;
        esac
    done

    if [[ "${start_stage}" =~ ^[0-9]+$ ]]; then
        local stage_no=$((10#${start_stage}))
        if [ "${stage_no}" -ge 1 ] && [ "${stage_no}" -le "${#STAGES[@]}" ]; then
            start_index=$((stage_no - 1))
        fi
    else
        for i in "${!STAGES[@]}"; do
            if [ "${STAGES[$i]}" = "${start_stage}" ]; then
                start_index=$i
            fi
        done
    fi
    if [ "${start_index}" -lt 0 ]; then
        echo "unknown stage: ${start_stage}" >&2
        echo "use a stage name or a number 1-${#STAGES[@]}" >&2
        echo "stages: ${STAGES[*]}" >&2
        exit 2
    fi

    if [ "${CHECK_DEPS}" -eq 1 ]; then
        CURRENT_STAGE_NO=$((start_index + 1))
        CURRENT_STAGE="${STAGES[$start_index]}"
        check_stage_deps "${CURRENT_STAGE}" || exit 1
        say_ok "stage ${CURRENT_STAGE} dependencies satisfied"
        exit 0
    fi
    require_host

    for ((i = start_index; i < ${#STAGES[@]}; i++)); do
        CURRENT_STAGE_NO=$((i + 1))
        CURRENT_STAGE="${STAGES[$i]}"
        say_stage "${CURRENT_STAGE_NO}/${#STAGES[@]}: ${CURRENT_STAGE}"
        check_stage_deps "${CURRENT_STAGE}" || exit 1
        "stage_${CURRENT_STAGE}"
    done
}

case "${1:-}" in
    -h | --help)
        usage
        exit 0
        ;;
esac

trap on_exit EXIT

main "$@"
