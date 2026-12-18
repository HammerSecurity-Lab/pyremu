#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""riscv-tests 的存在检查、编译与执行工具.

仅选择当前平台 ISA 声明支持的测试组; 未支持的扩展组跳过. 编译产物放在
``tests/build/riscv-tests``, 可分别以纯 Python 路径或加速执行库路径运行.
"""

from __future__ import annotations

import argparse
import ctypes
from dataclasses import dataclass
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Callable

from pyremu import configs_gen
from pyremu.basic_types.exceptions import TimeoutError
from pyremu.emulator import Emulator, RunStopReason
from pyremu.lib import native_available
from pyremu.platform import (
    PeripheralConfig,
    PlatformConfig,
)
from pyremu.utils.isa import isa_ext_list
from pyremu.utils.mask import mask64
from pyremu.utils.parse_bin import parse_firmware

REPO_ROOT = Path(__file__).resolve().parents[2]
VENDOR_ISA_DIR = REPO_ROOT / "vendor" / "riscv-tests" / "isa"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "tests" / "build" / "riscv-tests"
TEST_NAME_PATTERN = re.compile(
    r"^rv64(?P<mode>[ums])(?P<ext>[a-z0-9]+)-(?P<variant>[pv])-(?P<name>.+)$"
)
TESTNUM_REG = 3  # riscv-tests 的 TESTNUM 为 gp (x3)
RAM_BASE = 0x8000_0000
RAM_SIZE = 64 * 1024 * 1024
# v 环境的 pa2kva 把物理地址减去 DRAM_BASE 与 2 MiB 大页偏移.
V_ENV_KVA_OFFSET = RAM_BASE + 0x200000
DEFAULT_TIMEOUT_S = 10.0


@dataclass(frozen=True, slots=True)
class RiscvTest:
    """一个 riscv-tests 可执行用例."""

    name: str
    path: Path
    extensions: tuple[str, ...]
    variant: str

    def is_supported(self, supported: frozenset[str]) -> bool:
        """当前 ISA 是否声明支持该用例所需的全部扩展."""
        return all(extension in supported for extension in self.extensions)

    @property
    def output_path(self) -> Path:
        return self.path

    @classmethod
    def parse_name(cls, name: str, path: Path) -> RiscvTest | None:
        if "." in name:
            return None
        match = TEST_NAME_PATTERN.match(name)
        if match is None:
            return None
        return cls(
            name=name,
            path=path,
            extensions=(match.group("ext"),),
            variant=match.group("variant"),
        )


@dataclass(frozen=True, slots=True)
class RiscvTestResult:
    """单个 riscv-tests 的执行结果."""

    name: str
    mode: str
    status: str
    code: int = 0
    message: str = ""

    @property
    def is_pass(self) -> bool:
        return self.status == "pass"


class _HeadlessTerminal:
    """替代 TerminalIO 的最小终端对象, 供无控制台的加速引擎初始化使用."""

    def __init__(self) -> None:
        self.rx_rd = ctypes.c_uint64(0)
        self.rx_wr = ctypes.c_uint64(0)
        self.rx_notify = ctypes.c_uint8(0)
        self.tx_buf = (ctypes.c_uint8 * 1)()
        self.tx_wr = ctypes.c_uint64(0)
        self.tx_notify_w = -1
        self.tx_stdout_fd = -1

    def drain_rx_feed_uart(self) -> bool:
        return False

    def drain_tx_logs(self) -> None:
        return None

    def drain_rx(self) -> None:
        return None

    def stop(self) -> None:
        return None


class RiscvTestsTool:
    """riscv-tests 的检查、编译与执行."""

    def __init__(
        self,
        vendor_dir: Path | None = None,
        output_dir: Path | None = None,
        isa: str | None = None,
    ) -> None:
        self.vendor_dir = vendor_dir or VENDOR_ISA_DIR
        self.output_dir = output_dir or DEFAULT_OUTPUT_DIR
        self.isa = isa or configs_gen.ISA
        self.supported_extensions = frozenset(isa_ext_list(self.isa))

    def has_vendor(self) -> bool:
        """vendor/riscv-tests 的 ISA 源目录是否存在."""
        return self.vendor_dir.is_dir()

    def compiler_path(self) -> str | None:
        """可用的 RISC-V 裸机交叉编译器路径."""
        return shutil.which("riscv64-unknown-elf-gcc")

    def discover(self, root: Path) -> tuple[RiscvTest, ...]:
        """扫描目录中符合当前 ISA 的 riscv-tests 可执行文件."""
        if not root.is_dir():
            return ()
        found: list[RiscvTest] = []
        for entry in sorted(root.iterdir(), key=lambda item: item.name):
            if not entry.is_file() or entry.suffix:
                continue
            test = RiscvTest.parse_name(entry.name, entry)
            if test is None or not test.is_supported(self.supported_extensions):
                continue
            found.append(test)
        return tuple(found)

    def selected_vendor_tests(self) -> tuple[RiscvTest, ...]:
        """返回 vendor 目录中受当前 ISA 支持的测试."""
        return self.discover(self.vendor_dir)

    def selected_built_tests(self) -> tuple[RiscvTest, ...]:
        """返回已编译到 tests/build/riscv-tests 的受支持测试."""
        return self.discover(self.output_dir)

    @staticmethod
    def _filter_tests(
        tests: tuple[RiscvTest, ...],
        expression: str | None,
    ) -> tuple[RiscvTest, ...]:
        if not expression:
            return tests
        pattern = re.compile(expression)
        return tuple(test for test in tests if pattern.search(test.name))

    def build(
        self,
        expression: str | None = None,
        jobs: int | None = None,
    ) -> tuple[Path, ...]:
        """把受支持的 riscv-tests 编译到 tests/build/riscv-tests."""
        if not self.has_vendor():
            raise FileNotFoundError(f"未找到 riscv-tests: {self.vendor_dir}")
        compiler = self.compiler_path()
        if compiler is None:
            raise RuntimeError(
                "未找到 riscv64-unknown-elf-gcc, 跳过 riscv-tests 编译"
            )
        targets = self._filter_tests(self.selected_vendor_tests(), expression)
        if not targets:
            return ()
        self.output_dir.mkdir(parents=True, exist_ok=True)
        command = [
            "make",
            "-C",
            str(self.output_dir),
            "-f",
            str(self.vendor_dir / "Makefile"),
            f"src_dir={self.vendor_dir}",
            f"RISCV_GCC={compiler}",
        ]
        if jobs is not None and jobs > 0:
            command.append(f"-j{jobs}")
        command.extend(test.name for test in targets)
        subprocess.run(command, check=True)
        return tuple(self.output_dir / test.name for test in targets)

    @staticmethod
    def _platform_config() -> PlatformConfig:
        """构造无外设且无终端设备的测试平台."""
        return PlatformConfig(
            harts_num=1,
            ram_base=RAM_BASE,
            ram_size=RAM_SIZE,
            prog_cnt=RAM_BASE,
            rom_base=0,
            rom_size=0,
            reserved_memory_ranges=[],
            periph=PeripheralConfig(
                uart_base=0,
                spi_base=0,
                i2c_base=0,
                gpio_base=0,
                virtio_blk_base=0,
                watchdog_base=0,
                crng_base=0,
                power_base=0,
                boot_addr_base=0,
                imsic_m_base=0,
                imsic_s_base=0,
                aplic_s_base=0,
                aplic_m_base=0,
                slots=(),
            ),
        )

    @classmethod
    def _new_emulator(cls, mode: str) -> Emulator:
        emu = Emulator(cls._platform_config())
        if mode == "native":
            if not native_available():
                raise RuntimeError("加速执行库不可用")
            emu._termio = _HeadlessTerminal()
            emu._init_for_speedup_lib()
            if emu._native.hart_states is None:
                raise RuntimeError("加速执行上下文初始化失败")
        return emu

    def run_one(
        self,
        test: RiscvTest,
        mode: str = "pure",
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> RiscvTestResult:
        """执行一个 riscv-tests 用例并依据 tohost 判定结果."""
        image = parse_firmware(test.path)
        if image is None:
            return RiscvTestResult(
                test.name, mode, "error", message="无法解析 ELF"
            )
        stop_symbol = self._stop_symbol(image.symbols)
        if stop_symbol is None:
            return RiscvTestResult(
                test.name,
                mode,
                "error",
                message="缺少 write_tohost/terminate 符号",
            )
        try:
            emu = self._new_emulator(mode)
        except RuntimeError as exc:
            return RiscvTestResult(test.name, mode, "error", message=str(exc))
        try:
            return self._execute(emu, test, mode, stop_symbol, timeout)
        finally:
            emu.close()

    @staticmethod
    def _stop_symbol(symbols: dict[str, int]) -> tuple[int, bool] | None:
        """返回停止断点地址与是否使用 terminate 约定.

        p 环境在 write_tohost 写 tohost; v 环境通过 terminate 转入 HTIF 写入,
        入口处的 a0 为退出码, 1 表示通过.
        """
        address = symbols.get("write_tohost")
        if address is not None:
            return address, False
        address = symbols.get("terminate")
        if address is not None:
            return address, True
        return None

    def _execute(
        self,
        emu: Emulator,
        test: RiscvTest,
        mode: str,
        stop_symbol: tuple[int, bool],
        timeout: float,
    ) -> RiscvTestResult:
        stop_address, is_terminate = stop_symbol
        emu.load_firmware(parse_firmware(test.path), source=str(test.path))
        breakpoints = [stop_address]
        if test.variant == "v":
            breakpoints.append(mask64(stop_address - V_ENV_KVA_OFFSET))
        emu._bp_addrs = breakpoints
        try:
            emu.run(timeout=timeout, yield_every=0)
        except TimeoutError:
            return RiscvTestResult(
                test.name, mode, "timeout", message="执行超时"
            )
        hart = emu.harts[0]
        if emu._exec.stop_reason is not RunStopReason.BREAKPOINT:
            return RiscvTestResult(
                test.name,
                mode,
                "error",
                message=(
                    f"未在 write_tohost 命中: "
                    f"reason={emu._exec.stop_reason.name}, "
                    f"pc=0x{hart.pc:x}"
                ),
            )
        value = hart.gprs[10] if is_terminate else hart.gprs[TESTNUM_REG]
        if value == 1:
            return RiscvTestResult(test.name, mode, "pass")
        if is_terminate:
            return RiscvTestResult(
                test.name,
                mode,
                "fail",
                message=f"terminate code={value}",
            )
        return RiscvTestResult(
            test.name,
            mode,
            "fail",
            code=value >> 1,
            message=f"TESTNUM={value >> 1}",
        )

    def run_suite(
        self,
        mode: str = "both",
        expression: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_S,
        on_result: Callable[[RiscvTestResult], None] | None = None,
    ) -> tuple[RiscvTestResult, ...]:
        """运行已编译且受支持的测试."""
        tests = self._filter_tests(self.selected_built_tests(), expression)
        modes = ("pure", "native") if mode == "both" else (mode,)
        results: list[RiscvTestResult] = []
        for test in tests:
            for current_mode in modes:
                result = self.run_one(test, current_mode, timeout)
                results.append(result)
                if on_result is not None:
                    on_result(result)
        return tuple(results)

    def status(self) -> dict[str, object]:
        """收集工具可用性与产物状态."""
        return {
            "vendor_dir": str(self.vendor_dir),
            "has_vendor": self.has_vendor(),
            "compiler": self.compiler_path(),
            "output_dir": str(self.output_dir),
            "isa": self.isa,
            "supported_extensions": sorted(self.supported_extensions),
            "selected_vendor": len(self.selected_vendor_tests()),
            "selected_built": len(self.selected_built_tests()),
            "native_available": native_available(),
        }


def _print_status(tool: RiscvTestsTool) -> None:
    data = tool.status()
    for key in (
        "has_vendor",
        "vendor_dir",
        "compiler",
        "output_dir",
        "isa",
        "supported_extensions",
        "selected_vendor",
        "selected_built",
        "native_available",
    ):
        print(f"{key}: {data[key]}")


def _print_result(result: RiscvTestResult) -> None:
    suffix = f" ({result.message})" if result.message else ""
    print(f"{result.name} [{result.mode}]: {result.status}{suffix}", flush=True)


def _build_command(tool: RiscvTestsTool, args: argparse.Namespace) -> int:
    if not tool.has_vendor():
        print(f"跳过 riscv-tests: 未找到 {tool.vendor_dir}")
        return 0
    if tool.compiler_path() is None:
        print("跳过 riscv-tests: 未找到 riscv64-unknown-elf-gcc")
        return 0
    try:
        outputs = tool.build(expression=args.filter, jobs=args.jobs)
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"riscv-tests 编译失败: {exc}", file=sys.stderr)
        return 1
    print(f"已编译 {len(outputs)} 个 riscv-tests 到 {tool.output_dir}")
    return 0


def _run_command(tool: RiscvTestsTool, args: argparse.Namespace) -> int:
    if args.build:
        build_code = _build_command(tool, args)
        if build_code != 0:
            return build_code
    if not tool.has_vendor():
        print(f"跳过 riscv-tests: 未找到 {tool.vendor_dir}")
        return 0
    tests = tool._filter_tests(tool.selected_built_tests(), args.filter)
    if args.list:
        for test in tests:
            print(test.name)
        return 0
    if not tests:
        print(
            f"没有可运行的 riscv-tests 产物: {tool.output_dir}; "
            "请先运行 build 或加 --build"
        )
        return 0
    results = tool.run_suite(
        mode=args.mode,
        expression=args.filter,
        timeout=args.timeout,
        on_result=_print_result,
    )
    passed = sum(result.is_pass for result in results)
    failed = [result for result in results if not result.is_pass]
    print(f"riscv-tests: {passed}/{len(results)} 通过")
    for result in failed:
        print(
            f"  FAIL {result.name} [{result.mode}]: "
            f"{result.status}{result.message}",
            file=sys.stderr,
        )
    return 0 if not failed else 1


def main(argv: list[str] | None = None) -> int:
    """riscv-tests 工具入口."""
    parser = argparse.ArgumentParser(description="riscv-tests 检查、编译与执行")
    parser.add_argument(
        "--vendor-dir",
        type=Path,
        default=VENDOR_ISA_DIR,
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("status", help="检查 riscv-tests 与编译器状态")

    build_parser = subparsers.add_parser("build", help="编译受支持的测试")
    build_parser.add_argument("--filter", default=None)
    build_parser.add_argument("--jobs", type=int, default=None)

    run_parser = subparsers.add_parser("run", help="执行已编译的测试")
    run_parser.add_argument("--filter", default=None)
    run_parser.add_argument(
        "--mode",
        choices=("pure", "native", "both"),
        default="both",
    )
    run_parser.add_argument("--build", action="store_true")
    run_parser.add_argument("--jobs", type=int, default=None)
    run_parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S)
    run_parser.add_argument("--list", action="store_true")

    args = parser.parse_args(argv)
    tool = RiscvTestsTool(
        vendor_dir=args.vendor_dir,
        output_dir=args.output_dir,
    )
    if args.command == "status":
        _print_status(tool)
        return 0
    if args.command == "build":
        return _build_command(tool, args)
    return _run_command(tool, args)


if __name__ == "__main__":
    raise SystemExit(main())
