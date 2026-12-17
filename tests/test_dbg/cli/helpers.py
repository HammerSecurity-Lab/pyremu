#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""测试 pyremu.debug.cli: 参数解析、固件加载与启动流程."""

import argparse
from pathlib import Path
import types

from pyremu import configs_gen
from pyremu.basic_types import AddrRange
from pyremu.debug.cli import args
from pyremu.emu.load import LoadOps
from pyremu.platform import (
    PlatformParams,
)
from pyremu.preload import ImageKind

RAM_BASE = 0x8000_0000
RAM_SIZE = 0x0040_0000  # 4 MiB, 容纳默认 DTB 与 initramfs 地址算式
DEFAULT_FDT_ADDR = RAM_BASE + RAM_SIZE - configs_gen.RAM_DTB_OFFSET

# 带 PLIC 与串口的芯片设备树, 串口占用中断源 1.
CHIP_DTS = """
{
	#address-cells = <1>;
	#size-cells = <1>;
	memory@80000000 {
		device_type = "memory";
		reg = <0x80000000 0x20000000>;
	};
	soc {
		#address-cells = <1>;
		#size-cells = <1>;
		ranges;
		serial@64000000 {
			compatible = "sifive,uart0";
			interrupts = <1>;
			reg = <0x64000000 0x1000>;
		};
		interrupt-controller@c000000 {
			#interrupt-cells = <1>;
			compatible = "riscv,plic0";
			interrupt-controller;
			reg = <0xc000000 0x4000000>;
			riscv,ndev = <1>;
			phandle = <6>;
		};
	};
};
"""

# 只声明 CPU 节点与 PMP 条目数的芯片树中的单个 CPU 节点.
_CPU_NODE = """
		cpu@%d {
			device_type = "cpu";
			reg = <%d>;
			riscv,pmpregions = <%d>;
			status = "okay";
		};"""


def _chip_dts_cpus(num_cpus: int = 1, pmp_entries: int | list[int] = 64) -> str:
    """建立只声明 *num_cpus* 个 CPU 节点与 PMP 条目数的芯片树.

    *pmp_entries* 为单个整数时全部节点取同一值, 为列表时按节点顺序取用.
    """
    values = (
        [pmp_entries] * num_cpus
        if isinstance(pmp_entries, int)
        else pmp_entries
    )
    nodes = "".join(_CPU_NODE % (i, i, values[i]) for i in range(num_cpus))
    return (
        "{\n"
        "\t#address-cells = <1>;\n"
        "\t#size-cells = <1>;\n"
        "\tcpus {\n"
        "\t\t#address-cells = <1>;\n"
        "\t\t#size-cells = <0>;\n"
        "\t\ttimebase-frequency = <1000000>;\n" + nodes + "\n\t};\n};\n"
    )


def _chip_dts_isa(*nodes: str) -> str:
    """建立只含 CPU 节点的芯片树, 每个参数是一个 CPU 节点内的属性文本."""
    body = []
    for hid, props in enumerate(nodes):
        lines = "".join(
            f"\t\t\t{line.strip()}\n"
            for line in props.splitlines()
            if line.strip()
        )
        body.append(
            f"\t\tcpu@{hid} {{\n"
            '\t\t\tdevice_type = "cpu";\n'
            f"\t\t\treg = <{hid}>;\n"
            f"{lines}"
            '\t\t\tstatus = "okay";\n'
            "\t\t};"
        )
    return (
        "{\n"
        "\t#address-cells = <1>;\n"
        "\t#size-cells = <1>;\n"
        "\tcpus {\n"
        "\t\t#address-cells = <1>;\n"
        "\t\t#size-cells = <0>;\n"
        "\t\ttimebase-frequency = <1000000>;\n"
        + "\n".join(body)
        + "\n\t};\n};\n"
    )


# 在 CHIP_DTS 的 /soc 下再声明一个 virtio-mmio 块设备.
CHIP_DTS_WITH_BLK = CHIP_DTS.replace(
    "\t\tinterrupt-controller@c000000 {",
    "\t\tvirtio@1000 {\n"
    '\t\t\tcompatible = "virtio,mmio";\n'
    "\t\t\tinterrupts = <5>;\n"
    "\t\t\treg = <0x1000 0x200>;\n"
    "\t\t};\n"
    "\t\tinterrupt-controller@c000000 {",
)


# 在 CHIP_DTS 的 /soc 下再声明一个 CLINT 节点: 装配 Emulator 时 CLINT 的基址取自
# 该节点, 基址为 0 表示不注册.
CHIP_DTS_WITH_CLINT = CHIP_DTS.replace(
    "\t\tinterrupt-controller@c000000 {",
    "\t\tclint@2000000 {\n"
    '\t\t\tcompatible = "riscv,clint0";\n'
    "\t\t\treg = <0x2000000 0x10000>;\n"
    "\t\t};\n"
    "\t\tinterrupt-controller@c000000 {",
)


# ============================================================
#  测试装置
# ============================================================


class _FakeBus:
    """记录 write_ram_direct 调用的总线替身."""

    def __init__(self) -> None:
        self.direct_writes: list[tuple[int, bytes]] = []

    def write_ram_direct(self, addr: int, data: bytes) -> None:
        self.direct_writes.append((addr, data))


class _FakeEmu(LoadOps):
    """记录设备树、initramfs 与内核加载调用的 Emulator 替身."""

    def __init__(self) -> None:
        self.dtb_calls: list[int] = []
        self.dtb_file_calls: list[tuple[str, int | None]] = []
        self.dtb_blob_calls: list[tuple[int, bytes]] = []
        self.initrd_calls: list[tuple[str, int]] = []
        self.bus = _FakeBus()
        self._images = {}
        self.config = types.SimpleNamespace(
            harts_num=1,
            ram_base=0x8000_0000,
            ram_size=0x2000_0000,
            reserved_memory_ranges=[(0x8300_0000, 0x1000)],
            periph=types.SimpleNamespace(
                virtio_blk_base=0x1000_1000,
                virtio_blk_irq=1,
            ),
            disk_image="/tmp/rootfs.ext4",
        )
        self.boot_state = types.SimpleNamespace(
            bootargs="console=ttySIF0",
            initrd=types.SimpleNamespace(start=0x8800_0000, end=0x8810_0000),
        )

    def load_default_dtb(self, addr: int) -> None:
        self.dtb_calls.append(addr)

    def load_dtb_file(self, path: str, addr: int | None = None) -> None:
        self.dtb_file_calls.append((path, addr))

    def load_dtb_blob(self, addr: int, blob: bytes) -> None:
        self.dtb_blob_calls.append((addr, blob))

    def load_initrd(self, path: str, addr: int) -> types.SimpleNamespace:
        self.initrd_calls.append((path, addr))
        return types.SimpleNamespace(start=addr, end=addr + 0x100)

    def load_kernel(
        self,
        data: bytes,
        addr: int,
        source: str = "",
    ) -> None:
        ram_end = self.config.ram_base + self.config.ram_size
        if not (self.config.ram_base <= addr and addr + len(data) <= ram_end):
            raise ValueError(
                f"内核的区间范围 [0x{addr:x}, 0x{addr + len(data):x})"
                " 不在 RAM 的范围内"
            )
        self.bus.write_ram_direct(addr, data)
        self.register_image(ImageKind.KERNEL, source, addr, len(data))


def _ns(**kwargs) -> argparse.Namespace:
    """按解析器的默认值建立命名空间, 再用 *kwargs* 覆盖."""
    ns = args.build_arg_parser().parse_args(["fw.bin"])
    for key, val in kwargs.items():
        setattr(ns, key, val)
    return ns


def _platform(ram_size: int = RAM_SIZE) -> PlatformParams:
    """按测试常量建立平台参数, 其余字段取占位值."""
    return PlatformParams(
        harts_num=1,
        ram=AddrRange(RAM_BASE, ram_size),
        rom=AddrRange(0x4000_0000, 0x2_0000),
        timebase_freq=1_000_000,
        pmp_entries=16,
        isa=configs_gen.ISA,
    )


def _raw_firmware(tmp_path: Path, data: bytes = b"\x13\x00\x00\x00") -> str:
    path = tmp_path / "fw.bin"
    path.write_bytes(data)
    return str(path)
