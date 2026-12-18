#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""测试 pyremu.debug.cli: 参数解析、固件加载与启动流程."""

from pathlib import Path

import pytest

from pyremu import configs_gen
from pyremu.debug.cli import args
from pyremu.debug.cli.boot import BootLoader
from pyremu.debug.cli.images import ImageLoader
from pyremu.preload import ImageKind, PreloadSpec
from pyremu.utils.parse_bin import FirmwareImage, FirmwareSegment
from tests.conftest import (
    make_test_emu,
)
from tests.test_dbg.cli.helpers import (
    _FakeEmu,
    _ns,
    _platform,
)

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


class TestSetupPreload:
    def test_absent_preload_returns_empty_list(self):
        emu = make_test_emu(ram_size=RAM_SIZE, uart_base=0)
        assert BootLoader.setup_preload(emu, _ns(preload=None)) == []

    def test_payload_is_injected_without_touching_misa(self, tmp_path):
        emu = make_test_emu(ram_size=RAM_SIZE, uart_base=0)
        misa = emu.harts[0].csrs["misa"].val
        code = b"\x13\x00\x00\x00" * 4
        src = tmp_path / "crt0.bin"
        src.write_bytes(code)
        addr = RAM_BASE + 0x10000
        info = BootLoader.setup_preload(
            emu, _ns(preload=[PreloadSpec(str(src), addr)])
        )
        assert info == [(addr, len(code))]
        assert emu.bus.try_read(addr, len(code)) == code
        assert emu.harts[0].csrs["misa"].val == misa

    def test_multiple_payloads_are_injected(self, tmp_path):
        emu = make_test_emu(ram_size=RAM_SIZE, uart_base=0)
        first = tmp_path / "first.bin"
        second = tmp_path / "second.bin"
        first.write_bytes(b"\x13\x00\x00\x00")
        second.write_bytes(b"\x73\x00\x10\x00")
        addrs = [RAM_BASE + 0x10000, RAM_BASE + 0x11000]
        info = BootLoader.setup_preload(
            emu,
            _ns(
                preload=[
                    PreloadSpec(str(first), addrs[0]),
                    PreloadSpec(str(second), addrs[1]),
                ]
            ),
        )
        assert [entry for entry, _ in info] == addrs
        assert emu.bus.try_read(addrs[0], 4) == b"\x13\x00\x00\x00"
        assert emu.bus.try_read(addrs[1], 4) == b"\x73\x00\x10\x00"
        assert len(emu.list_images_of_kind(ImageKind.PRELOAD)) == 2

    def test_overlapping_payloads_are_rejected(self, tmp_path):
        """多个预加载载荷的区间重叠时拒绝注入."""
        emu = make_test_emu(ram_size=RAM_SIZE, uart_base=0)
        first = tmp_path / "first.bin"
        second = tmp_path / "second.bin"
        first.write_bytes(b"\x13\x00\x00\x00")
        second.write_bytes(b"\x73\x00\x10\x00")
        addr = RAM_BASE + 0x10000
        with pytest.raises(ValueError) as exc_info:
            BootLoader.setup_preload(
                emu,
                _ns(
                    preload=[
                        PreloadSpec(str(first), addr),
                        PreloadSpec(str(second), addr + 2),
                    ]
                ),
            )
        assert "已装入" in str(exc_info.value)

    def test_missing_payload_propagates(self, tmp_path):
        emu = make_test_emu(ram_size=RAM_SIZE, uart_base=0)
        with pytest.raises(ValueError):
            BootLoader.setup_preload(
                emu,
                _ns(
                    preload=[
                        PreloadSpec(
                            str(tmp_path / "none.bin"), RAM_BASE + 0x10000
                        )
                    ]
                ),
            )

    def test_preload_leaves_dtb_and_a1_unchanged(self, tmp_path, monkeypatch):
        """预加载不写设备树副本, 也不改写 a1; 固件按 a1 自行搬迁设备树."""
        emu = make_test_emu(ram_size=RAM_SIZE, uart_base=0)
        src = tmp_path / "crt0.bin"
        src.write_bytes(b"\x13\x00\x00\x00")
        blobs: list[tuple[int, bytes]] = []
        monkeypatch.setattr(emu, "build_default_dtb", lambda: b"DTB")
        monkeypatch.setattr(
            emu, "load_dtb_blob", lambda addr, blob: blobs.append((addr, blob))
        )
        emu.harts[0].write_gpr(11, 0x87FF0000)
        BootLoader.setup_preload(
            emu,
            _ns(preload=[PreloadSpec(str(src), RAM_BASE + 0x10000)]),
        )
        assert blobs == []
        assert emu.harts[0].gprs[11] == 0x87FF0000


class TestSetupEntrySymbol:
    def _image(self) -> FirmwareImage:
        return FirmwareImage(
            entry_point=0x1000,
            segments=[FirmwareSegment(vaddr=0x1000, data=b"\x13", memsz=4)],
            format="elf",
            symbols={"main": 0x2000},
        )

    def test_symbol_address_is_written_to_a0(self):
        emu = make_test_emu(ram_size=RAM_SIZE, uart_base=0)
        target = BootLoader.setup_entry_symbol(emu, self._image(), "main")
        assert target == 0x2000
        assert emu.harts[0].gprs[10] == 0x2000

    def test_missing_symbol_exits(self):
        emu = make_test_emu(ram_size=RAM_SIZE, uart_base=0)
        with pytest.raises(SystemExit) as exc_info:
            BootLoader.setup_entry_symbol(emu, self._image(), "no_such_symbol")
        assert exc_info.value.code == 1


class TestInitrdDefaultAddr:
    TOP = RAM_BASE + RAM_SIZE - configs_gen.RAM_INITRD_TOP_OFFSET

    def _write(self, tmp_path: Path, size: int) -> str:
        src = tmp_path / "initrd.cpio"
        src.write_bytes(b"\x00" * size)
        return str(src)

    def test_default_top_sits_below_preload_default(self, tmp_path):
        size = 0x300000
        path = self._write(tmp_path, size)
        addr = ImageLoader.initrd_default_addr(path, _platform(), None, [])
        assert addr == (self.TOP - size) & ~0x1FFFFF
        assert addr % 0x200000 == 0

    def test_lower_dtb_address_lowers_top(self, tmp_path):
        """设备树落在 RAM 内且低于默认上界时, initramfs 的上界随之下移."""
        size = 0x1000
        path = self._write(tmp_path, size)
        fdt_addr = RAM_BASE + 0x300000
        addr = ImageLoader.initrd_default_addr(path, _platform(), fdt_addr, [])
        assert addr == (fdt_addr - size) & ~0x1FFFFF

    @pytest.mark.parametrize(
        "fdt_addr",
        [
            RAM_BASE + RAM_SIZE - 0x1000,
            0x4000_5000,
        ],
        ids=["dtb_above_top", "dtb_in_rom"],
    )
    def test_higher_or_non_ram_dtb_keeps_default_top(self, tmp_path, fdt_addr):
        """设备树的装载地址高于默认上界或不在 RAM 内时, 上界不变."""
        size = 0x1000
        path = self._write(tmp_path, size)
        addr = ImageLoader.initrd_default_addr(path, _platform(), fdt_addr, [])
        assert addr == (self.TOP - size) & ~0x1FFFFF

    def test_lower_preload_address_lowers_top(self, tmp_path):
        size = 0x1000
        path = self._write(tmp_path, size)
        preload_addr = RAM_BASE + 0x400000
        addr = ImageLoader.initrd_default_addr(
            path, _platform(), None, [preload_addr]
        )
        assert addr == (preload_addr - size) & ~0x1FFFFF


class TestLoadKernelImage:
    def test_absent_kernel_returns_none(self):
        emu = _FakeEmu()
        assert ImageLoader.load_kernel_image(emu, None, 0x8100_0000) is None
        assert emu.bus.direct_writes == []

    def test_default_address_is_used(self, tmp_path):
        emu = _FakeEmu()
        src = tmp_path / "Image"
        src.write_bytes(b"KERNEL")
        ImageLoader.load_kernel_image(
            emu, args.LoadImageSpec(str(src)), 0x8100_0000
        )
        image = emu.get_image(ImageKind.KERNEL)
        assert image.path == str(src)
        assert image.start == 0x8100_0000
        assert image.size == len(b"KERNEL")
        assert emu.bus.direct_writes == [(0x8100_0000, b"KERNEL")]

    def test_explicit_address_overrides_default(self, tmp_path):
        emu = _FakeEmu()
        src = tmp_path / "Image"
        src.write_bytes(b"KERNEL")
        ImageLoader.load_kernel_image(
            emu,
            args.LoadImageSpec(str(src), 0x8200_0000),
            0x8100_0000,
        )
        assert emu.get_image(ImageKind.KERNEL).start == 0x8200_0000

    def test_missing_file_terminates(self, tmp_path):
        emu = _FakeEmu()
        with pytest.raises(SystemExit) as exc_info:
            ImageLoader.load_kernel_image(
                emu,
                args.LoadImageSpec(str(tmp_path / "none")),
                0x8100_0000,
            )
        assert exc_info.value.code == 1

    def test_empty_file_terminates(self, tmp_path):
        emu = _FakeEmu()
        src = tmp_path / "Image"
        src.write_bytes(b"")
        with pytest.raises(SystemExit) as exc_info:
            ImageLoader.load_kernel_image(
                emu, args.LoadImageSpec(str(src)), 0x8100_0000
            )
        assert exc_info.value.code == 1

    def test_outside_ram_terminates(self, tmp_path):
        emu = _FakeEmu()
        src = tmp_path / "Image"
        src.write_bytes(b"KERNEL")
        with pytest.raises(SystemExit) as exc_info:
            ImageLoader.load_kernel_image(
                emu,
                args.LoadImageSpec(str(src), 0xA000_0000),
                0x8100_0000,
            )
        assert exc_info.value.code == 1
