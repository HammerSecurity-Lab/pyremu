#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""测试 pyremu.debug.cli: 参数解析、固件加载与启动流程."""

from loguru import logger
import pytest

from pyremu import configs_gen
from pyremu.cli import setup_logger
from pyremu.debug.cli import args, images
from pyremu.debug.cli.images import ImageLoader
from pyremu.platform import (
    ReservedMemoryRequest,
)
from pyremu.preload import (
    PreloadSpec,
)
from pyremu.utils.parse_bin import FirmwareImage, FirmwareSegment
from pyremu.utils.type_aux.string import RESERVED_MEMORY_GRAMMAR
from tests.test_dbg.cli.helpers import (
    _raw_firmware,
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


class TestBuildArgParser:
    def test_defaults(self):
        ns = args.ArgParserBuilder.build().parse_args(["fw.bin"])
        assert ns.firmware == "fw.bin"
        assert ns.base_addr == RAM_BASE and ns.prog_cnt is None
        assert ns.ram_base is None and ns.fdt_addr == -1
        assert ns.fdt_file is None and ns.no_fdt is False
        assert ns.harts is None and ns.ram_size is None
        assert ns.log_level == "INFO"
        assert ns.preload == [] and ns.sym_dir is None
        assert ns.need_reserved_memory is None
        assert ns.kernel is None and ns.initrd is None
        assert ns.disk is None
        assert ns.hart_logs is None

    def test_numeric_options_accept_hex(self):
        ns = args.ArgParserBuilder.build().parse_args(
            [
                "fw.bin",
                "--base-addr",
                "0x80000000",
                "--prog-cnt",
                "0x1000",
                "--ram-base",
                "0x90000000",
                "--kernel",
                "Image:0x1000",
                "--initrd",
                "initrd:0x2000",
            ]
        )
        assert ns.base_addr == 0x8000_0000
        assert ns.prog_cnt == 0x1000
        assert ns.ram_base == 0x9000_0000
        assert ns.kernel == args.LoadImageSpec("Image", 0x1000)
        assert ns.initrd == args.LoadImageSpec("initrd", 0x2000)

    def test_numeric_options_accept_decimal(self):
        ns = args.ArgParserBuilder.build().parse_args(
            [
                "fw.bin",
                "--ram-base",
                "2147483648",
                "--rom-base",
                "1073741824",
                "--rom-size",
                "131072",
            ]
        )
        assert ns.ram_base == 0x8000_0000
        assert ns.rom_base == 0x4000_0000
        assert ns.rom_size == 0x20000

    @pytest.mark.parametrize(
        "value",
        ["Image:not-an-address", ":0x1000", "Image:-1", ""],
    )
    def test_kernel_and_initrd_reject_bad_item(self, value: str):
        for option in ("--kernel", "--initrd"):
            with pytest.raises(SystemExit):
                args.ArgParserBuilder.build().parse_args(
                    ["fw.bin", option, value]
                )

    def test_kernel_and_initrd_are_single_items(self):
        with pytest.raises(SystemExit):
            args.ArgParserBuilder.build().parse_args(
                ["fw.bin", "--kernel", "a:0x1000,b:0x2000"]
            )

    def test_fdt_flag_without_value_is_minus_one(self):
        ns = args.ArgParserBuilder.build().parse_args(["fw.bin", "--fdt-addr"])
        assert ns.fdt_addr == -1

    def test_fdt_flag_with_value_is_parsed(self):
        ns = args.ArgParserBuilder.build().parse_args(
            ["fw.bin", "--fdt-addr", "0x1000"]
        )
        assert ns.fdt_addr == 0x1000

    def test_fdt_flag_with_empty_value_is_none(self):
        ns = args.ArgParserBuilder.build().parse_args(
            ["fw.bin", "--fdt-addr", ""]
        )
        assert ns.fdt_addr is None

    def test_fdt_file_keeps_path_and_address(self):
        ns = args.ArgParserBuilder.build().parse_args(
            ["fw.bin", "--fdt-file", "/tmp/a.dtb:0x40"]
        )
        assert ns.fdt_file == "/tmp/a.dtb:0x40"

    def test_accepts_multiple_specs_for_nrm(self):
        ns = args.ArgParserBuilder.build().parse_args(
            [
                "fw.bin",
                "--need-reserved-memory",
                "0x80000000:0x400000:firmware:firmware,"
                "0x83000000:0x90000000:pool:enclave",
                "--need-reserved-memory",
                "0x90000000:0x1000",
            ]
        )
        assert ns.need_reserved_memory == [
            ReservedMemoryRequest(
                "firmware",
                0x8000_0000,
                0x40_0000,
                "firmware",
            ),
            ReservedMemoryRequest(
                "pool",
                0x8300_0000,
                0x9000_0000,
                "enclave",
            ),
            ReservedMemoryRequest("reserved-0", 0x9000_0000, 0x1000),
        ]

    def test_need_reserved_memory_help_uses_grammar(self):
        text = args.ArgParserBuilder.build().format_help()
        normalized = " ".join(text.split())
        grammar = " ".join(RESERVED_MEMORY_GRAMMAR.split())
        assert grammar in normalized
        assert "BASE:SIZE[:NAME[:PURPOSE]]" not in text

    @pytest.mark.parametrize("wrong_inp", ["0x80000000", "0x80000000:0"])
    def test_wrong_args_in_need_reserved_memory(self, wrong_inp: str):
        with pytest.raises(SystemExit):
            args.ArgParserBuilder.build().parse_args(
                ["fw.bin", "--need-reserved-memory", wrong_inp]
            )

    def test_preload_accepts_multiple_specs(self):
        ns = args.ArgParserBuilder.build().parse_args(
            [
                "fw.bin",
                "--preload",
                "a.bin:0x1000:0x2000,b.bin:0x3000",
                "--preload",
                "c.bin:0x5000",
            ]
        )
        assert ns.preload == [
            PreloadSpec("a.bin", 0x1000, 0x2000),
            PreloadSpec("b.bin", 0x3000),
            PreloadSpec("c.bin", 0x5000),
        ]

    def test_preload_rejects_missing_address(self):
        with pytest.raises(SystemExit):
            args.ArgParserBuilder.build().parse_args(
                ["fw.bin", "--preload", "a.bin"]
            )

    def test_fdt_file_rejects_bad_address(self):
        with pytest.raises(SystemExit):
            args.ArgParserBuilder.build().parse_args(
                ["fw.bin", "--fdt-file", "/tmp/a.dtb:not-an-address"]
            )

    def test_boolean_and_text_options(self):
        ns = args.ArgParserBuilder.build().parse_args(
            [
                "fw.bin",
                "--no-fdt",
                "--harts",
                "4",
                "--ram-size",
                "256M",
                "--preload",
                "p.bin:0x1000",
                "--entry-symbol",
                "main",
                "--sym-dir",
                "/tmp/symbols",
                "--kernel",
                "Image",
                "--bootargs",
                "console=ttySIF0",
                "--initrd",
                "initrd.cpio",
                "--disk",
                "root.img",
                "--hart-logs",
                "logs",
            ]
        )
        assert ns.no_fdt is True
        assert ns.harts == 4
        assert ns.ram_size == "256M"
        assert ns.preload == [PreloadSpec("p.bin", 0x1000)]
        assert ns.entry_symbol == "main"
        assert ns.sym_dir == "/tmp/symbols"
        assert ns.kernel == args.LoadImageSpec("Image")
        assert ns.bootargs == "console=ttySIF0"
        assert ns.initrd == args.LoadImageSpec("initrd.cpio")
        assert ns.disk == "root.img"
        assert ns.hart_logs == "logs"

    def test_unknown_log_level_is_rejected(self, capsys):
        with pytest.raises(SystemExit) as exc_info:
            args.ArgParserBuilder.build().parse_args(
                ["fw.bin", "--log-level", "VERBOSE"]
            )
        assert exc_info.value.code == 2
        assert "VERBOSE" in capsys.readouterr().err


class TestSetupLogger:
    def test_level_gates_messages(self, capsys):
        setup_logger("DEBUG")
        logger.debug("调试可见")
        logger.info("信息可见")
        out = capsys.readouterr().out
        assert "调试可见" in out
        assert "信息可见" in out

    def test_higher_level_suppresses_debug(self, capsys):
        setup_logger("WARNING")
        logger.info("信息不可见")
        logger.warning("告警可见")
        out = capsys.readouterr().out
        assert "信息不可见" not in out
        assert "告警可见" in out


class TestLoadFirmwareImage:
    def test_missing_file_exits(self, tmp_path):
        with pytest.raises(SystemExit) as exc_info:
            ImageLoader.load_firmware_image(
                str(tmp_path / "none.bin"), 0, RAM_BASE
            )
        assert exc_info.value.code == 1

    def test_unparsable_file_exits(self, tmp_path, monkeypatch):
        path = _raw_firmware(tmp_path)
        monkeypatch.setattr(images, "parse_firmware", lambda *a, **k: None)
        with pytest.raises(SystemExit) as exc_info:
            ImageLoader.load_firmware_image(path, 0, RAM_BASE)
        assert exc_info.value.code == 1

    def test_raw_binary_keeps_zero_offset(self, tmp_path):
        path = _raw_firmware(tmp_path, b"\x13\x00\x00\x00")
        image, load_offset = ImageLoader.load_firmware_image(
            path, RAM_BASE, RAM_BASE
        )
        assert image.format == "raw"
        assert image.entry_point == RAM_BASE
        assert load_offset == 0

    def test_elf_above_ram_base_keeps_zero_offset(self, tmp_path, monkeypatch):
        path = _raw_firmware(tmp_path)
        image = FirmwareImage(
            entry_point=RAM_BASE + 0x1000,
            segments=[
                FirmwareSegment(vaddr=RAM_BASE + 0x1000, data=b"\x13", memsz=4)
            ],
            format="elf",
        )
        monkeypatch.setattr(images, "parse_firmware", lambda *a, **k: image)
        _, load_offset = ImageLoader.load_firmware_image(path, 0, RAM_BASE)
        assert load_offset == 0

    def test_elf_below_ram_base_shifts_by_ram_base(self, tmp_path, monkeypatch):
        """映像最小虚拟地址低于内存基址时整段搬迁到内存基址."""
        path = _raw_firmware(tmp_path)
        image = FirmwareImage(
            entry_point=0x1000,
            segments=[
                FirmwareSegment(vaddr=0x1000, data=b"\x13", memsz=4),
                FirmwareSegment(vaddr=0x2000, data=b"\x13", memsz=4),
            ],
            format="elf",
        )
        monkeypatch.setattr(images, "parse_firmware", lambda *a, **k: image)
        _, load_offset = ImageLoader.load_firmware_image(path, 0, RAM_BASE)
        assert load_offset == RAM_BASE

    def test_pe_format_keeps_zero_offset(self, tmp_path, monkeypatch):
        path = _raw_firmware(tmp_path)
        image = FirmwareImage(
            entry_point=0x1000,
            segments=[FirmwareSegment(vaddr=0x1000, data=b"\x13", memsz=4)],
            format="pe",
        )
        monkeypatch.setattr(images, "parse_firmware", lambda *a, **k: image)
        _, load_offset = ImageLoader.load_firmware_image(path, 0, RAM_BASE)
        assert load_offset == 0
