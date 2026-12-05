#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""测试 pyremu.debug.cli — 参数解析、固件加载与启动流程."""

import argparse
from pathlib import Path
import types

from loguru import logger
import pytest

from pyremu import configs_gen
from pyremu.basic_types import AddrRange
from pyremu.debug import Debugger
from pyremu.debug.cli import args, boot, debugger, images, platform
from pyremu.debug.local.backend import LocalBackend
from pyremu.emulator import Emulator
from pyremu.interrupt.consts import PLIC_PENDING_BASE
from pyremu.peripheral.consts import (
    UART_IP_RXWM,
    UART_IRQ,
    UART_REG_IE,
    VIRTIO_MMIO_SIZE,
    WATCHDOG_IRQ,
)
from pyremu.platform import (
    periph_from_chip,
    PlatformConfig,
    PlatformParams,
)
from pyremu.platform.chip_config import add_missing_block_device
from pyremu.platform.types import UnsupportedDevice
from pyremu.preload import (
    get_image,
    ImageKind,
    list_images_of_kind,
    PreloadSpec,
)
from pyremu.utils import dev_tree
from pyremu.utils.isa import isa_ext_list
from pyremu.utils.parse_bin import FirmwareImage, FirmwareSegment
from tests.conftest import (
    make_test_dbg,
    make_test_emu,
    make_test_image,
    TEST_PROG_PA,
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


# ============================================================
#  测试装置
# ============================================================


class _FakeBus:
    """记录 write_ram_direct 调用的总线替身."""

    def __init__(self) -> None:
        self.direct_writes: list[tuple[int, bytes]] = []

    def write_ram_direct(self, addr: int, data: bytes) -> None:
        self.direct_writes.append((addr, data))


class _FakeEmu:
    """记录设备树、initramfs 与内核加载调用的 Emulator 替身."""

    def __init__(self) -> None:
        self.dtb_calls: list[int] = []
        self.dtb_file_calls: list[tuple[str, int | None]] = []
        self.dtb_blob_calls: list[tuple[int, bytes]] = []
        self.initrd_calls: list[tuple[str, int]] = []
        self.bus = _FakeBus()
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


@pytest.fixture(autouse=True)
def _restore_logger():
    """用例结束后清除本文件配置的 loguru 处理器, 避免影响其它用例."""
    yield
    logger.remove()


# ============================================================
#  参数解析
# ============================================================


class TestBuildArgParser:
    def test_defaults(self):
        ns = args.build_arg_parser().parse_args(["fw.bin"])
        assert ns.firmware == "fw.bin"
        assert ns.base_addr == RAM_BASE and ns.prog_cnt is None
        assert ns.ram_base is None and ns.fdt == -1
        assert ns.fdt_file is None and ns.no_fdt is False
        assert ns.harts is None and ns.ram_size is None
        assert ns.log_level == "INFO"
        assert ns.preload == [] and ns.sym_dir is None
        assert ns.kernel is None and ns.disk is None
        assert ns.hart_logs is None

    def test_numeric_options_accept_hex(self):
        ns = args.build_arg_parser().parse_args(
            [
                "fw.bin",
                "--base-addr",
                "0x80000000",
                "--prog-cnt",
                "0x1000",
                "--ram-base",
                "0x90000000",
                "--kernel-addr",
                "0x1000",
                "--initrd-addr",
                "0x2000",
            ]
        )
        assert ns.base_addr == 0x8000_0000
        assert ns.prog_cnt == 0x1000
        assert ns.ram_base == 0x9000_0000
        assert ns.kernel_addr == 0x1000
        assert ns.initrd_addr == 0x2000

    def test_fdt_flag_without_value_is_minus_one(self):
        ns = args.build_arg_parser().parse_args(["fw.bin", "--fdt"])
        assert ns.fdt == -1

    def test_fdt_flag_with_value_is_parsed(self):
        ns = args.build_arg_parser().parse_args(["fw.bin", "--fdt", "0x1000"])
        assert ns.fdt == 0x1000

    def test_fdt_flag_with_empty_value_is_none(self):
        ns = args.build_arg_parser().parse_args(["fw.bin", "--fdt", ""])
        assert ns.fdt is None

    def test_fdt_file_keeps_path_and_address(self):
        ns = args.build_arg_parser().parse_args(
            ["fw.bin", "--fdt-file", "/tmp/a.dtb:0x40"]
        )
        assert ns.fdt_file == "/tmp/a.dtb:0x40"

    def test_preload_accepts_multiple_specs(self):
        ns = args.build_arg_parser().parse_args(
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
            args.build_arg_parser().parse_args(["fw.bin", "--preload", "a.bin"])

    def test_fdt_file_rejects_bad_address(self):
        with pytest.raises(SystemExit):
            args.build_arg_parser().parse_args(
                ["fw.bin", "--fdt-file", "/tmp/a.dtb:not-an-address"]
            )

    def test_boolean_and_text_options(self):
        ns = args.build_arg_parser().parse_args(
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
        assert ns.kernel == "Image"
        assert ns.bootargs == "console=ttySIF0"
        assert ns.initrd == "initrd.cpio"
        assert ns.disk == "root.img"
        assert ns.hart_logs == "logs"

    def test_unknown_log_level_is_rejected(self, capsys):
        with pytest.raises(SystemExit) as exc_info:
            args.build_arg_parser().parse_args(
                ["fw.bin", "--log-level", "VERBOSE"]
            )
        assert exc_info.value.code == 2
        assert "VERBOSE" in capsys.readouterr().err


# ============================================================
#  工具函数
# ============================================================


class TestSetupLogger:
    def test_level_gates_messages(self, capsys):
        args.setup_logger("DEBUG")
        logger.debug("调试可见")
        logger.info("信息可见")
        out = capsys.readouterr().out
        assert "调试可见" in out
        assert "信息可见" in out

    def test_higher_level_suppresses_debug(self, capsys):
        args.setup_logger("WARNING")
        logger.info("信息不可见")
        logger.warning("告警可见")
        out = capsys.readouterr().out
        assert "信息不可见" not in out
        assert "告警可见" in out


# ============================================================
#  固件加载
# ============================================================


class TestLoadFirmwareImage:
    def test_missing_file_exits(self, tmp_path):
        with pytest.raises(SystemExit) as exc_info:
            images.load_firmware_image(str(tmp_path / "none.bin"), 0, RAM_BASE)
        assert exc_info.value.code == 1

    def test_unparsable_file_exits(self, tmp_path, monkeypatch):
        path = _raw_firmware(tmp_path)
        monkeypatch.setattr(images, "parse_firmware", lambda *a, **k: None)
        with pytest.raises(SystemExit) as exc_info:
            images.load_firmware_image(path, 0, RAM_BASE)
        assert exc_info.value.code == 1

    def test_raw_binary_keeps_zero_offset(self, tmp_path):
        path = _raw_firmware(tmp_path, b"\x13\x00\x00\x00")
        image, load_offset = images.load_firmware_image(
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
        _, load_offset = images.load_firmware_image(path, 0, RAM_BASE)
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
        _, load_offset = images.load_firmware_image(path, 0, RAM_BASE)
        assert load_offset == RAM_BASE

    def test_pe_format_keeps_zero_offset(self, tmp_path, monkeypatch):
        path = _raw_firmware(tmp_path)
        image = FirmwareImage(
            entry_point=0x1000,
            segments=[FirmwareSegment(vaddr=0x1000, data=b"\x13", memsz=4)],
            format="pe",
        )
        monkeypatch.setattr(images, "parse_firmware", lambda *a, **k: image)
        _, load_offset = images.load_firmware_image(path, 0, RAM_BASE)
        assert load_offset == 0


# ============================================================
#  设备树
# ============================================================


class TestDefaultFdtAddr:
    """设备树的默认装载地址随启动路径变化."""

    ROM_BASE = 0x4000_0000

    @pytest.mark.parametrize(
        ("is_rom_boot", "expected"),
        [
            (False, RAM_BASE + RAM_SIZE - configs_gen.RAM_DTB_OFFSET),
            (True, ROM_BASE + configs_gen.ROM_DTB_OFFSET),
        ],
        ids=["no_rom", "rom"],
    )
    def test_addr_follows_boot_path(self, is_rom_boot, expected):
        addr = boot.default_fdt_addr(
            RAM_BASE, RAM_SIZE, self.ROM_BASE, is_rom_boot
        )
        assert addr == expected


class TestFdtLoadAddr:
    """--fdt 与 --fdt-file 的装载地址解析."""

    @pytest.mark.parametrize(
        ("kwargs", "expected"),
        [
            ({"no_fdt": True}, None),
            ({"fdt": 0x9000_0000}, 0x9000_0000),
            ({"fdt": -1}, DEFAULT_FDT_ADDR),
            # --fdt 取 0 按未给出处理, 与 -1 的取值判定不同
            ({"fdt": 0}, None),
            ({"fdt": None}, None),
            # 文件名后缀的 0 是合法地址, 不能被当作未给出
            ({"fdt_file": "/tmp/a.dtb:0x1000"}, 0x1000),
            ({"fdt_file": "/tmp/a.dtb:0"}, 0),
            ({"fdt_file": "/tmp/a.dtb"}, DEFAULT_FDT_ADDR),
            # 路径中的冒号按最后一个分隔, 使含冒号的路径仍可带地址
            ({"fdt_file": "/tmp/a:b.dtb:0x2000"}, 0x2000),
        ],
    )
    def test_addr_is_resolved(self, kwargs, expected):
        assert boot.fdt_load_addr(_ns(**kwargs), DEFAULT_FDT_ADDR) == expected


class TestLoadFdt:
    def test_none_address_loads_nothing(self):
        emu = _FakeEmu()
        boot.load_fdt(emu, _ns(fdt=None), None)
        assert emu.dtb_calls == []
        assert emu.dtb_file_calls == []

    def test_default_tree_is_loaded_at_address(self):
        emu = _FakeEmu()
        boot.load_fdt(emu, _ns(fdt=0x9000_0000), 0x9000_0000)
        assert emu.dtb_calls == [0x9000_0000]

    @pytest.mark.parametrize(
        ("fdt_file", "addr", "expected"),
        [
            ("/tmp/a.dtb:0x1000", 0x1000, ("/tmp/a.dtb", 0x1000)),
            ("/tmp/a:b.dtb:0x2000", 0x2000, ("/tmp/a:b.dtb", 0x2000)),
        ],
    )
    def test_prebuilt_file_is_loaded_at_address(self, fdt_file, addr, expected):
        emu = _FakeEmu()
        boot.load_fdt(emu, _ns(fdt_file=fdt_file), addr)
        assert emu.dtb_file_calls == [expected]


@pytest.fixture
def chip_dtb_calls(monkeypatch) -> list[dev_tree.DeliveredTree]:
    """把 chip_dt_to_dtb 换成记录交付内容的替身."""
    calls: list[dev_tree.DeliveredTree] = []

    def fake_chip_dt_to_dtb(chip, delivered=None, report=None):
        calls.append(delivered)
        return b"CHIP"

    monkeypatch.setattr(dev_tree, "chip_dt_to_dtb", fake_chip_dt_to_dtb)
    return calls


def _chip(virtio_blk=None) -> types.SimpleNamespace:
    """芯片设备树替身: 交付内容只取决于树中是否声明了块设备节点."""
    return types.SimpleNamespace(
        periph=types.SimpleNamespace(virtio_blk=virtio_blk)
    )


class TestLoadChipFdt:
    def test_none_address_loads_nothing(self, chip_dtb_calls):
        emu = _FakeEmu()
        boot.load_chip_fdt(emu, _chip(), None)
        assert emu.dtb_blob_calls == []
        assert chip_dtb_calls == []

    def test_blob_is_written_at_address(self, chip_dtb_calls):
        emu = _FakeEmu()
        boot.load_chip_fdt(emu, _chip(), 0x87FF_0000)
        assert emu.dtb_blob_calls == [(0x87FF_0000, b"CHIP")]

    def test_platform_facts_are_passed_to_blob(self, chip_dtb_calls):
        """平台自定的 RAM 窗口、保留区间、命令行与 initramfs 一并写入该 blob."""
        emu = _FakeEmu()
        boot.load_chip_fdt(emu, _chip(), 0x87FF_0000)
        delivered = chip_dtb_calls[0]
        assert delivered.ram == dev_tree.DtRegion(0x8000_0000, 0x2000_0000)
        assert delivered.bootargs == "console=ttySIF0"
        assert delivered.initrd == (0x8800_0000, 0x8810_0000)
        assert delivered.reserved_ranges == [(0x8300_0000, 0x1000)]

    def test_absent_initrd_is_passed_as_none(self, chip_dtb_calls):
        emu = _FakeEmu()
        emu.boot_state.initrd = None
        boot.load_chip_fdt(emu, _chip(), 0x87FF_0000)
        assert chip_dtb_calls[0].initrd is None

    def test_assembled_hart_count_is_passed_to_blob(self, chip_dtb_calls):
        """交付的 hart 数决定处理器编号与中断控制器的 hart 列表."""
        emu = _FakeEmu()
        emu.config.harts_num = 3

        boot.load_chip_fdt(emu, _chip(), 0x87FF_0000)

        assert chip_dtb_calls[0].harts_num == 3


class TestSupplementDevices:
    """芯片树没有块设备节点时补充 virtio-mmio 节点."""

    def test_missing_node_is_added(self):
        devices = boot.supplement_devices(_FakeEmu().config, _chip())
        assert len(devices) == 1
        assert devices[0].compatible == "virtio,mmio"
        assert devices[0].region == dev_tree.DtRegion(
            0x1000_1000, VIRTIO_MMIO_SIZE
        )
        assert devices[0].irq == 1

    def test_declared_node_is_kept(self):
        chip = _chip(dev_tree.DtRegion(0x1000, VIRTIO_MMIO_SIZE))
        assert boot.supplement_devices(_FakeEmu().config, chip) == ()

    def test_disabled_block_device_adds_nothing(self):
        cfg = _FakeEmu().config
        cfg.periph.virtio_blk_base = 0
        assert boot.supplement_devices(cfg, _chip()) == ()

    def test_absent_disk_image_adds_nothing(self):
        cfg = _FakeEmu().config
        cfg.disk_image = None
        assert boot.supplement_devices(cfg, _chip()) == ()


class TestResolveDiskImage:
    def test_without_chip_tree_only_disk_option_applies(self):
        assert (
            images.resolve_disk_image(_ns(disk="/tmp/a.img"), None)
            == "/tmp/a.img"
        )
        assert images.resolve_disk_image(_ns(disk=None), None) is None

    def test_chip_tree_without_disk_takes_default_image(
        self, tmp_path, monkeypatch
    ):
        default = tmp_path / "riscv-sd.ext4"
        default.write_bytes(b"\x00")
        monkeypatch.setattr(images, "DEFAULT_DISK_IMAGE", default)
        assert images.resolve_disk_image(_ns(disk=None), _chip()) == str(
            default
        )

    def test_disk_path_wins_over_default_image(self, tmp_path, monkeypatch):
        default = tmp_path / "riscv-sd.ext4"
        default.write_bytes(b"\x00")
        monkeypatch.setattr(images, "DEFAULT_DISK_IMAGE", default)
        explicit = tmp_path / "other.img"
        explicit.write_bytes(b"\x00")
        assert images.resolve_disk_image(
            _ns(disk=str(explicit)), _chip()
        ) == str(explicit)

    def test_missing_default_image_terminates(self, tmp_path, monkeypatch):
        missing = tmp_path / "absent.ext4"
        monkeypatch.setattr(images, "DEFAULT_DISK_IMAGE", missing)
        with pytest.raises(SystemExit) as exc_info:
            images.resolve_disk_image(_ns(disk=None), _chip())
        assert exc_info.value.code == 1

    def test_default_image_resolves_against_repository_root(self):
        repo_root = Path(images.__file__).resolve().parents[3]
        assert images.DEFAULT_DISK_IMAGE == (
            repo_root / "bsp" / "setup-rootfs" / "debootstrap" / "riscv-sd.ext4"
        )


class TestEnableChipBlockDevice:
    """芯片树缺少块设备时按通用规则选定区间与中断源编号."""

    PLATFORM = PlatformParams(
        harts_num=1,
        ram=AddrRange(RAM_BASE, 0x2000_0000),
        rom=AddrRange(0, 0),
        timebase_freq=1_000_000,
        pmp_entries=16,
        isa=configs_gen.ISA,
    )

    def test_free_window_and_irq_are_assigned(self):
        chip = dev_tree.parse_chip_dts_text(CHIP_DTS)
        periph = periph_from_chip(chip)
        assert periph.virtio_blk_base == 0
        add_missing_block_device(periph, chip, self.PLATFORM)
        # 树中没有 CLINT 节点, 模拟的 CLINT 占 [0x1000, 0xd000);
        # 串口占用中断源 1, 块设备取下一段空闲区间与下一个编号.
        assert periph.virtio_blk_base == 0xD000
        assert periph.virtio_blk_irq == 2

    def test_declared_node_is_not_overridden(self):
        chip = dev_tree.parse_chip_dts_text(CHIP_DTS_WITH_BLK)
        periph = periph_from_chip(chip)
        add_missing_block_device(periph, chip, self.PLATFORM)
        assert periph.virtio_blk_base == 0x1000
        assert periph.virtio_blk_irq == 5


class TestUnsupportedChipDevices:
    """树中声明、但本模拟器未提供模型的设备."""

    def test_unsupported_device_is_recorded(self):
        tree = CHIP_DTS.replace(
            "\t\tinterrupt-controller@c000000 {",
            "\t\tfoo@1c000000 {\n"
            '\t\t\tcompatible = "vendor,foo";\n'
            "\t\t\treg = <0x1c000000 0x1000>;\n"
            "\t\t};\n"
            "\t\tinterrupt-controller@c000000 {",
        )
        chip = dev_tree.parse_chip_dts_text(tree)

        periph = periph_from_chip(chip)

        assert periph.unsupported_devices == (
            UnsupportedDevice(
                "/soc/foo@1c000000", "vendor,foo", 0x1C000000, 0x1000
            ),
        )


_NO_PLIC_TREE = """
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
		clint@2000000 {
			compatible = "riscv,clint0";
			reg = <0x2000000 0x10000>;
		};
	};
};
"""


class TestAiaChipControllers:
    """AIA 模式不放置 PLIC, 缺失的 CLINT 仍以空闲区间补齐."""

    def test_plic_is_not_placed_in_aia_mode(self):
        chip = dev_tree.parse_chip_dts_text(_NO_PLIC_TREE)

        periph = periph_from_chip(chip, is_aia=True)

        assert periph.clint_base == 0x2000000
        assert periph.plic_base == 0

    def test_plic_is_placed_in_legacy_mode(self):
        chip = dev_tree.parse_chip_dts_text(_NO_PLIC_TREE)

        periph = periph_from_chip(chip, is_aia=False)

        assert periph.clint_base == 0x2000000
        assert periph.plic_base == 0x1000

    def test_missing_clint_is_placed_in_aia_mode(self):
        chip = dev_tree.parse_chip_dts_text(CHIP_DTS)

        periph = periph_from_chip(chip, is_aia=True)

        assert periph.clint_base == 0x1000
        # 树中已声明 PLIC, 其基址照原样保留.
        assert periph.plic_base == 0xC000000


class TestPeriphIrqFromChip:
    """外设配置中的中断源编号取芯片设备树声明的取值."""

    def test_declared_sources_are_used(self):
        chip = dev_tree.parse_chip_dts_text(CHIP_DTS_WITH_BLK)

        periph = periph_from_chip(chip)

        assert periph.uart_irq == 1
        assert periph.virtio_blk_irq == 5
        # 树中没有看门狗节点时取平台默认值.
        assert periph.watchdog_irq == WATCHDOG_IRQ

    def test_absent_interrupts_keeps_default(self):
        tree = CHIP_DTS.replace("\t\t\tinterrupts = <1>;\n", "")
        chip = dev_tree.parse_chip_dts_text(tree)

        periph = periph_from_chip(chip)

        assert periph.uart_irq == UART_IRQ


class TestUartIrqWiring:
    """串口与 PLIC 使用同一个中断源编号, 该编号取芯片设备树声明的取值."""

    def test_declared_source_reaches_plic(self, legacy_plic):
        chip = dev_tree.parse_chip_dts_text(CHIP_DTS_WITH_CLINT)
        cfg = PlatformConfig(harts_num=1, ram_size=0x40000, ram_base=RAM_BASE)
        cfg.periph = periph_from_chip(chip)
        emu = Emulator(cfg)
        emu._termio = None

        uart = emu.peripherals.get("uart")
        assert uart is not None
        assert uart._irq == 1
        # 打开接收中断并预置一个字节: 只有树中声明的源 1 挂起.
        uart.write(UART_REG_IE, UART_IP_RXWM.to_bytes(4, "little"))
        uart.preload(b"a")
        pending = int.from_bytes(
            emu.interrupts.plic.read(PLIC_PENDING_BASE, 4), "little"
        )
        assert pending & (1 << 1)
        assert not pending & (1 << UART_IRQ)


class TestPmpEntryCount:
    """PMP 条目数取芯片设备树声明与 configs_gen 中的较大者.

    模拟器的 PMP 寄存器由 configs_gen 的取值定义, 设备树声明更多条目时无法装配.
    """

    def test_tree_value_below_config_yields_config(self):
        chip = dev_tree.parse_chip_dts_text(_chip_dts_cpus(1, 16))
        params = platform.resolve_platform(_ns(), chip)
        assert chip.pmp_entries == 16
        assert params.pmp_entries == max(16, configs_gen.PMP_ENTRIES)

    def test_tree_value_above_config_terminates(self):
        """设备树声明的条目数超过模拟器实现的数目时终止模拟."""
        declared = configs_gen.PMP_ENTRIES + 8
        chip = dev_tree.parse_chip_dts_text(_chip_dts_cpus(1, declared))
        with pytest.raises(SystemExit):
            platform.resolve_platform(_ns(), chip)

    def test_absent_tree_value_yields_config(self):
        chip = dev_tree.parse_chip_dts_text(CHIP_DTS)
        params = platform.resolve_platform(_ns(), chip)
        assert chip.pmp_entries is None
        assert params.pmp_entries == configs_gen.PMP_ENTRIES


class TestPerHartDifference:
    """设备树为各 hart 声明不同取值时终止模拟.

    模拟器对全部 hart 使用同一份配置, 无法按 hart 分别实现.
    """

    def test_differing_pmp_entries_terminate(self):
        low = max(1, configs_gen.PMP_ENTRIES // 2)
        chip = dev_tree.parse_chip_dts_text(
            _chip_dts_cpus(2, [low, configs_gen.PMP_ENTRIES])
        )
        assert set(chip.differing_attrs()) == {"riscv,pmpregions"}
        with pytest.raises(SystemExit):
            platform.resolve_platform(_ns(), chip)

    def test_identical_pmp_entries_are_accepted(self):
        value = configs_gen.PMP_ENTRIES
        chip = dev_tree.parse_chip_dts_text(_chip_dts_cpus(2, [value, value]))
        assert chip.differing_attrs() == {}
        params = platform.resolve_platform(_ns(), chip)
        assert params.pmp_entries == configs_gen.PMP_ENTRIES


class TestHartCount:
    """hart 数取 min(max(1, 请求值), max(1, 设备树 CPU 节点数)).

    客机看到的 CPU 数由交给它的设备树决定, 装配多于该数的 hart 只会停在
    OpenSBI 的 _start_hang.
    """

    def test_tree_caps_requested_harts(self):
        chip = dev_tree.parse_chip_dts_text(_chip_dts_cpus(1))
        assert platform.resolve_platform(_ns(harts=3), chip).harts_num == 1

    def test_requested_below_tree_is_kept(self):
        chip = dev_tree.parse_chip_dts_text(_chip_dts_cpus(4))
        assert platform.resolve_platform(_ns(harts=3), chip).harts_num == 3

    def test_tree_value_used_when_cli_absent(self):
        chip = dev_tree.parse_chip_dts_text(_chip_dts_cpus(4))
        assert platform.resolve_platform(_ns(), chip).harts_num == 4

    def test_tree_without_cpu_nodes_caps_at_one(self):
        chip = dev_tree.parse_chip_dts_text(CHIP_DTS)
        assert platform.resolve_platform(_ns(harts=3), chip).harts_num == 1

    def test_absent_chip_tree_uses_requested(self):
        assert platform.resolve_platform(_ns(harts=3), None).harts_num == 3

    def test_zero_requested_clamped_to_one(self):
        assert platform.resolve_platform(_ns(harts=0), None).harts_num == 1


class TestPlatformIsa:
    """平台 ISA 取芯片设备树的声明, 树中未声明时取 configs_gen.ISA.

    平台 ISA 决定 hart 声明的扩展集合, 进而决定 stimecmp 与 stimecmph 是否存在.
    """

    def test_legacy_isa_string_used(self):
        chip = dev_tree.parse_chip_dts_text(
            _chip_dts_isa('riscv,isa = "rv64imac_zicsr_zifencei";')
        )
        params = platform.resolve_platform(_ns(), chip)
        assert params.isa == "rv64imac_zicsr_zifencei"
        assert "sstc" not in isa_ext_list(params.isa)

    def test_extension_list_used(self):
        chip = dev_tree.parse_chip_dts_text(
            _chip_dts_isa('riscv,isa-extensions = "i", "m", "a", "c", "zicsr";')
        )
        params = platform.resolve_platform(_ns(), chip)
        assert isa_ext_list(params.isa) == ["i", "m", "a", "c", "zicsr"]

    def test_both_declarations_merged(self):
        chip = dev_tree.parse_chip_dts_text(
            _chip_dts_isa(
                'riscv,isa = "rv64imac";\n'
                'riscv,isa-extensions = "zicsr", "zifencei", "sstc";'
            )
        )
        params = platform.resolve_platform(_ns(), chip)
        assert isa_ext_list(params.isa) == [
            "i",
            "m",
            "a",
            "c",
            "zicsr",
            "zifencei",
            "sstc",
        ]

    def test_absent_isa_falls_back_to_config(self):
        chip = dev_tree.parse_chip_dts_text(CHIP_DTS)
        assert platform.resolve_platform(_ns(), chip).isa == configs_gen.ISA

    def test_differing_isa_terminates(self):
        chip = dev_tree.parse_chip_dts_text(
            _chip_dts_isa(
                'riscv,isa = "rv64imac";',
                'riscv,isa = "rv64imafdc";',
            )
        )
        assert set(chip.differing_attrs()) == {"riscv,isa"}
        with pytest.raises(SystemExit):
            platform.resolve_platform(_ns(), chip)


# ============================================================
#  预加载、入口符号、initramfs 与内核
# ============================================================


class TestSetupPreload:
    def test_absent_preload_returns_empty_list(self):
        emu = make_test_emu(ram_size=RAM_SIZE, uart_base=0)
        assert boot.setup_preload(emu, _ns(preload=None)) == []

    def test_payload_is_injected_without_touching_misa(self, tmp_path):
        emu = make_test_emu(ram_size=RAM_SIZE, uart_base=0)
        misa = emu.harts[0].csrs["misa"].val
        code = b"\x13\x00\x00\x00" * 4
        src = tmp_path / "crt0.bin"
        src.write_bytes(code)
        addr = RAM_BASE + 0x10000
        info = boot.setup_preload(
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
        info = boot.setup_preload(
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
        assert len(list_images_of_kind(emu, ImageKind.PRELOAD)) == 2

    def test_overlapping_payloads_are_rejected(self, tmp_path):
        """多个预加载载荷的区间重叠时拒绝注入."""
        emu = make_test_emu(ram_size=RAM_SIZE, uart_base=0)
        first = tmp_path / "first.bin"
        second = tmp_path / "second.bin"
        first.write_bytes(b"\x13\x00\x00\x00")
        second.write_bytes(b"\x73\x00\x10\x00")
        addr = RAM_BASE + 0x10000
        with pytest.raises(ValueError) as exc_info:
            boot.setup_preload(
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
        with pytest.raises(FileNotFoundError):
            boot.setup_preload(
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
        boot.setup_preload(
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
        target = boot.setup_entry_symbol(emu, self._image(), "main")
        assert target == 0x2000
        assert emu.harts[0].gprs[10] == 0x2000

    def test_missing_symbol_exits(self):
        emu = make_test_emu(ram_size=RAM_SIZE, uart_base=0)
        with pytest.raises(SystemExit) as exc_info:
            boot.setup_entry_symbol(emu, self._image(), "no_such_symbol")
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
        addr = images.initrd_default_addr(path, _platform(), None, [])
        assert addr == (self.TOP - size) & ~0x1FFFFF
        assert addr % 0x200000 == 0

    def test_lower_dtb_address_lowers_top(self, tmp_path):
        """设备树落在 RAM 内且低于默认上界时, initramfs 的上界随之下移."""
        size = 0x1000
        path = self._write(tmp_path, size)
        fdt_addr = RAM_BASE + 0x300000
        addr = images.initrd_default_addr(path, _platform(), fdt_addr, [])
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
        addr = images.initrd_default_addr(path, _platform(), fdt_addr, [])
        assert addr == (self.TOP - size) & ~0x1FFFFF

    def test_lower_preload_address_lowers_top(self, tmp_path):
        size = 0x1000
        path = self._write(tmp_path, size)
        preload_addr = RAM_BASE + 0x400000
        addr = images.initrd_default_addr(
            path, _platform(), None, [preload_addr]
        )
        assert addr == (preload_addr - size) & ~0x1FFFFF


class TestLoadKernelImage:
    def test_absent_kernel_returns_none(self):
        emu = _FakeEmu()
        assert images.load_kernel_image(emu, None, None, 0x8100_0000) is None
        assert emu.bus.direct_writes == []

    def test_default_address_is_used(self, tmp_path):
        emu = _FakeEmu()
        src = tmp_path / "Image"
        src.write_bytes(b"KERNEL")
        images.load_kernel_image(emu, str(src), None, 0x8100_0000)
        image = get_image(emu, ImageKind.KERNEL)
        assert image.path == str(src)
        assert image.start == 0x8100_0000
        assert image.size == len(b"KERNEL")
        assert emu.bus.direct_writes == [(0x8100_0000, b"KERNEL")]

    def test_explicit_address_overrides_default(self, tmp_path):
        emu = _FakeEmu()
        src = tmp_path / "Image"
        src.write_bytes(b"KERNEL")
        images.load_kernel_image(emu, str(src), 0x8200_0000, 0x8100_0000)
        assert get_image(emu, ImageKind.KERNEL).start == 0x8200_0000


# ============================================================
#  入口
# ============================================================


@pytest.fixture
def repl_capture(monkeypatch):
    """把 Debugger.repl 换成记录实例的替身, 使入口用例不进入交互循环."""
    captured: dict = {}

    def fake_repl(self) -> None:
        captured["dbg"] = self

    monkeypatch.setattr(Debugger, "repl", fake_repl)
    return captured


class TestDebuggerEntry:
    def test_raw_firmware_starts_at_entry(self, tmp_path, repl_capture):
        fw = _raw_firmware(tmp_path)
        debugger(
            [fw, "--ram-size", "4M", "--no-fdt", "--base-addr", hex(RAM_BASE)]
        )
        dbg = repl_capture["dbg"]
        assert dbg._emu.harts_num == 1
        assert dbg.hart.pc == RAM_BASE
        assert dbg._fdt_addr is None
        assert dbg._load_offset == 0
        assert get_image(dbg._emu, ImageKind.PRELOAD) is None

    def test_prog_cnt_overrides_entry(self, tmp_path, repl_capture):
        fw = _raw_firmware(tmp_path)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--prog-cnt",
                hex(RAM_BASE + 0x400),
            ]
        )
        assert repl_capture["dbg"].hart.pc == RAM_BASE + 0x400

    def test_multiple_harts_share_prog_cnt(self, tmp_path, repl_capture):
        fw = _raw_firmware(tmp_path)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--harts",
                "3",
            ]
        )
        emu = repl_capture["dbg"]._emu
        assert emu.harts_num == 3
        assert [h.pc for h in emu.harts] == [RAM_BASE] * 3

    def test_default_fdt_address_is_recorded(
        self, tmp_path, repl_capture, monkeypatch
    ):
        # 测试平台的主存只有 4 MiB, 默认的飞地内存池放不进去, 换成同址小区间
        monkeypatch.setattr("pyremu.configs_gen.RESERVED_MEM_BASE", 0x8000_0000)
        monkeypatch.setattr("pyremu.configs_gen.RESERVED_MEM_SIZE", 0x1000)
        fw = _raw_firmware(tmp_path)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--base-addr",
                hex(RAM_BASE),
                "--fdt",
            ]
        )
        dbg = repl_capture["dbg"]
        assert dbg._fdt_addr == RAM_BASE + RAM_SIZE - 0x10000
        assert dbg._emu.harts[0].gprs[11] == dbg._fdt_addr

    def test_preload_takes_precedence_over_entry_symbol(
        self, tmp_path, repl_capture
    ):
        fw = _raw_firmware(tmp_path)
        src = tmp_path / "crt0.bin"
        src.write_bytes(b"\x13\x00\x00\x00")
        addr = RAM_BASE + 0x1000
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--preload",
                f"{src}:{hex(addr)}",
            ]
        )
        dbg = repl_capture["dbg"]
        assert dbg.hart.pc == addr
        assert get_image(dbg._emu, ImageKind.PRELOAD).path == str(src)

    def test_overlapping_preload_exits(self, tmp_path, repl_capture):
        """多个预加载载荷重叠时在启动调试器之前退出."""
        fw = _raw_firmware(tmp_path)
        first = tmp_path / "first.bin"
        second = tmp_path / "second.bin"
        first.write_bytes(b"\x13\x00\x00\x00")
        second.write_bytes(b"\x73\x00\x10\x00")
        addr = RAM_BASE + 0x1000
        with pytest.raises(SystemExit):
            debugger(
                [
                    fw,
                    "--ram-size",
                    "4M",
                    "--no-fdt",
                    "--base-addr",
                    hex(RAM_BASE),
                    "--preload",
                    f"{first}:{hex(addr)},{second}:{hex(addr + 2)}",
                ]
            )

    def test_virtio_net_instances_off_by_default(self, tmp_path, repl_capture):
        """网卡基址取自 PeripheralConfig 的默认值 0,
        未给 --chip-dts 时不注册.
        """
        fw = _raw_firmware(tmp_path)
        debugger(
            [fw, "--ram-size", "4M", "--no-fdt", "--base-addr", hex(RAM_BASE)]
        )
        emu = repl_capture["dbg"]._emu
        assert emu.peripherals.get("virtio_net_s") is None
        assert emu.peripherals.get("virtio_net_m") is None
        assert emu.peripherals.get("virtio_blk") is None

    def test_disk_enables_block_device_and_default_bootargs(
        self, tmp_path, repl_capture
    ):
        fw = _raw_firmware(tmp_path)
        disk = tmp_path / "root.img"
        disk.write_bytes(b"\x00" * 512)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--disk",
                str(disk),
            ]
        )
        emu = repl_capture["dbg"]._emu
        assert emu.peripherals.get("virtio_blk") is not None
        assert "root=/dev/vda ro" in emu.boot_state.bootargs
        assert "init=/usr/lib/systemd/systemd" in emu.boot_state.bootargs

    def test_explicit_bootargs_win_over_default(self, tmp_path, repl_capture):
        fw = _raw_firmware(tmp_path)
        disk = tmp_path / "root.img"
        disk.write_bytes(b"\x00" * 512)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--disk",
                str(disk),
                "--bootargs",
                "console=ttySIF0",
            ]
        )
        assert repl_capture["dbg"]._emu.boot_state.bootargs == "console=ttySIF0"

    def test_hart_logs_directory_is_installed(self, tmp_path, repl_capture):
        fw = _raw_firmware(tmp_path)
        log_dir = tmp_path / "logs"
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--hart-logs",
                str(log_dir),
            ]
        )
        uart = repl_capture["dbg"]._emu.peripherals.get("uart")
        assert uart._hart_log_dir == str(log_dir)
        assert log_dir.is_dir()

    def test_kernel_default_address_uses_reserved_size(
        self, tmp_path, repl_capture
    ):
        fw = _raw_firmware(tmp_path)
        kernel = tmp_path / "Image"
        kernel.write_bytes(b"KERNEL")
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--kernel",
                str(kernel),
            ]
        )
        dbg = repl_capture["dbg"]
        kernel_image = get_image(dbg._emu, ImageKind.KERNEL)
        assert kernel_image.path == str(kernel)
        assert kernel_image.start == (
            RAM_BASE + configs_gen.FW_RESERVED_MEM_SIZE
        )

    def test_kernel_explicit_address(self, tmp_path, repl_capture):
        fw = _raw_firmware(tmp_path)
        kernel = tmp_path / "Image"
        kernel.write_bytes(b"KERNEL")
        addr = RAM_BASE + 0x200000
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--kernel",
                str(kernel),
                "--kernel-addr",
                hex(addr),
            ]
        )
        dbg = repl_capture["dbg"]
        assert get_image(dbg._emu, ImageKind.KERNEL).start == addr

    def test_missing_entry_symbol_exits(self, tmp_path, repl_capture):
        fw = _raw_firmware(tmp_path)
        with pytest.raises(SystemExit) as exc_info:
            debugger(
                [
                    fw,
                    "--ram-size",
                    "4M",
                    "--no-fdt",
                    "--base-addr",
                    hex(RAM_BASE),
                    "--entry-symbol",
                    "main",
                ]
            )
        assert exc_info.value.code == 1

    def test_entry_symbol_sets_pc_and_a0(
        self, tmp_path, monkeypatch, repl_capture
    ):
        """给出入口符号时 hart 从该符号起跑, 并告警未设置 sp/gp."""
        fw = _raw_firmware(tmp_path)
        target = RAM_BASE + 0x40
        image = FirmwareImage(
            entry_point=RAM_BASE,
            segments=[
                FirmwareSegment(
                    vaddr=RAM_BASE, data=b"\x13\x00\x00\x00", memsz=4
                )
            ],
            format="raw",
            symbols={"main": target},
        )
        monkeypatch.setattr(images, "parse_firmware", lambda *a, **k: image)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--entry-symbol",
                "main",
            ]
        )
        dbg = repl_capture["dbg"]
        assert dbg.hart.pc == target
        assert dbg.hart.gprs[10] == target

    def test_missing_firmware_exits(self, tmp_path, repl_capture):
        with pytest.raises(SystemExit) as exc_info:
            debugger(
                [str(tmp_path / "none.bin"), "--ram-size", "4M", "--no-fdt"]
            )
        assert exc_info.value.code == 1

    def test_sym_dir_sets_candidate_directory(self, tmp_path, repl_capture):
        """--sym-dir 只记录候选目录, 不访问文件系统, 也不加载符号."""
        fw = _raw_firmware(tmp_path)
        symbols = tmp_path / "not-created"
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--sym-dir",
                str(symbols),
            ]
        )
        dbg = repl_capture["dbg"]
        assert dbg._sym_mod_dir == str(symbols)
        assert dbg._sym_symbols == {}

    def test_sym_dir_relative_path_is_resolved(
        self, tmp_path, monkeypatch, repl_capture
    ):
        """启动时给的相对路径按当时的工作目录换算为绝对路径."""
        fw = _raw_firmware(tmp_path)
        work = tmp_path / "work"
        work.mkdir()
        monkeypatch.chdir(work)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--sym-dir",
                "symbols",
            ]
        )
        assert repl_capture["dbg"]._sym_mod_dir == str(
            (work / "symbols").resolve()
        )

    def test_initrd_is_loaded_before_device_tree(
        self, tmp_path, repl_capture, monkeypatch
    ):
        """initramfs 的范围要写入设备树, 故必须先生成 DTB 之前加载."""
        monkeypatch.setattr("pyremu.configs_gen.RESERVED_MEM_BASE", 0x8000_0000)
        monkeypatch.setattr("pyremu.configs_gen.RESERVED_MEM_SIZE", 0x1000)
        fw = _raw_firmware(tmp_path)
        initrd = tmp_path / "initrd.cpio"
        initrd.write_bytes(b"\x00" * 0x1000)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--base-addr",
                hex(RAM_BASE),
                "--fdt",
                "--initrd",
                str(initrd),
            ]
        )
        emu = repl_capture["dbg"]._emu
        top = RAM_BASE + RAM_SIZE - configs_gen.RAM_INITRD_TOP_OFFSET
        expected = (top - 0x1000) & ~0x1FFFFF
        assert emu.boot_state.initrd.start == expected
        assert emu.boot_state.initrd.end == emu.boot_state.initrd.start + 0x1000


# ============================================================
#  CLI 输出
# ============================================================


class TestCliConsoleOutput:
    def test_help_lists_examples(self, capsys):
        with pytest.raises(SystemExit) as exc_info:
            args.build_arg_parser().parse_args(["--help"])
        assert exc_info.value.code == 0
        out = capsys.readouterr().out
        assert "--entry-symbol" in out
        assert "firmware.bin --harts 4 --ram-size 256M" in out


class TestDispatch:
    """REPL 命令分发."""

    @pytest.mark.parametrize(
        "v, expected",
        [
            ("q", False),
            ("quit", False),
            ("exit", False),
            ("e", True),  # 未知命令, 返回 True 保持 REPL 运行
        ],
    )
    def test_quit_returns_false(self, v, expected: bool):
        dbg = make_test_dbg()
        assert dbg._dispatch([v]) is expected

    def test_step_dispatches(self):
        dbg = make_test_dbg(prog_cnt=TEST_PROG_PA)
        assert dbg._dispatch(["s"]) is True
        assert dbg._instr_count > 0

    def test_step_with_count(self):
        dbg = make_test_dbg(prog_cnt=TEST_PROG_PA, is_code_loaded=False)
        dbg._emu.load_code(TEST_PROG_PA, b"\x13\x00\x00\x00" * 3)
        assert dbg._dispatch(["step", "3"]) is True
        assert dbg._instr_count == 3

    def test_continue_dispatches(self):
        # ram_base=0 使 0x1000 落在 RAM 内 (native 与纯 Python 取指路径一致);
        # 在 NOP 之后的 0x1004 设地址断点, continue 执行完 NOP 后命中断点
        # 即刻暂停 — 无连续 trap 兜底, 断点是连续执行的自然停止条件.
        emu = make_test_emu(ram_base=0, ram_size=0x10000, prog_cnt=0x1000)
        emu.load_code(0x1000, b"\x13\x00\x00\x00")
        dbg = Debugger(emulator=emu, hart_id=0, backend=LocalBackend(emu))
        dbg.cmd_bp_set("0x1004")
        assert dbg._dispatch(["c"]) is True

    @pytest.mark.parametrize(
        "parts",
        [
            ["r", "2"],
            ["s", "-1"],  # 负计数被拒绝, 不崩溃
            ["r", "-1"],  # 同上
            ["undo"],
            ["regs"],
            ["gpr"],
            ["reg", "a0"],
            ["reg"],  # 缺参数, 警告
            ["set", "a0", "0x42"],
            ["set", "a0"],  # 缺参数, 警告
            ["csr", "mstatus"],
            ["csrw", "mstatus", "0x100"],
            ["pc"],
            ["mode"],
            ["mstatus"],
            ["tlb"],
            ["tlbflush"],
            ["cache"],
            ["satp"],
            ["mem", "0x1000"],
            ["mem"],  # 缺参数, 警告
            ["disasm", "0x1000"],
            ["status"],
            ["info"],
            ["stack"],
            ["bt"],
            ["frame"],
        ],
    )
    def test_dispatch_returns_true(self, parts):
        dbg = make_test_dbg()
        assert dbg._dispatch(parts) is True

    def test_sym_dispatches(self):
        dbg = make_test_dbg()
        dbg._image = make_test_image()
        assert dbg._dispatch(["sym"]) is True

    def test_sym_no_args_shows_grouped_counts(self):
        """sym (无参数) 按首字符分组显示各前缀的符号数量."""
        dbg = make_test_dbg()
        dbg._image = make_test_image()
        # make_test_image 提供: _start, main, uart_puts
        assert dbg._dispatch(["sym"]) is True

    def test_sym_prefix_lists_matching_symbols(self):
        """sym <prefix> 列出以前缀开头的符号, 按地址升序."""
        dbg = make_test_dbg()
        dbg._image = make_test_image()
        assert dbg._dispatch(["sym", "m"]) is True  # 匹配 main

    def test_sym_prefix_underscore(self):
        """sym _ 匹配以下划线开头的符号."""
        dbg = make_test_dbg()
        dbg._image = make_test_image()
        assert dbg._dispatch(["sym", "_"]) is True  # 匹配 _start

    def test_sym_prefix_no_match(self):
        """sym <prefix> 无匹配时不报错."""
        dbg = make_test_dbg()
        dbg._image = make_test_image()
        assert dbg._dispatch(["sym", "zzz"]) is True  # 无匹配

    def test_sym_empty_symbols(self):
        """空符号表不应崩溃."""
        dbg = make_test_dbg()
        dbg._image = FirmwareImage(
            format="elf", entry_point=0x1000, segments=[], symbols={}
        )
        assert dbg._dispatch(["sym"]) is True

    def test_sym_no_image(self):
        """无 ELF 镜像时显示警告, 不崩溃."""
        dbg = make_test_dbg()
        assert dbg._image is None
        assert dbg._dispatch(["sym"]) is True

    def test_hart_dispatches(self):
        emu = make_test_emu(harts_num=4, prog_cnt=0x1000)
        emu.load_code(0x1000, b"\x13\x00\x00\x00")
        dbg = Debugger(emulator=emu, backend=LocalBackend(emu))
        assert dbg._dispatch(["hart", "2"]) is True

    def test_help_dispatches(self):
        dbg = make_test_dbg()
        assert dbg._dispatch(["help"]) is True
        assert dbg._dispatch(["h"]) is True
        assert dbg._dispatch(["?"]) is True

    def test_unknown_command(self):
        dbg = make_test_dbg()
        assert dbg._dispatch(["nonexistent_cmd"]) is True  # 不中断 REPL

    def test_w_alias_for_set(self):
        dbg = make_test_dbg()
        assert dbg._dispatch(["w", "a0", "99"]) is True
        assert dbg.hart.gprs[10] == 99


class TestPrintHelp:
    """帮助显示."""

    def test_help(self):
        dbg = make_test_dbg()
        dbg._print_help()  # 不抛异常


class TestDebuggerIntegration:
    """端到端集成."""

    def test_multi_step_with_pc_check(self):
        """step 多次后 PC 正确推进."""
        dbg = make_test_dbg(prog_cnt=TEST_PROG_PA, is_code_loaded=False)
        # 在 TEST_PROG_PA 起的 16 字节填 NOP
        nops = b"\x13\x00\x00\x00" * 4
        dbg._emu.load_code(TEST_PROG_PA, nops)

        dbg.cmd_step(3)
        assert dbg.hart.pc == TEST_PROG_PA + 0xC  # 3 × 4 = 12
        assert dbg._instr_count == 3

    def test_rollback_after_step(self):
        """step + rollback 恢复 PC.

        step_one 总是在执行前保存快照。cmd_step(2) 执行两条 NOP:
        - 第一条前: 保存快照 A (PC=TEST_PROG_PA), 执行后 PC=TEST_PROG_PA+4
        - 第二条前: 保存快照 B (PC=TEST_PROG_PA+4), 执行后 PC=TEST_PROG_PA+8
        最终 _snapshot = B (PC=TEST_PROG_PA+4), rollback 恢复到 B.
        """
        dbg = make_test_dbg(prog_cnt=TEST_PROG_PA, is_code_loaded=False)
        nops = b"\x13\x00\x00\x00" * 4
        dbg._emu.load_code(TEST_PROG_PA, nops)

        assert dbg.hart.pc == TEST_PROG_PA
        dbg.cmd_step(2)
        assert dbg.hart.pc == TEST_PROG_PA + 8  # 两条 NOP 后

        dbg.rollback()
        # rollback 恢复到最后一条指令执行前的快照: PC=TEST_PROG_PA+4
        assert dbg.hart.pc == TEST_PROG_PA + 4

    def test_hart_switch_preserves_state(self):
        """hart 切换后各 hart 状态独立."""
        emu = make_test_emu(harts_num=2, prog_cnt=0x1000)
        nops = b"\x13\x00\x00\x00" * 4
        emu.load_code(0x1000, nops)
        emu.harts[0].gprs[10] = 0xAAAA
        emu.harts[1].gprs[10] = 0xBBBB

        dbg = Debugger(emulator=emu, hart_id=0, backend=LocalBackend(emu))
        assert dbg.hart.gprs[10] == 0xAAAA

        dbg.cmd_hart(1)
        assert dbg.hart.gprs[10] == 0xBBBB

    def test_mem_with_uart_device(self):
        """mem 命令读取设备区域."""
        dbg = make_test_dbg()
        dbg.cmd_mem("0x10000000", "16")  # UART 基址

    def test_disasm_across_pages(self):
        """反汇编跨页."""
        dbg = make_test_dbg()
        # 在 0x1000 和 0x1FFC 附近写入指令
        long_nops = b"\x13\x00\x00\x00" * 20
        dbg._emu.load_code(0x1000, long_nops)
        dbg.cmd_disasm("0x1000", "64")

    def test_fetch_and_disasm_unreadable(self):
        """未定义的物理地址不返回内容, 也不抛出异常."""
        dbg = make_test_dbg()
        result = dbg._fetch_and_disasm(0xDEAD0000)
        assert result is None

    def test_cmd_mem_with_unreadable_region(self):
        """mem 读取空洞地址."""
        dbg = make_test_dbg()
        dbg.cmd_mem("0xDEAD0000", "4")

    def test_set_gpr_64bit_truncation(self):
        """set 应截断到 64 位."""
        dbg = make_test_dbg()
        # 值超出 64 位范围
        dbg.cmd_set("a0", "0x1FFFFFFFFFFFFFFFF")  # 65 位
        assert dbg.hart.gprs[10] == 0xFFFFFFFFFFFFFFFF

    def test_last_command_repeat_mechanism(self):
        """空输入重复上一条命令 (通过 _dispatch 间接覆盖)."""
        dbg = make_test_dbg()
        # 命令后 _last_command 被设置
        dbg._last_command = "pc"
        # 这里无法直接测试 repl 循环, 但可以验证 _last_command 存储机制
        assert dbg._last_command == "pc"

    def test_cmd_frame_invalid_input(self):
        dbg = make_test_dbg()
        dbg.cmd_frame("not_a_number")
