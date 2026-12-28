#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""测试 pyremu.debug.cli: 参数解析、固件加载与启动流程."""

import argparse
from pathlib import Path
import types

import pytest

from pyremu import configs_gen
from pyremu.basic_types import AddrRange
from pyremu.debug.cli import images
from pyremu.debug.cli.boot import BootLoader
from pyremu.debug.cli.context import BootContext
from pyremu.debug.cli.images import ImageLoader
from pyremu.debug.cli.platform import PlatformLoader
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
    ChipPeripheralConfig,
    PeripheralConfig,
    PlatformConfig,
    PlatformParams,
    ReservedMemoryRequest,
)
from pyremu.platform.types import UnsupportedDevice
from pyremu.utils import dev_tree
from pyremu.utils.isa import isa_ext_list
from tests.test_dbg.cli.helpers import (
    _FakeEmu,
    _ns,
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
        addr = BootLoader.default_fdt_addr(
            RAM_BASE, RAM_SIZE, self.ROM_BASE, is_rom_boot
        )
        assert addr == expected


class TestFdtLoadAddr:
    """--fdt-addr 与 --fdt-file 的装载地址解析."""

    @pytest.mark.parametrize(
        ("kwargs", "expected"),
        [
            ({"no_fdt": True}, None),
            ({"fdt_addr": 0x9000_0000}, 0x9000_0000),
            ({"fdt_addr": -1}, DEFAULT_FDT_ADDR),
            # --fdt-addr 取 0 按未给出处理, 与 -1 的取值判定不同
            ({"fdt_addr": 0}, None),
            ({"fdt_addr": None}, None),
            # 文件名后缀的 0 是合法地址, 不能被当作未给出
            ({"fdt_file": "/tmp/a.dtb:0x1000"}, 0x1000),
            ({"fdt_file": "/tmp/a.dtb:0"}, 0),
            ({"fdt_file": "/tmp/a.dtb"}, DEFAULT_FDT_ADDR),
            # 路径中的冒号按最后一个分隔, 使含冒号的路径仍可带地址
            ({"fdt_file": "/tmp/a:b.dtb:0x2000"}, 0x2000),
        ],
    )
    def test_addr_is_resolved(self, kwargs, expected):
        assert (
            BootLoader.fdt_load_addr(_ns(**kwargs), DEFAULT_FDT_ADDR)
            == expected
        )


class TestLoadFdt:
    def test_none_address_loads_nothing(self):
        emu = _FakeEmu()
        BootLoader.load_fdt(emu, _ns(fdt_addr=None), None)
        assert emu.dtb_calls == []
        assert emu.dtb_file_calls == []

    def test_default_tree_is_loaded_at_address(self):
        emu = _FakeEmu()
        BootLoader.load_fdt(emu, _ns(fdt_addr=0x9000_0000), 0x9000_0000)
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
        BootLoader.load_fdt(emu, _ns(fdt_file=fdt_file), addr)
        assert emu.dtb_file_calls == [expected]


def _chip(virtio_blk=None) -> types.SimpleNamespace:
    """芯片设备树替身: 交付内容只取决于树中是否声明了块设备节点."""
    return types.SimpleNamespace(
        periph=types.SimpleNamespace(virtio_blk=virtio_blk)
    )


class TestLoadChipFdt:
    def test_none_address_loads_nothing(self, chip_dtb_calls):
        emu = _FakeEmu()
        BootLoader.load_chip_fdt(emu, _chip(), None)
        assert emu.dtb_blob_calls == []
        assert chip_dtb_calls == []

    def test_blob_is_written_at_address(self, chip_dtb_calls):
        emu = _FakeEmu()
        BootLoader.load_chip_fdt(emu, _chip(), 0x87FF_0000)
        assert emu.dtb_blob_calls == [(0x87FF_0000, b"CHIP")]

    def test_platform_facts_are_passed_to_blob(self, chip_dtb_calls):
        """平台自定的 RAM 窗口、保留区间、命令行与 initramfs 一并写入该 blob."""
        emu = _FakeEmu()
        BootLoader.load_chip_fdt(emu, _chip(), 0x87FF_0000)
        delivered = chip_dtb_calls[0]
        assert delivered.ram == dev_tree.DtRegion(0x8000_0000, 0x2000_0000)
        assert delivered.bootargs == "console=ttySIF0"
        assert delivered.initrd == (0x8800_0000, 0x8810_0000)
        assert delivered.reserved_ranges == [(0x8300_0000, 0x1000)]

    def test_absent_initrd_is_passed_as_none(self, chip_dtb_calls):
        emu = _FakeEmu()
        emu.boot_state.initrd = None
        BootLoader.load_chip_fdt(emu, _chip(), 0x87FF_0000)
        assert chip_dtb_calls[0].initrd is None

    def test_assembled_hart_count_is_passed_to_blob(self, chip_dtb_calls):
        """交付的 hart 数决定处理器编号与中断控制器的 hart 列表."""
        emu = _FakeEmu()
        emu.config.harts_num = 3

        BootLoader.load_chip_fdt(emu, _chip(), 0x87FF_0000)

        assert chip_dtb_calls[0].harts_num == 3


class TestSupplementDevices:
    """芯片树没有块设备节点时补充 virtio-mmio 节点."""

    def test_missing_node_is_added(self):
        devices = BootLoader.supplement_devices(_FakeEmu().config, _chip())
        assert len(devices) == 1
        assert devices[0].compatible == "virtio,mmio"
        assert devices[0].region == dev_tree.DtRegion(
            0x1000_1000, VIRTIO_MMIO_SIZE
        )
        assert devices[0].irq == 1

    def test_declared_node_is_kept(self):
        chip = _chip(dev_tree.DtRegion(0x1000, VIRTIO_MMIO_SIZE))
        assert BootLoader.supplement_devices(_FakeEmu().config, chip) == ()

    def test_disabled_block_device_adds_nothing(self):
        cfg = _FakeEmu().config
        cfg.periph.virtio_blk_base = 0
        assert BootLoader.supplement_devices(cfg, _chip()) == ()

    def test_absent_disk_image_adds_nothing(self):
        cfg = _FakeEmu().config
        cfg.disk_image = None
        assert BootLoader.supplement_devices(cfg, _chip()) == ()


class TestResolveDiskImage:
    def test_without_chip_tree_only_disk_option_applies(self, tmp_path):
        disk = tmp_path / "a.img"
        disk.write_bytes(b"\x00")
        assert ImageLoader.resolve_disk_image(_ns(disk=str(disk)), None) == str(
            disk
        )
        assert ImageLoader.resolve_disk_image(_ns(disk=None), None) is None

    def test_missing_explicit_disk_without_chip_terminates(self, tmp_path):
        missing = tmp_path / "absent.img"
        with pytest.raises(SystemExit) as exc_info:
            ImageLoader.resolve_disk_image(_ns(disk=str(missing)), None)
        assert exc_info.value.code == 1

    def test_chip_tree_without_disk_takes_default_image(
        self, tmp_path, monkeypatch
    ):
        default = tmp_path / "riscv-sd.ext4"
        default.write_bytes(b"\x00")
        monkeypatch.setattr(images, "DEFAULT_DISK_IMAGE", default)
        assert ImageLoader.resolve_disk_image(_ns(disk=None), _chip()) == str(
            default
        )

    def test_disk_path_wins_over_default_image(self, tmp_path, monkeypatch):
        default = tmp_path / "riscv-sd.ext4"
        default.write_bytes(b"\x00")
        monkeypatch.setattr(images, "DEFAULT_DISK_IMAGE", default)
        explicit = tmp_path / "other.img"
        explicit.write_bytes(b"\x00")
        assert ImageLoader.resolve_disk_image(
            _ns(disk=str(explicit)), _chip()
        ) == str(explicit)

    def test_missing_default_image_terminates(self, tmp_path, monkeypatch):
        missing = tmp_path / "absent.ext4"
        monkeypatch.setattr(images, "DEFAULT_DISK_IMAGE", missing)
        with pytest.raises(SystemExit) as exc_info:
            ImageLoader.resolve_disk_image(_ns(disk=None), _chip())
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
        periph = ChipPeripheralConfig.from_chip(chip)
        assert periph.virtio_blk_base == 0
        ChipPeripheralConfig.add_missing_block_device(
            periph, chip, self.PLATFORM
        )
        # 树中没有 CLINT 节点, 模拟的 CLINT 占 [0x1000, 0xd000);
        # 串口占用中断源 1, 块设备取下一段空闲区间与下一个编号.
        assert periph.virtio_blk_base == 0xD000
        assert periph.virtio_blk_irq == 2

    def test_declared_node_is_not_overridden(self):
        chip = dev_tree.parse_chip_dts_text(CHIP_DTS_WITH_BLK)
        periph = ChipPeripheralConfig.from_chip(chip)
        ChipPeripheralConfig.add_missing_block_device(
            periph, chip, self.PLATFORM
        )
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

        periph = ChipPeripheralConfig.from_chip(chip)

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

        periph = ChipPeripheralConfig.from_chip(chip, is_aia=True)

        assert periph.clint_base == 0x2000000
        assert periph.plic_base == 0

    def test_plic_is_placed_in_legacy_mode(self):
        chip = dev_tree.parse_chip_dts_text(_NO_PLIC_TREE)

        periph = ChipPeripheralConfig.from_chip(chip, is_aia=False)

        assert periph.clint_base == 0x2000000
        assert periph.plic_base == 0x1000

    def test_missing_clint_is_placed_in_aia_mode(self):
        chip = dev_tree.parse_chip_dts_text(CHIP_DTS)

        periph = ChipPeripheralConfig.from_chip(chip, is_aia=True)

        assert periph.clint_base == 0x1000
        # 树中已声明 PLIC, 其基址照原样保留.
        assert periph.plic_base == 0xC000000


class TestPeriphIrqFromChip:
    """外设配置中的中断源编号取芯片设备树声明的取值."""

    def test_declared_sources_are_used(self):
        chip = dev_tree.parse_chip_dts_text(CHIP_DTS_WITH_BLK)

        periph = ChipPeripheralConfig.from_chip(chip)

        assert periph.uart_irq == 1
        assert periph.virtio_blk_irq == 5
        # 树中没有看门狗节点时取平台默认值.
        assert periph.watchdog_irq == WATCHDOG_IRQ

    def test_absent_interrupts_keeps_default(self):
        tree = CHIP_DTS.replace("\t\t\tinterrupts = <1>;\n", "")
        chip = dev_tree.parse_chip_dts_text(tree)

        periph = ChipPeripheralConfig.from_chip(chip)

        assert periph.uart_irq == UART_IRQ


def _boot_context(ns: argparse.Namespace) -> BootContext:
    ctx = BootContext(ns=ns)
    ctx.platform = PlatformLoader.resolve_platform(ns, None)
    ctx.periph = PeripheralConfig()
    return ctx


def test_platform_config_uses_declared_reserved_memory() -> None:
    ns = _ns(
        need_reserved_memory=[
            ReservedMemoryRequest(
                "firmware",
                0x8000_0000,
                0x40_0000,
                "firmware",
            )
        ]
    )

    cfg = PlatformLoader.platform_config(_boot_context(ns))

    assert cfg.reserved_memory_ranges == [(0x8000_0000, 0x40_0000)]


def test_platform_config_uses_default_reserved_memory() -> None:
    cfg = PlatformLoader.platform_config(_boot_context(_ns()))

    firmware_base, firmware_size, _name, _purpose = configs_gen.RESERVED_MEM[0]
    assert cfg.reserved_memory_ranges == [(firmware_base, firmware_size)]


def test_platform_config_keeps_default_reserved_memory_inside_ram(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    inside = (RAM_BASE, 0x1000)
    inside_far = (RAM_BASE + configs_gen.RAM_SIZE // 2, 0x1000)
    outside = (
        RAM_BASE + configs_gen.RAM_SIZE,
        0x1000,
    )
    monkeypatch.setattr(
        PlatformConfig,
        "default_reserved_memory_ranges",
        staticmethod(lambda: [inside, inside_far, outside]),
    )

    cfg = PlatformLoader.platform_config(_boot_context(_ns()))

    assert cfg.reserved_memory_ranges == [inside, inside_far]


class TestUartIrqWiring:
    """串口与 PLIC 使用同一个中断源编号, 该编号取芯片设备树声明的取值."""

    def test_declared_source_reaches_plic(self, legacy_plic):
        chip = dev_tree.parse_chip_dts_text(CHIP_DTS_WITH_CLINT)
        cfg = PlatformConfig(harts_num=1, ram_size=0x40000, ram_base=RAM_BASE)
        cfg.periph = ChipPeripheralConfig.from_chip(chip)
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
        params = PlatformLoader.resolve_platform(_ns(), chip)
        assert chip.pmp_entries == 16
        assert params.pmp_entries == max(16, configs_gen.PMP_ENTRIES)

    def test_tree_value_above_config_terminates(self):
        """设备树声明的条目数超过模拟器实现的数目时终止模拟."""
        declared = configs_gen.PMP_ENTRIES + 8
        chip = dev_tree.parse_chip_dts_text(_chip_dts_cpus(1, declared))
        with pytest.raises(SystemExit):
            PlatformLoader.resolve_platform(_ns(), chip)

    def test_absent_tree_value_yields_config(self):
        chip = dev_tree.parse_chip_dts_text(CHIP_DTS)
        params = PlatformLoader.resolve_platform(_ns(), chip)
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
            PlatformLoader.resolve_platform(_ns(), chip)

    def test_identical_pmp_entries_are_accepted(self):
        value = configs_gen.PMP_ENTRIES
        chip = dev_tree.parse_chip_dts_text(_chip_dts_cpus(2, [value, value]))
        assert chip.differing_attrs() == {}
        params = PlatformLoader.resolve_platform(_ns(), chip)
        assert params.pmp_entries == configs_gen.PMP_ENTRIES


class TestHartCount:
    """hart 数取 min(max(1, 请求值), max(1, 设备树 CPU 节点数)).

    客机看到的 CPU 数由交给它的设备树决定, 装配多于该数的 hart 只会停在
    OpenSBI 的 _start_hang.
    """

    def test_tree_caps_requested_harts(self):
        chip = dev_tree.parse_chip_dts_text(_chip_dts_cpus(1))
        params = PlatformLoader.resolve_platform(_ns(harts=3), chip)
        assert params.harts_num == 1

    def test_requested_below_tree_is_kept(self):
        chip = dev_tree.parse_chip_dts_text(_chip_dts_cpus(4))
        params = PlatformLoader.resolve_platform(_ns(harts=3), chip)
        assert params.harts_num == 3

    def test_tree_value_used_when_cli_absent(self):
        chip = dev_tree.parse_chip_dts_text(_chip_dts_cpus(4))
        params = PlatformLoader.resolve_platform(_ns(), chip)
        assert params.harts_num == 4

    def test_tree_without_cpu_nodes_caps_at_one(self):
        chip = dev_tree.parse_chip_dts_text(CHIP_DTS)
        params = PlatformLoader.resolve_platform(_ns(harts=3), chip)
        assert params.harts_num == 1

    def test_absent_chip_tree_uses_requested(self):
        params = PlatformLoader.resolve_platform(_ns(harts=3), None)
        assert params.harts_num == 3

    def test_zero_requested_clamped_to_one(self):
        params = PlatformLoader.resolve_platform(_ns(harts=0), None)
        assert params.harts_num == 1


class TestPlatformIsa:
    """平台 ISA 取芯片设备树的声明, 树中未声明时取 configs_gen.ISA.

    平台 ISA 决定 hart 声明的扩展集合, 进而决定 stimecmp 与 stimecmph 是否存在.
    """

    def test_legacy_isa_string_used(self):
        chip = dev_tree.parse_chip_dts_text(
            _chip_dts_isa('riscv,isa = "rv64imac_zicsr_zifencei";')
        )
        params = PlatformLoader.resolve_platform(_ns(), chip)
        assert params.isa == "rv64imac_zicsr_zifencei"
        assert "sstc" not in isa_ext_list(params.isa)

    def test_extension_list_used(self):
        chip = dev_tree.parse_chip_dts_text(
            _chip_dts_isa('riscv,isa-extensions = "i", "m", "a", "c", "zicsr";')
        )
        params = PlatformLoader.resolve_platform(_ns(), chip)
        assert isa_ext_list(params.isa) == ["i", "m", "a", "c", "zicsr"]

    def test_both_declarations_merged(self):
        chip = dev_tree.parse_chip_dts_text(
            _chip_dts_isa(
                'riscv,isa = "rv64imac";\n'
                'riscv,isa-extensions = "zicsr", "zifencei", "sstc";'
            )
        )
        params = PlatformLoader.resolve_platform(_ns(), chip)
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
        params = PlatformLoader.resolve_platform(_ns(), chip)
        assert params.isa == configs_gen.ISA

    def test_differing_isa_terminates(self):
        chip = dev_tree.parse_chip_dts_text(
            _chip_dts_isa(
                'riscv,isa = "rv64imac";',
                'riscv,isa = "rv64imafdc";',
            )
        )
        assert set(chip.differing_attrs()) == {"riscv,isa"}
        with pytest.raises(SystemExit):
            PlatformLoader.resolve_platform(_ns(), chip)
