# SPDX-LICENSE-IDENTIFIER: MIT
"""平台配置: CPU 拓扑、内存布局、外设映射与 ISA 特性."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
import json
from pathlib import Path
import tomllib
from typing import Any, TYPE_CHECKING

import yaml

from pyremu import configs_gen
from pyremu.basic_types import IntPair
from pyremu.check_configs import (
    AddrSpaceKind,
    check_limits,
    DevAddrAttrs,
    DevAddrSpace,
    parse_dev_range,
    validate_addr_spaces,
)
from pyremu.interrupt.plic import plic_mem_range
from pyremu.platform.chip_config import ChipPeripheralConfig
from pyremu.platform.specs import DEVICE_SPECS
from pyremu.platform.types import (
    DeviceExposure,
    DeviceKind,
    InterruptMode,
    MmioSlot,
    PeripheralConfig,
)
from pyremu.utils.cast import cast_int, cast_str

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.walk_dts import ChipDt

ReservedMemoryRange = IntPair
ReservedMemoryRanges = list[ReservedMemoryRange]
DevAddrSpaces = tuple[DevAddrSpace, ...]


@dataclass(slots=True)
class PlatformConfig:
    """模拟平台完整配置.

    字段:
        harts_num: hart 数量.
        ram_size: 物理 RAM 大小 (字节).
        ram_base: 物理 RAM 起始地址.
        rom_base: 引导只读存储器起始地址; 取 0 表示不注册该设备.
        rom_size: 引导只读存储器大小 (字节).
        prog_cnt: 程序计数器: 上电复位入口地址.
        l2_size: L2 缓存大小 (字节).
        isa: RISC-V ISA 字符串，例: 'rv64ima'.
        timebase_freq: mtime 计数器频率 (Hz).
        periph: 外设基址配置.
    """

    harts_num: int = configs_gen.NUM_HARTS
    ram_size: int = configs_gen.RAM_SIZE
    ram_base: int = configs_gen.RAM_BASE
    rom_base: int = configs_gen.ROM_BASE
    rom_size: int = configs_gen.ROM_SIZE
    prog_cnt: int = configs_gen.PROG_CNT
    l2_size: int = configs_gen.L2_SIZE

    isa: str = configs_gen.ISA
    timebase_freq: int = configs_gen.TIMER_FREQ
    pmp_entries: int = configs_gen.PMP_ENTRIES
    interrupt_mode: InterruptMode = InterruptMode.LEGACY
    disk_image: str | None = None

    # DTB /reserved-memory no-map 区域列表.
    # 默认值经 mk/memory-defs.mk 生成 pyremu/configs_gen.py 注入.
    reserved_memory_ranges: ReservedMemoryRanges | None = None
    periph: PeripheralConfig = field(default_factory=PeripheralConfig)

    @staticmethod
    def default_reserved_memory_ranges() -> ReservedMemoryRanges:
        """平台默认保留的固件映像区与飞地内存池."""
        return [
            (base, size)
            for base, size, _name, _purpose in configs_gen.RESERVED_MEM
        ]

    @staticmethod
    def default_firmware_reserved_range() -> ReservedMemoryRange:
        """返回平台默认的固件保留区基址与字节数."""
        for base, size, _name, purpose in configs_gen.RESERVED_MEM:
            if purpose == "firmware":
                return base, size
        raise ValueError("RESERVED_MEM 未声明 firmware 保留区")

    def __post_init__(self) -> None:
        """编译期 AIA 开关: PYREMU_AIA=1 时强制启用 IMSIC+APLIC.

        基址从 configs_gen读取. 仅在 legacy 模式下
        覆盖, 显式指定 AIA 的预设不受影响. 任何构造路径
        均经由此处统一解析, 故 Emulator 无需再对 interrupt_mode 做二次判断.
        """
        if self.reserved_memory_ranges is None:
            self.reserved_memory_ranges = self.default_reserved_memory_ranges()
        if (
            configs_gen.PYREMU_AIA
            and self.interrupt_mode == InterruptMode.LEGACY
        ):
            self.interrupt_mode = InterruptMode.AIA
            self.periph.imsic_m_base = configs_gen.IMSIC_M_BASE
            self.periph.imsic_s_base = configs_gen.IMSIC_S_BASE
            self.periph.aplic_s_base = configs_gen.APLIC_S_BASE
            self.periph.aplic_m_base = configs_gen.APLIC_M_BASE
        assert self.timebase_freq >= 1_000, (
            f"timebase_freq={self.timebase_freq} < 1000 Hz!"
        )
        # 引导只读存储器与 RAM 的范围不允许重叠，同一物理地址只能有一条访问路径.
        if self.rom_base:
            assert self.rom_size > 0, f"rom_size={self.rom_size} 须大于 0"
        self.validate()

    def validate(self) -> None:
        """检查配置取值与设备地址空间, 冲突的地址空间就地重新分配.

        构造时调用一次; 调用方在修改 ``periph`` 的基址之后可再次调用, 使
        ``Emulator`` 装配前拿到一致的布局. 重新分配过的基址写回本配置.
        """
        self._check_limits()
        self._check_slot_names()
        self.periph.validate()
        self._apply_addr_spaces()
        validate_addr_spaces(self.addr_spaces())

    def _check_slot_names(self) -> None:
        """每个 MMIO 槽位的名字唯一, 且不与单实例外设的区间名相同.

        区间重新分配按名字把新基址写回槽位; 重名会让写回落到错误的槽位.
        """
        names = [slot.name for slot in self.periph.slots]
        assert len(names) == len(set(names)), f"MMIO 槽位名重复: {names}"
        clashes = {spec.name for spec in DEVICE_SPECS}.intersection(names)
        assert not clashes, (
            f"MMIO 槽位名与单实例外设的区间名相同: {sorted(clashes)}"
        )

    def _check_limits(self) -> None:
        """检查 RAM 大小、PMP 条目数与 hart 数是否在允许范围内."""
        check_limits(
            ram_size=self.ram_size,
            pmp_entries=self.pmp_entries,
            harts_num=self.harts_num,
        )

    def addr_spaces(self) -> DevAddrSpaces:
        """返回当前配置的完整设备地址空间集合, 按基址升序排列."""
        spaces: list[DevAddrSpace] = [
            DevAddrSpace(
                name="ram",
                kind=AddrSpaceKind.MAIN_MEMORY,
                base_addr=self.ram_base,
                size=self.ram_size,
                owner="platform",
                attrs=DevAddrAttrs(is_cacheable=True),
                is_fixed=True,
            )
        ]
        if self.rom_base:
            spaces.append(
                DevAddrSpace(
                    name="rom",
                    kind=AddrSpaceKind.BOOT_ROM,
                    base_addr=self.rom_base,
                    size=self.rom_size,
                    owner="platform",
                    is_fixed=True,
                )
            )
        for spec in DEVICE_SPECS:
            space = spec.addr_space(self)
            if space is not None:
                spaces.append(space)
        for index, item in enumerate(self.periph.extra_uarts, start=1):
            if not item.base:
                continue
            name = item.name or f"uart{index}"
            spaces.append(
                DevAddrSpace(
                    name=name,
                    kind=AddrSpaceKind.PLATFORM_MMIO,
                    base_addr=item.base,
                    size=0x1000,
                    owner="uart",
                    attrs=DevAddrAttrs(),
                )
            )
        for index, item in enumerate(self.periph.extra_virtio_blks, start=1):
            if not item.base:
                continue
            name = item.name or f"virtio_blk{index}"
            spaces.append(
                DevAddrSpace(
                    name=name,
                    kind=AddrSpaceKind.PLATFORM_MMIO,
                    base_addr=item.base,
                    size=0x200,
                    owner="virtio_blk",
                    attrs=DevAddrAttrs(),
                )
            )
        spaces.extend(
            self._slot_addr_space(slot)
            for slot in self.periph.slots
            if slot.base
        )
        return tuple(
            sorted(spaces, key=lambda space: (space.base_addr, space.name))
        )

    def _slot_addr_space(self, slot: MmioSlot) -> DevAddrSpace:
        kind = (
            AddrSpaceKind.PCIE_ECAM
            if slot.kind is DeviceKind.PCI_HOST_BRIDGE
            else AddrSpaceKind.PLATFORM_MMIO
        )
        attrs = slot.attrs
        is_private = slot.exposure is DeviceExposure.PRIVATE
        if is_private and not attrs.is_firmware_only:
            attrs = replace(attrs, is_firmware_only=True)
        return DevAddrSpace(
            name=slot.name,
            kind=kind,
            base_addr=slot.base,
            size=slot.size,
            align=slot.align,
            owner=slot.kind.value,
            attrs=attrs,
        )

    def _apply_addr_spaces(self) -> None:
        """把冲突的地址空间重新分配, 并把新基址写回配置或槽位."""
        spaces = self.addr_spaces()
        ranges = [space.to_dev_range() for space in spaces]
        resolved = parse_dev_range(ranges)
        slot_names = {slot.name for slot in self.periph.slots}
        moved_slots: dict[str, int] = {}
        for space, got in zip(spaces, resolved, strict=True):
            if space.base_addr == got.base_addr:
                continue
            if space.kind in (
                AddrSpaceKind.MAIN_MEMORY,
                AddrSpaceKind.BOOT_ROM,
            ):
                continue
            if space.name in slot_names:
                moved_slots[space.name] = got.base_addr
            else:
                self.periph.set_device_base(space.name, got.base_addr)
        if moved_slots:
            self.periph.slots = tuple(
                replace(slot, base=moved_slots[slot.name])
                if slot.name in moved_slots
                else slot
                for slot in self.periph.slots
            )

    def device_window_size(self, name: str) -> int:
        """返回随平台参数变化的设备窗口字节数."""
        if name == "watchdog":
            return self.harts_num * 0x10
        if name == "plic":
            return plic_mem_range(2 * max(1, self.harts_num))
        if name == "imsic_m":
            power = (
                (self.harts_num - 1).bit_length() if self.harts_num > 1 else 0
            )
            bits = (
                self.periph.imsic_geilen.bit_length()
                if self.periph.imsic_geilen
                else 0
            )
            return (1 + (1 << bits)) * (1 << power) * 0x1000
        if name == "boot_addr":
            return self.periph.boot_addr_size
        raise KeyError(name)

    @classmethod
    def from_chip(
        cls,
        chip: ChipDt,
        is_aia: bool | None = None,
    ) -> PlatformConfig:
        """按芯片设备树构造平台配置.

        主存与引导只读存储器取树中声明或默认区间; 外设区间与中断源编号取自
        该树, 缺失的中断控制器由 :func:`periph_from_chip` 在空闲区间放置;
        其余取值树中没有声明时取 mk/ 生成的默认值.
        """
        return cls(
            harts_num=max(1, chip.harts_num),
            ram_base=chip.ram.base,
            ram_size=chip.ram.size,
            rom_base=chip.rom.base,
            rom_size=chip.rom.size,
            pmp_entries=chip.pmp_entries or configs_gen.PMP_ENTRIES,
            timebase_freq=chip.timebase_freq or configs_gen.TIMER_FREQ,
            isa=chip.isa or configs_gen.ISA,
            periph=ChipPeripheralConfig.from_chip(chip, is_aia=is_aia),
        )

    def to_dict(self) -> dict[str, Any]:
        """把完整配置转换为可序列化的嵌套字典."""
        return {
            "harts_num": self.harts_num,
            "ram_size": self.ram_size,
            "ram_base": self.ram_base,
            "rom_base": self.rom_base,
            "rom_size": self.rom_size,
            "prog_cnt": self.prog_cnt,
            "l2_size": self.l2_size,
            "isa": self.isa,
            "timebase_freq": self.timebase_freq,
            "pmp_entries": self.pmp_entries,
            "interrupt_mode": self.interrupt_mode.value,
            "disk_image": self.disk_image,
            "reserved_memory_ranges": [
                [base, size] for base, size in self.reserved_memory_ranges
            ],
            "periph": self.periph.to_dict(),
        }

    @classmethod
    def from_dict(
        cls,
        d: dict[str, Any],
    ) -> PlatformConfig:
        """从嵌套字典构建模拟器配置."""
        if not isinstance(d, dict):
            raise ValueError("平台配置须为映射")
        periph = PeripheralConfig.from_dict(d.get("periph", {}))
        raw_mode = d.get("interrupt_mode", InterruptMode.LEGACY.value)
        interrupt_mode = (
            raw_mode
            if isinstance(raw_mode, InterruptMode)
            else InterruptMode(cast_str(raw_mode))
        )
        raw_ranges = d.get(
            "reserved_memory_ranges",
            cls.default_reserved_memory_ranges(),
        )
        if not isinstance(raw_ranges, (list, tuple)):
            raise ValueError("reserved_memory_ranges 须为序列")
        reserved_ranges: ReservedMemoryRanges = []
        for entry in raw_ranges:
            if not isinstance(entry, (list, tuple)) or len(entry) != 2:
                raise ValueError("reserved_memory_ranges 的每项须为二元组")
            reserved_ranges.append((cast_int(entry[0]), cast_int(entry[1])))
        raw_disk = d.get("disk_image")
        disk_image = None if raw_disk is None else cast_str(raw_disk)
        return cls(
            harts_num=cast_int(d.get("harts_num", configs_gen.NUM_HARTS)),
            ram_size=cast_int(d.get("ram_size", configs_gen.RAM_SIZE)),
            ram_base=cast_int(d.get("ram_base", configs_gen.RAM_BASE)),
            rom_base=cast_int(d.get("rom_base", configs_gen.ROM_BASE)),
            rom_size=cast_int(d.get("rom_size", configs_gen.ROM_SIZE)),
            prog_cnt=cast_int(d.get("prog_cnt", configs_gen.PROG_CNT)),
            l2_size=cast_int(d.get("l2_size", configs_gen.L2_SIZE)),
            isa=cast_str(d.get("isa", configs_gen.ISA)),
            timebase_freq=cast_int(
                d.get("timebase_freq", configs_gen.TIMER_FREQ)
            ),
            pmp_entries=cast_int(d.get("pmp_entries", configs_gen.PMP_ENTRIES)),
            interrupt_mode=interrupt_mode,
            disk_image=disk_image,
            reserved_memory_ranges=reserved_ranges,
            periph=periph,
        )

    @classmethod
    def with_overrides(
        cls,
        overrides: dict[str, Any],
        periph: PeripheralConfig | None = None,
    ) -> PlatformConfig:
        """构造带字段覆盖的平台配置, 供 Emulator 的简化构造入口使用."""
        raw_mode = overrides.get("interrupt_mode", InterruptMode.LEGACY)
        interrupt_mode = (
            raw_mode
            if isinstance(raw_mode, InterruptMode)
            else InterruptMode(cast_str(raw_mode))
        )
        raw_ranges = overrides.get("reserved_memory_ranges")
        if raw_ranges is None:
            reserved_ranges = cls.default_reserved_memory_ranges()
        elif isinstance(raw_ranges, (list, tuple)):
            reserved_ranges = []
            for entry in raw_ranges:
                if not isinstance(entry, (list, tuple)) or len(entry) != 2:
                    raise ValueError("reserved_memory_ranges 的每项须为二元组")
                reserved_ranges.append((cast_int(entry[0]), cast_int(entry[1])))
        else:
            raise ValueError("reserved_memory_ranges 须为序列")
        raw_disk = overrides.get("disk_image")
        disk_image = None if raw_disk is None else cast_str(raw_disk)
        return cls(
            harts_num=cast_int(
                overrides.get("harts_num", configs_gen.NUM_HARTS)
            ),
            ram_size=cast_int(overrides.get("ram_size", configs_gen.RAM_SIZE)),
            ram_base=cast_int(overrides.get("ram_base", configs_gen.RAM_BASE)),
            rom_base=cast_int(overrides.get("rom_base", configs_gen.ROM_BASE)),
            rom_size=cast_int(overrides.get("rom_size", configs_gen.ROM_SIZE)),
            prog_cnt=cast_int(overrides.get("prog_cnt", configs_gen.PROG_CNT)),
            l2_size=cast_int(overrides.get("l2_size", configs_gen.L2_SIZE)),
            isa=cast_str(overrides.get("isa", configs_gen.ISA)),
            timebase_freq=cast_int(
                overrides.get("timebase_freq", configs_gen.TIMER_FREQ)
            ),
            pmp_entries=cast_int(
                overrides.get("pmp_entries", configs_gen.PMP_ENTRIES)
            ),
            interrupt_mode=interrupt_mode,
            disk_image=disk_image,
            reserved_memory_ranges=reserved_ranges,
            periph=periph if periph is not None else PeripheralConfig(),
        )

    @classmethod
    def from_json(
        cls,
        path: str | Path,
    ) -> PlatformConfig:
        """从 JSON 文件加载配置."""
        with open(path, "r") as fh:
            return cls.from_dict(json.load(fh))

    @classmethod
    def from_toml(
        cls,
        path: str | Path,
    ) -> PlatformConfig:
        """从 TOML 文件加载配置."""
        with open(path, "rb") as fh:
            return cls.from_dict(tomllib.load(fh))

    @classmethod
    def from_yaml(
        cls,
        path: str | Path,
    ) -> PlatformConfig:
        """从 YAML 文件加载配置."""
        with open(path, "r") as fh:
            return cls.from_dict(yaml.safe_load(fh))

    @classmethod
    def sifive_u54(cls) -> PlatformConfig:
        """SiFive Freedom U54 风格布局.

        DRAM @ 0x8000_0000, CLINT @ 0x0200_0000,
        外设在 0x1000_0000 区域. 不声明保留内存区间: mk/ 生成的固件区与
        飞地池属于本项目平台.
        """
        return cls(
            harts_num=4,
            reserved_memory_ranges=[],
            periph=PeripheralConfig(
                uart_base=0x1000_0000,
                spi_base=0x1001_0000,
                i2c_base=0x1002_0000,
                gpio_base=0x1006_0000,
                clint_base=0x0200_0000,
            ),
        )

    @classmethod
    def basic_machine(cls) -> PlatformConfig:
        return cls()

    @classmethod
    def minimal(cls) -> PlatformConfig:
        """最小化单核平台: 仅 CLINT + UART.

        主存与复位入口取 configs_gen 的默认值, CLINT 位于 0x0200_0000.
        不声明保留内存区间: mk/ 生成的固件区与飞地池属于本项目平台.
        """
        return cls(
            harts_num=1,
            reserved_memory_ranges=[],
            periph=PeripheralConfig(
                uart_base=0x1000_0000,
                spi_base=0,
                i2c_base=0,
                gpio_base=0,
                clint_base=0x0200_0000,
                crng_base=0,
                power_base=0,
            ),
        )

    @classmethod
    def basic_aia_machine(cls) -> PlatformConfig:
        cfg = cls.basic_machine()
        cfg.interrupt_mode = InterruptMode.AIA
        return cfg


__all__ = ["PlatformConfig"]
