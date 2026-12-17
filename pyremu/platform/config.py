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
from pyremu.check_configs import check_limits, DevRange, parse_dev_range
from pyremu.platform.chip_config import periph_from_chip
from pyremu.platform.specs import DEVICE_SPECS
from pyremu.platform.types import InterruptMode, PeripheralConfig

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.walk_dts import ChipDt


def default_reserved_memory_ranges() -> list[tuple[int, int]]:
    """平台默认保留的固件映像区与飞地内存池."""
    return [
        (
            configs_gen.FW_RESERVED_MEM_BASE,
            configs_gen.FW_RESERVED_MEM_SIZE,
        ),
        (configs_gen.RESERVED_MEM_BASE, configs_gen.RESERVED_MEM_SIZE),
    ]


@dataclass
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
    reserved_memory_ranges: list[tuple[int, int]] = field(
        default_factory=default_reserved_memory_ranges
    )
    periph: PeripheralConfig = field(default_factory=PeripheralConfig)

    def __post_init__(self) -> None:
        """编译期 AIA 开关: PYREMU_AIA=1 时强制启用 IMSIC+APLIC.

        基址从 configs_gen读取. 仅在 legacy 模式下
        覆盖, 显式指定 AIA 的预设不受影响. 任何构造路径
        均经由此处统一解析, 故 Emulator 无需再对 interrupt_mode 做二次判断.
        """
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
        """检查配置取值与设备区间, 冲突的设备区间就地重新分配.

        构造时调用一次; 调用方在修改 ``periph`` 的基址之后可再次调用, 使
        ``Emulator`` 装配前拿到一致的布局. 重新分配过的基址写回本配置.
        """
        self._check_limits()
        self._check_slot_names()
        self.periph.validate()
        self._apply_dev_ranges()
        self._check_overlap()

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

    def _dev_ranges(self) -> list[DevRange]:
        """按当前配置给出 RAM、引导只读存储器与各设备的地址区间.

        单实例外设的区间名与其基址字段同名去掉 ``_base`` 后缀, 多实例设备取
        槽位名; 重新分配时据此写回. 基址取 0 的设备不参与, 与注册规则一致.
        """
        ranges = [DevRange("ram", self.ram_base, self.ram_size, is_fixed=True)]
        if self.rom_base:
            ranges.append(
                DevRange("rom", self.rom_base, self.rom_size, is_fixed=True)
            )
        for spec in DEVICE_SPECS:
            entry = spec.dev_range(self)
            if entry is not None:
                ranges.append(entry)
        for slot in self.periph.slots:
            if slot.base == 0:
                continue
            ranges.append(
                DevRange(
                    slot.name,
                    slot.base,
                    slot.size,
                    align=slot.align,
                )
            )
        return ranges

    def _apply_dev_ranges(self) -> None:
        """检查设备区间是否冲突; 冲突者重新分配并把新基址写回配置."""
        ranges = self._dev_ranges()
        resolved = parse_dev_range(ranges)
        moved_slots: dict[str, int] = {}
        for wanted, got in zip(ranges, resolved, strict=True):
            if wanted.base_addr == got.base_addr:
                continue
            if any(slot.name == wanted.name for slot in self.periph.slots):
                moved_slots[wanted.name] = got.base_addr
            else:
                setattr(self.periph, f"{wanted.name}_base", got.base_addr)
        if moved_slots:
            self.periph.slots = tuple(
                replace(slot, base=moved_slots[slot.name])
                if slot.name in moved_slots
                else slot
                for slot in self.periph.slots
            )

    def _check_overlap(self) -> None:
        """断言 RAM、引导只读存储器与启动地址寄存器的地址范围两两不重叠.

        外设由 Bus.add_device 在注册时与全部已注册的地址范围一并校验.
        """
        addr_ranges = [("RAM", self.ram_base, self.ram_size)]
        if self.rom_base:
            addr_ranges.append(("引导只读存储器", self.rom_base, self.rom_size))
        if self.periph.boot_addr_base:
            addr_ranges.append(
                (
                    "启动地址寄存器",
                    self.periph.boot_addr_base,
                    self.periph.boot_addr_size,
                )
            )
        for index, (name_a, base_a, size_a) in enumerate(addr_ranges):
            for name_b, base_b, size_b in addr_ranges[index + 1 :]:
                assert base_a + size_a <= base_b or base_a >= base_b + size_b, (
                    f"{name_a} [0x{base_a:x}, 0x{base_a + size_a:x}) 与 "
                    f"{name_b} [0x{base_b:x}, 0x{base_b + size_b:x}) 重叠"
                )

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
            periph=periph_from_chip(chip, is_aia=is_aia),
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
        """从嵌套字典构建模拟器配置.

        ``periph`` 子字典映射到 PeripheralConfig 字段,
        其余键映射到 PlatformConfig 字段.
        """
        periph = PeripheralConfig.from_dict(d.get("periph", {}))

        plat_fields = set(cls.__dataclass_fields__) - {"periph"}
        plat_kw: dict[str, Any] = {
            k: v for k, v in d.items() if k in plat_fields
        }
        # 枚举转换: interrupt_mode 从 string 反序列化
        if "interrupt_mode" in plat_kw and isinstance(
            plat_kw["interrupt_mode"], str
        ):
            plat_kw["interrupt_mode"] = InterruptMode(plat_kw["interrupt_mode"])
        return cls(periph=periph, **plat_kw)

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

    # ---- 预设平台 ----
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
