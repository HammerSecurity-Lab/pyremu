#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""对 mk/ 传递给 pyremu 的配置常量做合法性检查与设备区间分配.

检查不依赖平台对象, 只接收数值参数与设备区间列表, 便于单独测试:

- 运行环境的内存上界: 取物理内存与 ``RLIMIT_AS`` 中较小者, 物理 RAM 不得超过它;
- PMP 条目数: 规范允许至多 64 条;
- 设备区间: RAM、引导只读存储器与各设备的地址区间两两不重叠. 发生重叠时按区间的
  请求基址升序重新分配, 找不到可容纳的地址则以 ``SystemExit`` 报错退出.
"""

from collections.abc import Sequence
from contextlib import suppress
from dataclasses import dataclass, field, replace
from enum import Enum
import os
import resource
import sys

from pyremu.basic_types import AddrRange
from pyremu.utils.cast import cast_bool, cast_int

# PMP 条目数的硬件上界.
MAX_PMP_ENTRIES = 64

# 地址区间的默认对齐字节数.
DEFAULT_ALIGN = 0x1000

# 重新分配可用的地址上界, 超过视为没有可用的分配方案.
RANGE_LIMIT = 1 << 40


class AddrSpaceKind(Enum):
    """设备地址空间的种类."""

    MAIN_MEMORY = "main_memory"
    BOOT_ROM = "boot_rom"
    PLATFORM_MMIO = "platform_mmio"
    PCIE_ECAM = "pcie_ecam"
    PCIE_BAR = "pcie_bar"
    MSIX_TABLE = "msix_table"
    MSIX_PBA = "msix_pba"
    IOMMU_REGS = "iommu_regs"


@dataclass(frozen=True, slots=True)
class DevAddrAttrs:
    """设备地址空间的访问属性与 IOMMU 设备号."""

    is_prefetchable: bool = False
    is_cacheable: bool = False
    is_firmware_only: bool = False
    device_id: int | None = None
    is_pmp_coverable: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "is_prefetchable": self.is_prefetchable,
            "is_cacheable": self.is_cacheable,
            "is_firmware_only": self.is_firmware_only,
            "device_id": self.device_id,
            "is_pmp_coverable": self.is_pmp_coverable,
        }

    @classmethod
    def from_dict(cls, raw: object) -> DevAddrAttrs:
        """从配置字典构造地址空间属性."""
        if not isinstance(raw, dict):
            raise ValueError("地址空间属性须为映射")
        raw_device = raw.get("device_id")
        device_id = None if raw_device is None else cast_int(raw_device)
        return cls(
            is_prefetchable=cast_bool(raw.get("is_prefetchable", False)),
            is_cacheable=cast_bool(raw.get("is_cacheable", False)),
            is_firmware_only=cast_bool(raw.get("is_firmware_only", False)),
            device_id=device_id,
            is_pmp_coverable=cast_bool(raw.get("is_pmp_coverable", False)),
        )


@dataclass(frozen=True, slots=True)
class DevAddrSpace:
    """一个连续的设备地址空间.

    name 为地址空间名, kind 为种类, base_addr/size/align 给出区间与对齐,
    owner 为属主设备名; attrs 给出访问属性与可选的 IOMMU 设备号.
    """

    name: str
    kind: AddrSpaceKind
    base_addr: int
    size: int
    align: int = DEFAULT_ALIGN
    owner: str = ""
    attrs: DevAddrAttrs = field(default_factory=DevAddrAttrs)
    is_fixed: bool = False

    @property
    def base(self) -> int:
        return self.base_addr

    @property
    def end(self) -> int:
        return self.base_addr + self.size

    @property
    def range(self) -> AddrRange:
        return AddrRange(self.base_addr, self.size)

    def contains(self, addr: int) -> bool:
        return self.base_addr <= addr < self.end

    def overlaps(self, other: DevAddrSpace) -> bool:
        return self.base_addr < other.end and other.base_addr < self.end

    def validate(self) -> None:
        """校验本地址空间的属性、对齐与 PCIe 布局规则."""
        if not self.name:
            raise ValueError("地址空间须给出 name")
        if self.size <= 0:
            raise ValueError(f"{self.name} 的字节数须为正数: {self.size}")
        if self.align <= 0:
            raise ValueError(f"{self.name} 的对齐字节数须为正数: {self.align}")
        if self.base_addr < 0 or self.base_addr % self.align:
            raise ValueError(
                f"{self.name} 的基址 0x{self.base_addr:x} 未按 "
                f"{self.align} 字节对齐"
            )
        if self.attrs.is_pmp_coverable:
            size = self.size
            if size & (size - 1) or self.base_addr % size:
                raise ValueError(
                    f"{self.name} 须为 2 的幂并按同尺寸对齐: "
                    f"base=0x{self.base_addr:x}, size=0x{size:x}"
                )
        if self.kind is AddrSpaceKind.PCIE_BAR:
            if self.size & (self.size - 1):
                raise ValueError(
                    f"{self.name} 的 PCIe BAR 尺寸须为 2 的幂: {self.size}"
                )
            if self.base_addr % self.size:
                raise ValueError(
                    f"{self.name} 的 PCIe BAR 基址须按尺寸对齐: "
                    f"base=0x{self.base_addr:x}, size=0x{self.size:x}"
                )
        if self.kind is AddrSpaceKind.MSIX_TABLE and (
            self.size % 16 or self.align % 8
        ):
            raise ValueError(
                f"{self.name} 的 MSI-X 表须按 16 字节表项与 8 字节偏移对齐"
            )
        if self.kind is AddrSpaceKind.MSIX_PBA and (
            self.size % 8 or self.align % 8
        ):
            raise ValueError(f"{self.name} 的 MSI-X 挂起位数组须按 8 字节对齐")

    def _contains_msix_space(self, child: DevAddrSpace) -> bool:
        if self.kind is not AddrSpaceKind.PCIE_BAR:
            return False
        if child.kind not in (
            AddrSpaceKind.MSIX_TABLE,
            AddrSpaceKind.MSIX_PBA,
        ):
            return False
        if self.owner != child.owner:
            return False
        return self.base_addr <= child.base_addr and child.end <= self.end

    def allows_overlap(self, other: DevAddrSpace) -> bool:
        """MSI-X 表与挂起位数组允许包含在属主相同的 PCIe BAR 内."""
        return self._contains_msix_space(other) or other._contains_msix_space(
            self
        )

    def to_dev_range(self) -> DevRange:
        """转换为重新分配阶段使用的临时区间视图."""
        return DevRange(
            self.name,
            self.base_addr,
            self.size,
            align=self.align,
            is_fixed=self.is_fixed,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "kind": self.kind.value,
            "base": self.base_addr,
            "size": self.size,
            "align": self.align,
            "owner": self.owner,
            "attrs": self.attrs.to_dict(),
            "is_fixed": self.is_fixed,
        }


def validate_addr_spaces(spaces: Sequence[DevAddrSpace]) -> None:
    """校验一组设备地址空间的属性、对齐与互不重叠."""
    names: set[str] = set()
    for space in spaces:
        if space.name in names:
            raise ValueError(f"地址空间名重复: {space.name}")
        names.add(space.name)
        space.validate()
    ordered = sorted(spaces, key=lambda space: space.base_addr)
    for previous, current in zip(ordered, ordered[1:]):
        if previous.overlaps(current) and not previous.allows_overlap(current):
            raise ValueError(
                f"地址空间 {previous.name} "
                f"[0x{previous.base_addr:x}, 0x{previous.end:x}) 与 "
                f"{current.name} [0x{current.base_addr:x}, 0x{current.end:x}) "
                "重叠"
            )


@dataclass(init=False)
class DevRange(AddrRange):
    """一段物理地址区间.

    字段:
        name: 区间名称, 用于报错与重分配提示.
        base_addr: 请求的起始地址; 取 0 表示该区间未启用.
        size: 字节数.
        align: 起始地址的对齐字节数.
        is_fixed: 真表示该区间不参与重新分配.
    """

    name: str
    align: int = DEFAULT_ALIGN
    is_fixed: bool = False

    def __init__(
        self,
        name: str,
        base_addr: int,
        size: int,
        align: int = DEFAULT_ALIGN,
        is_fixed: bool = False,
    ) -> None:
        super().__init__(base_addr, size)
        self.name = name
        self.align = align
        self.is_fixed = is_fixed

    def find_free_base(self, placed: Sequence[DevRange]) -> int:
        """为一处冲突的区间寻找可容纳的起始地址.

        从请求的基址向上按对齐推进, 每次越过一个冲突区间的末尾; 超过
        RANGE_LIMIT 时抛出 SystemExit.
        """
        base = super().find_free_base(self.align, placed, RANGE_LIMIT)
        if base is not None:
            return base
        raise SystemExit(
            f"{self.name} 没有可用的地址空间: 请求 "
            f"[0x{self.base_addr:x}, 0x{self.end:x}), "
            f"上界 0x{RANGE_LIMIT:x}"
        )


def host_memory_limit() -> int | None:
    """运行环境可提供的内存上界, 取物理内存与 RLIMIT_AS 中较小者.

    两者都取不到时返回 None, 调用方据此跳过该项检查.
    """
    limits: list[int] = []
    with suppress(OSError, ValueError):
        pages = os.sysconf("SC_PHYS_PAGES")
        page_size = os.sysconf("SC_PAGE_SIZE")
        if pages > 0 and page_size > 0:
            limits.append(pages * page_size)
    with suppress(OSError, ValueError):
        soft, _hard = resource.getrlimit(resource.RLIMIT_AS)
        if soft != resource.RLIM_INFINITY and soft > 0:
            limits.append(soft)
    return min(limits) if limits else None


def check_limits(
    ram_size: int,
    pmp_entries: int,
    harts_num: int,
    memory_limit: int | None = None,
) -> None:
    """检查与地址布局无关的配置取值.

    *memory_limit* 给出可用的内存上界; 省略时按 :func:`host_memory_limit` 取.
    任一项不合法时抛出 ``SystemExit``, 消息指出不合法项与允许范围.
    """
    if harts_num < 1:
        raise SystemExit(f"NUM_HARTS={harts_num} 须大于等于 1")
    if not 0 <= pmp_entries <= MAX_PMP_ENTRIES:
        raise SystemExit(
            f"PMP_ENTRIES={pmp_entries} 超出允许范围 0..{MAX_PMP_ENTRIES}"
        )
    limit = host_memory_limit() if memory_limit is None else memory_limit
    if limit is not None and ram_size > limit:
        raise SystemExit(
            f"RAM_SIZE=0x{ram_size:x} 超出当前运行环境可用的内存 "
            f"0x{limit:x}; 请检查 mk/ 下的内存配置或提高宿主限额"
        )


def check_reserved_ranges(
    ram_base: int,
    ram_size: int,
    ranges: Sequence[tuple[int, int]],
) -> None:
    """保留内存区间须落在主存之内.

    保留区间经设备树交给受调试程序; 落在主存之外时, 固件按该区间访问内存会
    触发存储访问故障. 不一致时抛出 ``SystemExit``, 消息指出越界区间与主存范围.
    """
    ram = AddrRange(ram_base, ram_size)
    regions = [
        AddrRange(base_addr, size) for base_addr, size in ranges if size != 0
    ]
    region = ram.find_outside(regions)
    if region is None:
        return
    raise SystemExit(
        f"保留内存区间 [0x{region.base_addr:x}, 0x{region.end:x}) "
        f"超出主存 [0x{ram.base_addr:x}, 0x{ram.end:x}); "
        "请增大 RAM 或调整 RESERVED_MEM_*"
    )


def parse_dev_range(ranges: Sequence[DevRange]) -> list[DevRange]:
    """按请求基址升序放置各区间, 冲突者重新分配并打印提示.

    固定区间先放置, 其余按请求基址升序放置; 与已放置区间重叠的区间从请求基址
    向上寻找第一个可容纳的对齐空位. 找不到时由 DevRange.find_free_base 报错退出.
    返回与入参同序的区间列表, 重新分配过的区间基址已更新.
    """
    result = list(ranges)
    placed: list[DevRange] = []
    order = sorted(
        range(len(result)),
        key=lambda i: (not result[i].is_fixed, result[i].base_addr),
    )
    for index in order:
        dev_range = result[index]
        is_disabled = dev_range.base_addr == 0 and not dev_range.is_fixed
        if is_disabled or dev_range.size == 0:
            continue
        base = dev_range.find_free_base(placed)
        if base != dev_range.base_addr:
            print(
                f"警告: {dev_range.name} 的基址 0x{dev_range.base_addr:x} "
                f"与其他区间冲突, 重新分配到 0x{base:x}",
                file=sys.stderr,
            )
            dev_range = replace(dev_range, base_addr=base)
            result[index] = dev_range
        placed.append(dev_range)
    return result
