# SPDX-LICENSE-IDENTIFIER: MIT
"""装载位置的统一校验: 地址窗口、保留内存与已装入映像的区间."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pyremu.basic_types import AddrRange
from pyremu.preload.binaries import ImageKind
from pyremu.utils.math.algo.intervals import find_overlap

if TYPE_CHECKING:
    from pyremu.emulator import Emulator


@dataclass(frozen=True)
class _Claim:
    """一段已占用区间及其报错描述."""

    occupied: AddrRange
    description: str


@dataclass(frozen=True)
class Placement:
    """一个映像的装载区间与校验策略.

    字段:
        start: 物理起始地址.
        size: 占用字节数.
        label: 映像的中文名, 用于错误信息.
        ignored_kinds: 不参与重叠判定的已装入映像类别.
    """

    start: int
    size: int
    label: str
    ignored_kinds: tuple[ImageKind, ...] = ()

    @property
    def end(self) -> int:
        return self.start + self.size

    @property
    def occupied(self) -> AddrRange:
        return AddrRange(self.start, self.size)

    def check(self, emu: Emulator) -> None:
        """校验该区间可否装载.

        Raises:
            ValueError: 区间越出 RAM 与引导只读存储器, 或与保留内存、
                已装入映像、设备树、initramfs 重叠.
        """
        bus = emu.bus
        if not bus.is_accessible(self.start, self.size):
            raise ValueError(
                f"{self.label}的区间范围"
                f" [0x{self.start:x}, 0x{self.end:x}) 不在 RAM 或引导只读"
                "存储器的范围内"
            )
        self._check_overlaps(emu)

    def _check_overlaps(self, emu: Emulator) -> None:
        claims = self._collect_claims(emu)
        pair = find_overlap(
            [
                (claim.occupied.base_addr, claim.occupied.end)
                for claim in claims
            ],
            focus_idx=0,
        )
        if pair is None:
            return
        _first, second = pair
        other = claims[second].description
        gap = " " if other[:1].isascii() else ""
        raise ValueError(f"{claims[0].description} 与{gap}{other} 重叠")

    def _collect_claims(self, emu: Emulator) -> list[_Claim]:
        claims = [
            _Claim(
                self.occupied,
                f"{self.label}的区间范围 [0x{self.start:x}, 0x{self.end:x})",
            )
        ]
        for base, length in emu.config.reserved_memory_ranges:
            claims.append(
                _Claim(
                    AddrRange(base, length),
                    f"保留内存 [0x{base:x}, 0x{base + length:x})",
                )
            )
        for image in emu.list_images():
            if image.kind in self.ignored_kinds:
                continue
            claims.append(
                _Claim(
                    AddrRange(image.start, image.size),
                    f"已装入的 {image.kind.label} 的区间范围"
                    f" [0x{image.start:x}, 0x{image.end:x})",
                )
            )
        boot = emu.boot_state
        is_dtb_rewrite = (
            boot.dtb_addr is not None
            and self.start == boot.dtb_addr
            and self.size == boot.dtb_size
        )
        if boot.dtb_addr is not None and not is_dtb_rewrite:
            claims.append(
                _Claim(
                    AddrRange(boot.dtb_addr, boot.dtb_size),
                    f"设备树的区间范围 [0x{boot.dtb_addr:x}, "
                    f"0x{boot.dtb_addr + boot.dtb_size:x})",
                )
            )
        if boot.initrd is not None:
            claims.append(
                _Claim(
                    AddrRange(boot.initrd.start, boot.initrd.size),
                    f"initramfs 的区间范围"
                    f" [0x{boot.initrd.start:x}, 0x{boot.initrd.end:x})",
                )
            )
        return claims
