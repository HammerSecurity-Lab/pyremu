# SPDX-LICENSE-IDENTIFIER: MIT
"""芯片设备树的区域、设备与平台配置数据类型."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.basic_types import OptionalInts


@dataclass(frozen=True)
class DtRegion:
    """设备树中一段寄存器的物理区间 [base, base + size)."""

    base: int
    size: int

    @property
    def end(self) -> int:
        """区间的结束地址, 不含该地址本身."""
        return self.base + self.size

    def __str__(self) -> str:
        """区间的基址与大小."""
        return f"0x{self.base:x}+0x{self.size:x}"


DtRegions = tuple[DtRegion, ...]
DtDeviceNodes = tuple["DtDeviceNode", ...]


def region_text(
    region: DtRegion | None,
) -> str:
    """区间的可读形式; 未给出区间时写作“未提供”."""
    return "未提供" if region is None else str(region)


@dataclass(frozen=True)
class DtDeviceRequest:
    """要补充到设备树中的设备: 节点名前缀, compatible 与 reg 的大小.

    节点名为前缀加区间基址, 形如 virtio@2000;
    中断编号在有中断控制器时由树中未占用的取值给出.
    """

    name: str
    compatible: str
    size: int

    def placed(
        self,
        region: DtRegion,
        irq: int,
    ) -> DtDeviceNode:
        """给出该设备在树中的区间与中断源编号."""
        return DtDeviceNode(self.name, self.compatible, region, irq)


@dataclass(frozen=True)
class DtDeviceNode:
    """补充到设备树中的设备节点参数."""

    name: str
    compatible: str
    region: DtRegion
    irq: int


@dataclass(frozen=True)
class DtUnsupportedDevice:
    """树中声明了 reg、但本模拟器未提供模型的设备."""

    path: str
    compatible: str
    region: DtRegion


@dataclass
class ChipPeriph:
    """树中各外设的区间; 树中没有对应节点时取 None."""

    uart: DtRegion | None = None
    extra_uarts: DtRegions = ()
    clint: DtRegion | None = None
    plic: DtRegion | None = None
    spi: DtRegion | None = None
    i2c: DtRegion | None = None
    gpio: DtRegion | None = None
    crng: DtRegion | None = None
    watchdog: DtRegion | None = None
    # virtio 区间按树中顺序认领: 第一段为块设备, 其余为各网卡实例.
    virtio_blk: DtRegion | None = None
    virtio_nets: DtRegions = ()


@dataclass
class ChipIrq:
    """树中各外设的中断源编号; 没有对应节点或节点未声明该属性时取 None.

    编号取该设备节点的 interrupts 属性的第一格: 中断单元数为 1 时只有该格, 为 2
    时其后一格是触发类型.
    """

    uart: int | None = None
    extra_uarts: OptionalInts = ()
    watchdog: int | None = None
    # virtio 节点的编号按树中顺序认领, 与 ChipPeriph 的区间逐一对应.
    virtio_blk: int | None = None
    virtio_nets: OptionalInts = ()
