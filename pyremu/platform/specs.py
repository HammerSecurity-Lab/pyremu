# SPDX-LICENSE-IDENTIFIER: MIT
"""设备窗口定义: 各单实例外设的窗口大小与芯片设备树来源.

单实例外设由一条 :class:`DeviceSpec` 描述; 多实例设备的挂接点由
:class:`pyremu.platform.types.MmioSlot` 描述. 区间的分配、芯片设备树的取值与
中断源编号的读取都按这些定义进行.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pyremu.basic_types import StrPair
from pyremu.check_configs import (
    AddrSpaceKind,
    DevAddrAttrs,
    DevAddrSpace,
    DevRange,
)
from pyremu.interrupt.consts import CLINT_SIZE
from pyremu.peripheral.consts import VIRTIO_MMIO_SIZE
from pyremu.platform.types import DeviceKind, InterruptMode

if TYPE_CHECKING:
    from pyremu.platform.config import PlatformConfig

# 各设备窗口的字节数. 与设备构造时的 size 保持一致,
# 由 tests/test_utils/test_configs_check.py 对照实际注册的设备校验.
_PAGE_SIZE = 0x1000
_APLIC_RANGE_SIZE = 0x6000


@dataclass(frozen=True, slots=True)
class DeviceSpec:
    """一种外设的配置字段与它在总线上的窗口.

    name 为区间名, 配置中的基址与中断源通过 PeripheralConfig 的按名访问方法
    读写.

    size 为窗口字节数; 取 None 时按设备名向配置查询. align 为区间重新分配时
    的对齐字节数; 取 None 时与窗口字节数相同.

    chip_source 给出芯片设备树中的来源, 形如 ``("periph", 字段名)`` 或
    ``("chip", 字段名)``; 取 None 表示树中没有对应节点. irq_source 为
    ``ChipIrq`` 中的字段名.

    modes 限定该设备参与的中断模式; requires_disk_image 为真时仅在配置了
    块设备镜像后参与区间分配.
    """

    name: str
    size: int | None = _PAGE_SIZE
    align: int | None = _PAGE_SIZE
    chip_source: StrPair | None = None
    irq_source: str | None = None
    modes: frozenset[InterruptMode] | None = None
    requires_disk_image: bool = False

    def __post_init__(self) -> None:
        DeviceKind(self.name)

    def base_of(
        self,
        cfg: PlatformConfig,
    ) -> int:
        """该设备在配置中的基址."""
        return cfg.periph.device_base(self.name)

    def window_size(
        self,
        cfg: PlatformConfig,
    ) -> int:
        """该设备的窗口字节数; size 取 None 时按设备名向配置查询."""
        if self.size is None:
            return cfg.device_window_size(self.name)
        return self.size

    def alignment(
        self,
        cfg: PlatformConfig,
    ) -> int:
        """区间重分配时的对齐字节数; align 取 None 时取窗口大小."""
        if self.align is None:
            return self.window_size(cfg)
        return self.align

    def addr_space(
        self,
        cfg: PlatformConfig,
    ) -> DevAddrSpace | None:
        """该设备的地址空间; 未启用或不属于当前模式时返回 None."""
        if self.modes is not None and cfg.interrupt_mode not in self.modes:
            return None
        if self.requires_disk_image and cfg.disk_image is None:
            return None
        base = self.base_of(cfg)
        if not base:
            return None
        return DevAddrSpace(
            name=self.name,
            kind=AddrSpaceKind.PLATFORM_MMIO,
            base_addr=base,
            size=self.window_size(cfg),
            align=self.alignment(cfg),
            owner=self.name,
            attrs=DevAddrAttrs(),
        )

    def dev_range(
        self,
        cfg: PlatformConfig,
    ) -> DevRange | None:
        """该设备的临时区间视图; 未启用或不属于当前模式时返回 None."""
        space = self.addr_space(cfg)
        return None if space is None else space.to_dev_range()

    @property
    def kind(self) -> DeviceKind:
        """该设备对应的种类标识."""
        return DeviceKind(self.name)

    @classmethod
    def named(cls, name: str) -> DeviceSpec:
        """按区间名取设备定义."""
        if name not in DEVICE_SPEC_MAP:
            raise KeyError(name)
        return DEVICE_SPEC_MAP[name]


# 各外设的区间、芯片设备树来源与中断源字段.
# 中断控制器的区间仅在对应模式下参与分配.
DeviceSpecs = tuple[DeviceSpec, ...]
DEVICE_SPECS: DeviceSpecs = (
    DeviceSpec("uart", chip_source=("periph", "uart"), irq_source="uart"),
    DeviceSpec("spi", chip_source=("periph", "spi")),
    DeviceSpec("i2c", chip_source=("periph", "i2c")),
    DeviceSpec("gpio", chip_source=("periph", "gpio")),
    DeviceSpec("crng", chip_source=("periph", "crng")),
    # 芯片设备树没有关机与复位请求设备的节点.
    DeviceSpec("power"),
    DeviceSpec("clint", CLINT_SIZE, chip_source=("periph", "clint")),
    DeviceSpec(
        "boot_addr",
        None,
        chip_source=("chip", "boot_addr"),
    ),
    DeviceSpec(
        "watchdog",
        None,
        chip_source=("periph", "watchdog"),
        irq_source="watchdog",
    ),
    DeviceSpec(
        "virtio_blk",
        VIRTIO_MMIO_SIZE,
        chip_source=("periph", "virtio_blk"),
        irq_source="virtio_blk",
        requires_disk_image=True,
    ),
    DeviceSpec(
        "plic",
        None,
        chip_source=("periph", "plic"),
        modes=frozenset({InterruptMode.LEGACY}),
    ),
    DeviceSpec(
        "imsic_m",
        None,
        align=None,
        modes=frozenset({InterruptMode.AIA}),
    ),
    DeviceSpec(
        "aplic_s", _APLIC_RANGE_SIZE, modes=frozenset({InterruptMode.AIA})
    ),
    DeviceSpec(
        "aplic_m", _APLIC_RANGE_SIZE, modes=frozenset({InterruptMode.AIA})
    ),
)


DEVICE_SPEC_MAP: dict[str, DeviceSpec] = {
    spec.name: spec for spec in DEVICE_SPECS
}


__all__ = ["DEVICE_SPECS", "DeviceSpec"]
