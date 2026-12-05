# SPDX-LICENSE-IDENTIFIER: MIT
"""设备窗口定义 — 各外设的窗口大小与芯片设备树来源.

每类外设由一条 :class:`DeviceSpec` 描述; 区间的分配、芯片设备树的取值与
中断源编号的读取都按这些定义进行.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pyremu.check_configs import DevRange
from pyremu.interrupt.consts import CLINT_SIZE
from pyremu.interrupt.plic import plic_mem_range
from pyremu.peripheral.consts import VIRTIO_MMIO_SIZE
from pyremu.platform.types import InterruptMode

if TYPE_CHECKING:
    from pyremu.platform.config import PlatformConfig

# 各设备窗口的字节数. 与设备构造时的 size 保持一致,
# 由 tests/test_utils/test_configs_check.py 对照实际注册的设备校验.
_PAGE_SIZE = 0x1000
_APLIC_RANGE_SIZE = 0x6000


def _watchdog_window(
    cfg: PlatformConfig,
) -> int:
    """看门狗窗口字节数: 每个 hart 一段 16 字节的寄存器."""
    return cfg.harts_num * 0x10


def _plic_window(
    cfg: PlatformConfig,
) -> int:
    """PLIC 窗口字节数: 到最后一个 context 末尾再加一页."""
    return plic_mem_range(2 * max(1, cfg.harts_num))


def _imsic_window(
    cfg: PlatformConfig,
) -> int:
    """IMSIC 窗口字节数: M 区与 S 区各按 2 的幂对齐."""
    power = (cfg.harts_num - 1).bit_length() if cfg.harts_num > 1 else 0
    return 2 * (1 << power) * _PAGE_SIZE


@dataclass(frozen=True)
class DeviceSpec:
    """一种外设的配置字段与它在总线上的窗口.

    name 给出区间名: 配置中的基址字段为 ``f"{name}_base"``, 窗口大小字段为
    ``f"{name}_size"``, 中断源字段为 ``f"{name}_irq"``.

    size 为窗口字节数; 取 None 时读配置中的大小字段, 取可调用对象时按配置计算.
    align 为区间重新分配时的对齐字节数, 同样可为可调用对象.

    chip_source 给出芯片设备树中的来源, 形如 ``("periph", 字段名)`` 或
    ``("chip", 字段名)``; 取 None 表示树中没有对应节点. irq_source 为
    ``ChipIrq`` 中的字段名.

    modes 限定该设备参与的中断模式; requires_disk_image 为真时仅在配置了
    块设备镜像后参与区间分配.
    """

    name: str
    size: int | Callable[[PlatformConfig], int] | None = _PAGE_SIZE
    align: int | Callable[[PlatformConfig], int] = _PAGE_SIZE
    chip_source: tuple[str, str] | None = None
    irq_source: str | None = None
    modes: frozenset[InterruptMode] | None = None
    requires_disk_image: bool = False

    def base_of(
        self,
        cfg: PlatformConfig,
    ) -> int:
        """该设备在配置中的基址."""
        return getattr(cfg.periph, f"{self.name}_base")

    def window_size(
        self,
        cfg: PlatformConfig,
    ) -> int:
        """该设备的窗口字节数."""
        if self.size is None:
            return getattr(cfg.periph, f"{self.name}_size")
        return self.size(cfg) if callable(self.size) else self.size

    def alignment(
        self,
        cfg: PlatformConfig,
    ) -> int:
        """区间重分配时的对齐字节数."""
        return self.align(cfg) if callable(self.align) else self.align

    def dev_range(
        self,
        cfg: PlatformConfig,
    ) -> DevRange | None:
        """该设备的地址区间; 未启用或不属于当前模式时返回 None."""
        if self.modes is not None and cfg.interrupt_mode not in self.modes:
            return None
        if self.requires_disk_image and cfg.disk_image is None:
            return None
        base = self.base_of(cfg)
        if not base:
            return None
        return DevRange(
            self.name, base, self.window_size(cfg), align=self.alignment(cfg)
        )


# 各外设的区间、芯片设备树来源与中断源字段.
# 中断控制器的区间仅在对应模式下参与分配.
DEVICE_SPECS: tuple[DeviceSpec, ...] = (
    DeviceSpec("uart", chip_source=("periph", "uart"), irq_source="uart"),
    DeviceSpec("spi", chip_source=("periph", "spi")),
    DeviceSpec("i2c", chip_source=("periph", "i2c")),
    DeviceSpec("gpio", chip_source=("periph", "gpio")),
    DeviceSpec("crng", chip_source=("periph", "crng")),
    # 芯片设备树没有关机与复位请求设备的节点.
    DeviceSpec("power"),
    DeviceSpec("clint", CLINT_SIZE, chip_source=("periph", "clint")),
    DeviceSpec("boot_addr", None, chip_source=("chip", "boot_addr")),
    DeviceSpec(
        "watchdog",
        _watchdog_window,
        chip_source=("periph", "watchdog"),
        irq_source="watchdog",
    ),
    DeviceSpec(
        "virtio_net_s",
        VIRTIO_MMIO_SIZE,
        chip_source=("periph", "virtio_net_s"),
        irq_source="virtio_net_s",
    ),
    DeviceSpec(
        "virtio_net_m",
        VIRTIO_MMIO_SIZE,
        chip_source=("periph", "virtio_net_m"),
        irq_source="virtio_net_m",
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
        _plic_window,
        chip_source=("periph", "plic"),
        modes=frozenset({InterruptMode.LEGACY}),
    ),
    DeviceSpec(
        "imsic_m",
        _imsic_window,
        align=_imsic_window,
        modes=frozenset({InterruptMode.AIA}),
    ),
    DeviceSpec(
        "aplic_s", _APLIC_RANGE_SIZE, modes=frozenset({InterruptMode.AIA})
    ),
    DeviceSpec(
        "aplic_m", _APLIC_RANGE_SIZE, modes=frozenset({InterruptMode.AIA})
    ),
)


def spec_named(
    name: str,
) -> DeviceSpec:
    """按区间名取设备定义."""
    for spec in DEVICE_SPECS:
        if spec.name == name:
            return spec
    raise KeyError(name)
