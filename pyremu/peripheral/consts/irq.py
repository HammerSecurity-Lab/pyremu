# SPDX-LICENSE-IDENTIFIER: MIT
"""平台设备的中断源编号."""

from collections.abc import Callable
from enum import auto, IntEnum

IrqSinkRoute = tuple[int, Callable[[int, bool], None]]
IrqRoute = tuple[object | None, int]


class IrqSource(IntEnum):
    """平台设备的中断源编号.

    已分配的取值与设备树、固件配置共同构成平台 ABI, 保持不变. 新增成员写在
    ``UART`` 之后, 经 ``auto()`` 取前一个成员的下一个取值.
    """

    VIRTIO_BLK = 1
    WATCHDOG = 4
    UART = 10
    SERIAL_PORT = auto()
    SPI = auto()
    RADIO = auto()
