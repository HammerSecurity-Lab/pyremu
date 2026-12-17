# SPDX-LICENSE-IDENTIFIER: MIT
"""设备树外设节点生成包."""

from pyremu.utils.dev_tree.passes.pyremu.peripheral.group import (
    PeripheralNodes,
)
from pyremu.utils.dev_tree.passes.pyremu.peripheral.uart import UartPort

__all__ = ["PeripheralNodes", "UartPort"]
