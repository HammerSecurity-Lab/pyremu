# SPDX-LICENSE-IDENTIFIER: MIT
"""virtio-mmio 传输层、块设备与网卡."""

from pyremu.peripheral.link import LinkClientBackend
from pyremu.peripheral.virtio.blk import VirtIOBlock
from pyremu.peripheral.virtio.mmio import (
    VirtioMMIO,
    VirtioMMIOConfig,
    VirtqDesc,
    VirtQueue,
)
from pyremu.peripheral.virtio.net import (
    LoopbackBackend,
    NetBackend,
    VirtIONet,
)

__all__ = [
    "VirtIOBlock",
    "VirtioMMIO",
    "VirtioMMIOConfig",
    "VirtQueue",
    "VirtqDesc",
    "VirtIONet",
    "NetBackend",
    "LoopbackBackend",
    "LinkClientBackend",
]
