# SPDX-LICENSE-IDENTIFIER: MIT
"""DTB 输出层: 设备树写入、节点操作与序列化."""

from pyremu.utils.dev_tree.dtb.serialize import serialize_dtb
from pyremu.utils.dev_tree.dtb.writer import DtbWriter, PhandleAllocator

__all__ = ["DtbWriter", "PhandleAllocator", "serialize_dtb"]
