# SPDX-LICENSE-IDENTIFIER: MIT
"""把 pyfdt 节点树序列化为 DTB blob."""

from __future__ import annotations

from pyfdt.pyfdt import Fdt, FdtNode


def serialize_dtb(root: FdtNode) -> bytes:
    """以 root 为根节点生成 DTB 字节串."""
    fdt = Fdt()
    fdt.add_rootnode(root)
    return fdt.to_dtb()
