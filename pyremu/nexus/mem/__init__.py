# SPDX-LICENSE-IDENTIFIER: MIT
"""内存访问: 主存直读直写、页表操作与物理内存保护.

- access: 主存窗口、直读直写与内存分组的编组
- mmu: Sv39 页表项拆解、合成与 TLB 刷新计数
- pmp: PMP 访问检查与条目缓冲区
"""

from __future__ import annotations

from pyremu.nexus.mem.access import (
    addr_or_zero,
    build_mem_ffi,
    bus_read_ram,
    bus_write_ram,
    MemParts,
    MemRunConfig,
    RamView,
    read_ram,
    RomInfo,
    write_ram,
)
from pyremu.nexus.mem.mmu import (
    pte_assemble_pa,
    pte_parse,
    sv39_decompose_va,
    sv39_page_size,
    TlbFlushCounter,
)
from pyremu.nexus.mem.pmp import (
    build_pmp_ffi,
    check,
    PmpInfo,
)

__all__ = [
    "addr_or_zero",
    "build_mem_ffi",
    "build_pmp_ffi",
    "bus_read_ram",
    "bus_write_ram",
    "check",
    "MemParts",
    "MemRunConfig",
    "PmpInfo",
    "pte_assemble_pa",
    "pte_parse",
    "RamView",
    "read_ram",
    "RomInfo",
    "sv39_decompose_va",
    "sv39_page_size",
    "TlbFlushCounter",
    "write_ram",
]
