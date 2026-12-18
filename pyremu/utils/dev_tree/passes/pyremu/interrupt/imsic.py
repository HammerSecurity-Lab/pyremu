# SPDX-LICENSE-IDENTIFIER: MIT
"""IMSIC 节点."""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext

_IMSIC_IRQ_M = 11  # MEIP
_IMSIC_IRQ_S = 9  # SEIP
_PAGE_STRIDE = 0x1000


@dataclass(frozen=True, slots=True)
class ImsicNodeSpec:
    """单个 IMSIC 节点的中断号、基址、区域大小与客户中断号位数."""

    cpu_intc_irq: int
    base_addr: int
    size: int
    guest_index_bits: int = 0


def _emit_file(
    ctx: BuildContext,
    phandle: int | None,
    cpu_phandles: list[int],
    spec: ImsicNodeSpec,
) -> None:
    writer = ctx.writer
    writer.begin_node(f"imsic@{spec.base_addr:x}")
    writer.property_u32("phandle", phandle)
    writer.property_string("compatible", "riscv,imsics")
    writer.property_u32("#interrupt-cells", 0)
    writer.property_u32("#msi-cells", 0)
    writer.property("interrupt-controller", b"")
    writer.property("msi-controller", b"")
    writer.property_u32("riscv,num-ids", 255)
    writer.property_u32("riscv,guest-index-bits", spec.guest_index_bits)
    writer.property_reg(spec.base_addr, spec.size)
    ie: list[int] = []
    for cpu_phandle in cpu_phandles:
        ie.extend([cpu_phandle, spec.cpu_intc_irq])
    writer.property(
        "interrupts-extended",
        struct.pack(">" + "I" * len(ie), *ie),
    )
    writer.end_node()


def emit_imsic_nodes(
    ctx: BuildContext,
    cpu_phandles: list[int],
    m_phandle: int | None,
    s_phandle: int | None,
) -> None:
    """生成 M 与 S 两个 IMSIC 节点."""
    if ctx.devices.imsic is None:
        return
    page_stride = _PAGE_STRIDE
    m_base = ctx.cfg.periph.imsic_m_base
    if ctx.cfg.harts_num > 1:
        hart_index_bits = (ctx.cfg.harts_num - 1).bit_length()
    else:
        hart_index_bits = 0
    padded_count = 1 << hart_index_bits
    m_size = padded_count * page_stride
    guest_bits = ctx.devices.imsic.guest_index_bits
    s_size = padded_count * (1 << guest_bits) * page_stride
    _emit_file(
        ctx,
        m_phandle,
        cpu_phandles,
        ImsicNodeSpec(_IMSIC_IRQ_M, m_base, m_size),
    )
    _emit_file(
        ctx,
        s_phandle,
        cpu_phandles,
        ImsicNodeSpec(
            _IMSIC_IRQ_S,
            m_base + padded_count * page_stride,
            s_size,
            guest_bits,
        ),
    )
