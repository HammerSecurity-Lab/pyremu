# SPDX-LICENSE-IDENTIFIER: MIT
"""设备树中断控制器节点生成包."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyremu.utils.dev_tree.passes.pyremu.interrupt.aplic import (
    emit_aplic,
)
from pyremu.utils.dev_tree.passes.pyremu.interrupt.clint import (
    emit_clint,
)
from pyremu.utils.dev_tree.passes.pyremu.interrupt.imsic import (
    emit_imsic_nodes,
)
from pyremu.utils.dev_tree.passes.pyremu.interrupt.plic import emit_plic

if TYPE_CHECKING:
    from pyremu.utils.dev_tree.dtb.writer import PhandleAllocator
    from pyremu.utils.dev_tree.passes.pyremu.types import BuildContext


class InterruptNodes:
    """生成中断控制器节点并分配其 phandle."""

    def __init__(
        self,
        ctx: BuildContext,
        cpu_phandles: list[int],
        phandles: PhandleAllocator,
    ) -> None:
        self._ctx = ctx
        self._cpu_phandles = cpu_phandles
        self._imsic_m_phandle: int | None = None
        self._imsic_s_phandle: int | None = None
        self._aplic_phandle: int | None = None
        self._plic_phandle: int | None = None
        self._interrupt_parent: int | None = None
        if ctx.is_aia:
            if ctx.devices.imsic is not None:
                self._imsic_m_phandle = phandles.take()
                self._imsic_s_phandle = phandles.take()
            if ctx.devices.aplic_s is not None:
                self._aplic_phandle = phandles.take()
                self._interrupt_parent = self._aplic_phandle
        elif ctx.devices.plic is not None:
            self._plic_phandle = phandles.take()
            self._interrupt_parent = self._plic_phandle

    @property
    def interrupt_parent_phandle(self) -> int | None:
        return self._interrupt_parent

    def emit(self) -> None:
        """写入 CLINT 与当前模式对应的中断控制器节点."""
        emit_clint(self._ctx, self._cpu_phandles)
        if self._ctx.is_aia:
            emit_imsic_nodes(
                self._ctx,
                self._cpu_phandles,
                self._imsic_m_phandle,
                self._imsic_s_phandle,
            )
            emit_aplic(self._ctx, self._aplic_phandle, self._imsic_s_phandle)
        else:
            emit_plic(self._ctx, self._plic_phandle, self._cpu_phandles)


__all__ = ["InterruptNodes"]
