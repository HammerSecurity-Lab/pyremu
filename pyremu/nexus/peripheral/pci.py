# SPDX-LICENSE-IDENTIFIER: MIT
"""PCIe ECAM 主机桥的加速执行上下文与编组."""

from __future__ import annotations

import ctypes
from typing import Any, Protocol

from pyremu.basic_types import IntPair, IntValues
from pyremu.lib import defs_gen

PciBdfViews = tuple["PciBdfView", ...]

# 引擎侧的设备类别, 与 Rust 的 FFI_DEV_KIND_* 一致.
FFI_DEV_KIND_PCI_ECAM = 7


class PciBdfView(Protocol):
    """主机桥功能请求号视图."""

    requester_id: int


class PciFunctionView(Protocol):
    """ECAM 加速所需的单个功能配置空间视图."""

    native_config_address: int
    bar_writable_masks: IntValues
    msix_control_offset: int


class PciHostBridgeView(Protocol):
    """ECAM 加速所需的主机桥视图."""

    base_addr: int
    size: int
    window_size: int
    bus_start: int
    bus_end: int

    def attached_bdfs(self) -> PciBdfViews: ...

    def function_at(self, bdf: PciBdfView) -> PciFunctionView | None: ...


class PciEcamInfo:
    """PCIe ECAM 主机桥的共享配置空间与引擎上下文.

    各功能的 256 字节配置头由 Python 侧的对象持有, 引擎与 Python 读写同一份
    字节缓冲区; 本对象只持有指向这些缓冲区的元数据数组, 并随功能挂接变化
    重建数组.
    """

    kind = FFI_DEV_KIND_PCI_ECAM

    def __init__(self, bridge: PciHostBridgeView) -> None:
        self._bridge = bridge
        self._bdfs: PciBdfViews = ()
        self._function_array: Any = None
        ctx = defs_gen.FfiPciEcamCtx()
        ctx.base = bridge.base_addr
        ctx.size = bridge.size
        ctx.window_size = bridge.window_size
        ctx.bus_start = bridge.bus_start
        ctx.bus_end = bridge.bus_end
        self.ctx = ctx
        self._sync_functions()

    @property
    def base(self) -> int:
        return int(self.ctx.base)

    def _sync_functions(self) -> None:
        """按当前挂接的功能重建元数据数组; 无变化时不重建."""
        bdfs = self._bridge.attached_bdfs()
        if bdfs == self._bdfs:
            return
        self._bdfs = bdfs
        if not bdfs:
            self._function_array = None
            self.ctx.functions = 0
            self.ctx.num_functions = 0
            return
        array = (defs_gen.FfiPciFunctionCtx * len(bdfs))()
        for index, bdf in enumerate(bdfs):
            function = self._bridge.function_at(bdf)
            if function is None:
                continue
            entry = array[index]
            entry.bdf = bdf.requester_id
            entry.config = function.native_config_address
            for reg_index, mask in enumerate(function.bar_writable_masks):
                entry.bar_writable[reg_index] = mask
            entry.msix_control_offset = function.msix_control_offset
        self._function_array = array
        self.ctx.functions = ctypes.addressof(array)
        self.ctx.num_functions = len(bdfs)

    def build_ffi(self, plic_ctx: int) -> IntPair | None:
        """登记到设备表时返回上下文地址与 MMIO 基址."""
        del plic_ctx
        if self.ctx.base == 0:
            return None
        self._sync_functions()
        return ctypes.addressof(self.ctx), int(self.ctx.base)

    def after_run(self) -> None:
        """配置空间与 Python 侧共享字节缓冲区, 无需额外同步."""
        return

    def has_pending_event(self) -> bool:
        return False

    def stop(self) -> None:
        return


__all__ = ["FFI_DEV_KIND_PCI_ECAM", "PciEcamInfo"]
