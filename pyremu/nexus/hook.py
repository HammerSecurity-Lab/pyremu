# SPDX-LICENSE-IDENTIFIER: MIT
"""通用执行钩子上下文的构建器."""

from __future__ import annotations

import ctypes
from typing import Any

from pyremu.basic_types import AddrRange
from pyremu.lib import defs_gen
from pyremu.nexus.parts import AnyValues, FfiParts

FFI_HOOK_KIND_TRACE = 1


class HookContextBuilder:
    """按需构造通用钩子上下文及其后备缓冲区的构建器."""

    def __init__(self) -> None:
        self._trace: AnyValues | None = None

    def set_trace(
        self,
        records: Any,
        capacity: int,
        count: Any,
        dropped: Any,
        address_range: AddrRange,
    ) -> HookContextBuilder:
        """登记基本块追踪上下文, 返回本构建器以支持链式调用."""
        self._trace = (
            records,
            int(capacity),
            count,
            dropped,
            address_range.base_addr,
            address_range.end,
        )
        return self

    def build(self) -> FfiParts:
        """创建本轮执行使用的钩子 FFI 结构及其后备上下文."""
        hook = defs_gen.FfiHookCtx()
        if self._trace is None:
            return FfiParts(hook)
        records, capacity, count, dropped, range_base, range_end = self._trace
        ctx = defs_gen.FfiTraceCtx()
        ctx.records = ctypes.addressof(records)
        ctx.capacity = capacity
        ctx.count = ctypes.addressof(count)
        ctx.dropped = ctypes.addressof(dropped)
        ctx.range_base = range_base
        ctx.range_end = range_end
        hook.kind = FFI_HOOK_KIND_TRACE
        hook.ctx = ctypes.addressof(ctx)
        return FfiParts(hook, (ctx,))


__all__ = [
    "FFI_HOOK_KIND_TRACE",
    "HookContextBuilder",
]
