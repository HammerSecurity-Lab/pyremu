# SPDX-LICENSE-IDENTIFIER: MIT
"""基本块物理内存执行轨迹与离线代码覆盖率分析."""

from pyremu.basic_types.exceptions import TraceFormatError
from pyremu.trace.archive import (
    BlockTraceArchive,
    BlockTraceData,
)
from pyremu.trace.coverage import CoverageReport
from pyremu.trace.record import BLOCK_KIND_NORMAL, BlockTraceRecord
from pyremu.trace.tracer import (
    BlockRecorder,
    BlockTraceAccumulator,
    BlockTracer,
    DEFAULT_BLOCK_TRACE_CAPACITY,
)

__all__ = [
    "BLOCK_KIND_NORMAL",
    "BlockRecorder",
    "BlockTraceAccumulator",
    "BlockTraceArchive",
    "BlockTraceData",
    "BlockTraceRecord",
    "BlockTracer",
    "CoverageReport",
    "DEFAULT_BLOCK_TRACE_CAPACITY",
    "TraceFormatError",
]
