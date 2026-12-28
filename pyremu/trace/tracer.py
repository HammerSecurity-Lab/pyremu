# SPDX-LICENSE-IDENTIFIER: MIT
"""基本块物理内存追踪的 Python 侧缓冲区与会话控制."""

from __future__ import annotations

import ctypes
from os import PathLike
from pathlib import Path

from pyremu.basic_types import AddrRange
from pyremu.lib import defs_gen, loaded_lib
from pyremu.nexus.hook import HookContextBuilder
from pyremu.trace.archive import BlockTraceArchive, BlockTraceData
from pyremu.trace.record import BLOCK_KIND_NORMAL, BlockTraceRecord
from pyremu.utils.mask import mask64

DEFAULT_BLOCK_TRACE_CAPACITY = 1 << 18


class BlockRecorder:
    """在纯 Python 执行路径上把一个 hart 的取指序列归并为基本块."""

    def __init__(self, tracer: "BlockTracer", hart_id: int) -> None:
        self._tracer = tracer
        self._hart_id = hart_id
        self._index: int | None = None
        self._length = 0
        self._expected_next_pa = 0
        self.is_active = False

    @staticmethod
    def is_block_end_32(instr: int) -> bool:
        """32 位指令是否终结当前基本块."""
        opcode = instr & 0x7F
        if opcode in (0b11000_11, 0b11001_11, 0b11011_11):
            return True
        if opcode == 0b11100_11 and ((instr >> 12) & 0x7) == 0:
            return (instr >> 20) in (0x000, 0x001, 0x102, 0x302)
        return False

    @staticmethod
    def is_block_end_16(half: int) -> bool:
        """16 位压缩指令是否终结当前基本块."""
        instr = half & 0xFFFF
        quadrant = instr & 0x3
        funct3 = (instr >> 13) & 0x7
        if quadrant == 1:
            return funct3 in (0b101, 0b110, 0b111)
        if quadrant == 2 and funct3 == 0b100:
            return ((instr >> 2) & 0x1F) == 0
        return False

    def step(
        self,
        fetch_pa: int,
        instr_len: int,
        is_block_end: bool,
    ) -> None:
        """记录一次取指; 物理地址不连续或指令终结时关闭当前基本块."""
        fetch_pa = mask64(fetch_pa)
        if self.is_active and fetch_pa != self._expected_next_pa:
            self._close()
        if not self.is_active:
            if self._tracer._is_in_range(fetch_pa):
                self._index = self._tracer._reserve(fetch_pa, self._hart_id)
            else:
                self._index = None
            self._length = 0
            self.is_active = True
        self._length += instr_len
        self._expected_next_pa = mask64(fetch_pa + instr_len)
        if is_block_end:
            self._close()

    def finish(self) -> None:
        """关闭尚未结束的当前基本块."""
        self._close()

    def _close(self) -> None:
        if not self.is_active:
            return
        index = self._index
        length = self._length
        self.is_active = False
        self._index = None
        self._length = 0
        if index is not None:
            self._tracer._set_length(index, length)


class BlockTraceAccumulator:
    """把多段轨迹按基本块起始地址去重合并.

    每段轨迹由 :class:`BlockTracer` 在有限容量缓冲区内采集, 采集后立即加入本
    对象并清空缓冲区, 使长时间运行的基本块覆盖不受单段缓冲区容量限制. 同一
    起始地址保留字节数最大的记录, 并累加各段的丢弃计数.
    """

    def __init__(self, address_range: AddrRange | None = None) -> None:
        self._blocks: dict[int, BlockTraceRecord] = {}
        self._dropped = 0
        self._range = address_range or AddrRange()

    @property
    def block_count(self) -> int:
        return len(self._blocks)

    @property
    def dropped(self) -> int:
        return self._dropped

    def add_data(self, data: BlockTraceData) -> None:
        """并入一段轨迹, 按起始地址保留最长记录."""
        self._dropped += data.dropped
        for record in data.records:
            self.add_record(
                record.pc,
                record.length,
                record.hart_id,
                record.kind,
            )

    def add_record(
        self,
        pc: int,
        length: int,
        hart_id: int,
        kind: int,
    ) -> None:
        """加入一条基本块记录, 同一地址保留字节数最大的记录."""
        previous = self._blocks.get(pc)
        if previous is not None and length <= previous.length:
            return
        self._blocks[pc] = BlockTraceRecord(pc, length, hart_id, kind)

    def add_dropped(self, dropped: int) -> None:
        self._dropped += dropped

    def reset(self) -> None:
        """清空已合并的块与丢弃计数."""
        self._blocks.clear()
        self._dropped = 0

    def data(self) -> BlockTraceData:
        """返回合并后的轨迹; 基本块按其首次出现顺序排列."""
        return BlockTraceData(
            records=tuple(self._blocks.values()),
            dropped=self._dropped,
            address_range=self._range,
        )

    def export(self, target: PathLike) -> Path:
        """把合并后的轨迹导出到目标文件或目录."""
        return BlockTraceArchive(target).save(self.data())


class BlockTracer:
    """持有跨 FFI 共享的轨迹缓冲区与计数单元."""

    @classmethod
    def is_enabled(cls) -> bool:
        """返回当前加载的加速执行库是否以 trace 特性构建."""
        lib = loaded_lib()
        return lib is not None and lib.trace_supported() != 0

    def __init__(
        self,
        capacity: int = DEFAULT_BLOCK_TRACE_CAPACITY,
        address_range: AddrRange | None = None,
    ) -> None:
        if capacity <= 0:
            raise ValueError("轨迹缓冲区容量必须为正整数")
        self._capacity = capacity
        self._range = address_range or AddrRange()
        if self._range.size < 0:
            raise ValueError("追踪范围的字节数不能为负")
        self._records = (defs_gen.TraceRecord * capacity)()
        self._count = ctypes.c_uint64(0)
        self._dropped = ctypes.c_uint64(0)
        self._python_recorders: dict[int, BlockRecorder] = {}

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def count(self) -> int:
        return int(self._count.value)

    @property
    def dropped(self) -> int:
        return int(self._dropped.value)

    def hook_builder(self) -> HookContextBuilder:
        """构造挂到模拟器执行上下文上的通用钩子构建器."""
        return HookContextBuilder().set_trace(
            self._records,
            self._capacity,
            self._count,
            self._dropped,
            self._range,
        )

    def reset(self) -> None:
        """清空计数与丢弃数, 保留缓冲区."""
        self._count.value = 0
        self._dropped.value = 0
        self._python_recorders.clear()

    def _is_in_range(self, pa: int) -> bool:
        """取指物理地址是否落在记录的地址区间内."""
        if self._range.end <= self._range.base_addr:
            return True
        return self._range.base_addr <= pa < self._range.end

    def _reserve(self, pc: int, hart_id: int) -> int | None:
        """为基本块申请记录槽位; 缓冲区满时累加丢弃计数."""
        index = int(self._count.value)
        self._count.value = index + 1
        if index >= self._capacity:
            self._dropped.value = int(self._dropped.value) + 1
            return None
        record = self._records[index]
        record.pc = pc
        record.length = 0
        record.hart_id = hart_id
        record.kind = BLOCK_KIND_NORMAL
        return index

    def _set_length(self, index: int, length: int) -> None:
        self._records[index].length = length

    def record_fetch(
        self,
        hart_id: int,
        fetch_pa: int,
        instr_word: int,
    ) -> None:
        """在纯 Python 指令循环中记录一次成功取指."""
        if (instr_word & 0x3) != 0x3:
            instr_len = 2
            is_block_end = BlockRecorder.is_block_end_16(instr_word)
        else:
            instr_len = 4
            is_block_end = BlockRecorder.is_block_end_32(instr_word)
        recorder = self._python_recorders.get(hart_id)
        if recorder is None:
            recorder = BlockRecorder(self, hart_id)
            self._python_recorders[hart_id] = recorder
        recorder.step(fetch_pa, instr_len, is_block_end)

    def finish(self) -> None:
        """结束全部 hart 的当前基本块."""
        for recorder in self._python_recorders.values():
            recorder.finish()

    def data(self) -> BlockTraceData:
        """取出当前已写入的记录."""
        self.finish()
        count = min(self.count, self._capacity)
        records = tuple(
            BlockTraceRecord(
                pc=int(self._records[index].pc),
                length=int(self._records[index].length),
                hart_id=int(self._records[index].hart_id),
                kind=int(self._records[index].kind),
            )
            for index in range(count)
        )
        return BlockTraceData(
            records=records,
            dropped=self.dropped,
            address_range=self._range,
        )

    def merge_into(self, accumulator: BlockTraceAccumulator) -> None:
        """把当前缓冲区的记录直接并入累加器."""
        self.finish()
        count = min(self.count, self._capacity)
        for index in range(count):
            record = self._records[index]
            accumulator.add_record(
                int(record.pc),
                int(record.length),
                int(record.hart_id),
                int(record.kind),
            )
        accumulator.add_dropped(self.dropped)

    def export(self, target: PathLike) -> Path:
        """把当前轨迹导出到目标文件或目录."""
        return BlockTraceArchive(target).save(self.data())

    def attach(self, emulator) -> None:
        """把本追踪器挂接到模拟器; 原生库未启用追踪时改走纯 Python 记录."""
        emulator.set_hook(
            self.hook_builder(),
            python_tracer=self,
        )
        if not self.is_enabled():
            emulator.disable_native_execution()


__all__ = [
    "BlockRecorder",
    "BlockTraceAccumulator",
    "BlockTracer",
    "DEFAULT_BLOCK_TRACE_CAPACITY",
]
