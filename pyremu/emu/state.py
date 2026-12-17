#!/usr/bin/env python3
# SPDX-LICENSE-IDENTIFIER: MIT
"""执行状态: 时间源、执行计数与停止通道.

Emulator 构造时创建一个实例, 由 RunOps、NativeOps、WfiOps 与调试器共同读写.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass, field
import time
from typing import Any, TYPE_CHECKING

from pyremu.emu.run import RunStopReason

if TYPE_CHECKING:
    from pyremu.utils import dev_tree


@dataclass(slots=True)
class ExecutionState:
    """一次运行期间在 Emulator 与各操作类之间共享的状态.

    mtime 只按指令计数推进, 不跟随真实流逝时间: 低速模拟下跟随真实时间会使
    内核 tick 缺少指令预算而长期等待. 两条执行路径的换算见 Rust 的
    ``advance_clock_source`` 与 ``_advance_mtime_instr``, 每条指令计
    ``NS_PER_INSTR`` 纳秒, 速率取 ``cfg.timebase_freq``.
    """

    # ---- 时间源与执行计数 ----
    cycles: int = 0
    """按真实流逝时间累计的时钟周期数, 供 run() 返回值与 cycle 属性."""
    total_instrs: int = 0
    """全部 hart 已执行的指令总数."""
    last_clock_sync: float = field(default_factory=time.monotonic)
    """cycles 的时钟源基准."""
    mtime_instr_frac: int = 0
    """指令计数按纳秒换算给mtime的余数, 跨轮次保留."""
    prev_all_exec_cnt: int = 0
    """上一轮加速执行的指令总数, 用于求本轮的增量."""

    # ---- 停止通道与运行边界 ----
    stop_flag: ctypes.c_uint8 = field(default_factory=lambda: ctypes.c_uint8(0))
    """共享停止标志: 外部实体经 notify_processor() 写入, 引擎逐指令检查."""
    stop_reason: RunStopReason = RunStopReason.NONE
    """run() 的停止原因, 由边界检查与引擎退出映射写入."""
    timeout_deadline: float = 0.0
    """时钟源超时的截止时刻, 单位为 time.monotonic() 的秒数; 0 表示禁用."""


@dataclass(slots=True)
class NativeState:
    """加速执行引擎的状态: ctypes 数组、FFI 指针与跨轮计数.

    字段只在加速执行启用时建立, 纯 Python 路径保持 None 或初值.
    """

    hart_states: Any = None
    """与 Rust HartState 对应的 ctypes 数组."""
    instr_group: Any = None
    """本轮执行的 InstrToBeExec 记录."""
    ram_ptr: int = 0
    """主存缓冲区的首地址."""
    uart_ffi: Any = None
    """UART 的 FFI 上下文."""
    device_ops: list[tuple[int, Any]] = field(default_factory=list)
    """由设备自身登记到设备表的补充设备: 类别与加速执行操作."""
    clint_msip_edge: list[int] = field(default_factory=list)
    """各 hart 的 MSIP 边沿计数状态."""
    clint_msip_prev: list[int] = field(default_factory=list)
    """各 hart 上一轮执行的 MSIP 边沿计数."""
    clint_mtimecmp_arr: Any = None
    clint_msip_arr: Any = None
    clint_edge_at_start: list[int] | None = None
    tlb_flush_cnt_per_hart: Any = None
    tlb_flush_cnt_before: int = 0
    pmp_num: int = 0
    pmp_cfg_buf: Any = None
    pmp_addr_buf: Any = None
    pmp_cfg_snapshot: bytes = b""
    pmp_addr_snapshot: bytes = b""
    rom_view: Any = None
    """引导 ROM 的后备字节的 ctypes 视图."""
    warned_infinite_virtio: bool = False
    """已对 virtio 异常循环告警, 避免重复输出."""


@dataclass(slots=True)
class BootState:
    """本次启动装载的设备树、initramfs 与命令行.

    由 LoadOps 写入, 预加载检查、调试器与重启流程读取.
    """

    dtb_addr: int | None = None
    """设备树写入的物理地址; 未写入时为 None."""
    dtb_size: int = 0
    """设备树的字节数; 未写入时为 0."""
    dtb_blob: bytes | None = None
    """设备树内容, 供重启时重新写入."""
    initrd: "dev_tree.Initrd | None" = None
    """initramfs 的物理范围; 未加载时为 None."""
    bootargs: str | None = None
    """写入 /chosen/bootargs 的命令行."""
