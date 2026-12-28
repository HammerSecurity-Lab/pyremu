#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""项目内共用的异常类型.

异常按抛出它的层次分组: 访存与 CSR 访问、调试器、执行超时、磁盘映像解析、
压缩编解码、协议事件与协议定义解析、执行轨迹与快照.
套接字层与设备树解析器各自保留自己的异常层次.
"""

from __future__ import annotations


class MemoryAccessError(Exception):
    """内存访问异常基类: mem_read / mem_write 投递陷阱后的控制流哨兵.

    所有 handler 必须允许子类异常传播至 ``exec_instr``,
    后者捕获并返回 0 (PC 已重定向).
    """


class PageFaultError(MemoryAccessError):
    """页表翻译失败 (LdPageFault / StPageFault)."""


class AccessFaultError(MemoryAccessError):
    """PMP 或 PMA 拒绝访问 (Ld/St/InstrAccessFault).

    ``addr`` 与 ``is_write`` 描述被拒绝的物理访问; 访存层在已投递陷态之后以
    无参形式抛出该类, 作为交给执行循环的控制流哨兵.
    """

    def __init__(
        self,
        addr: int | None = None,
        is_write: bool = False,
    ) -> None:
        self.addr = addr
        self.is_write = is_write
        if addr is None:
            super().__init__()
        else:
            super().__init__(
                f"PMA AccessFault: addr=0x{addr:016x} "
                f"({'write' if is_write else 'read'})"
            )


class PageWalkDeniedError(Exception):
    """页表遍历读取的页表页被 PMP 拒绝.

    该异常只在翻译内部传播, 由 translate_addr 与 _translate_instruction_addr
    按原访问的类型投递访问故障.
    """


class CsrAccessError(Exception):
    """CSR 访问违例: 特权级不足或写入只读寄存器."""

    def __init__(self, csr_id: int, reason: str) -> None:
        self.csr_id = csr_id
        self.reason = reason
        super().__init__(
            f"CSR access violation: addr=0x{csr_id:03x}, reason={reason}"
        )


class VirtualInstructionError(CsrAccessError):
    """V=1 下访问 HS 特权 CSR 或受虚拟化控制位门控的 CSR."""


#  调试器
class DebuggerError(Exception):
    """调试器在使用其功能时抛出的异常基类."""


class UsageError(DebuggerError):
    """命令参数不满足用法; 文本面向使用者, 由命令层报告后继续."""


class ElfFormatError(DebuggerError):
    """ELF 文件的结构不满足符号加载的要求."""


class DeployError(DebuggerError):
    """符号文件无法部署到目标内存, 或部署后的内容校验不一致."""


#  执行超时
class TimeoutError(RuntimeError):
    """执行超时, 可能是死循环."""

    def __init__(
        self,
        timeout_sec: float,
        cycles: int,
        pc: int | None = None,
    ) -> None:
        self.timeout_sec = timeout_sec
        self.cycles = cycles
        self.pc = pc
        msg = f"模拟器超时 ({timeout_sec:g}s), 已执行 {cycles} 周期"
        if pc is not None:
            msg += f", 最后 PC={pc:#018x}"
        super().__init__(msg)


#  磁盘映像
class DiskFormatError(Exception):
    """映像不符合所声明的格式, 或布局数据超出映像范围."""


#  压缩编解码
class CodecError(RuntimeError):
    """压缩格式非法、编解码失败或校验不匹配."""


#  协议事件与协议定义
class LogFormatError(ValueError):
    """事件日志不符合格式约束."""


class SchemaError(ValueError):
    """协议定义格式或表达式非法."""


#  执行轨迹
class TraceFormatError(ValueError):
    """轨迹文件格式非法或内容损坏."""


#  快照
class SnapshotError(RuntimeError):
    """快照格式非法、版本不匹配或恢复失败."""


DifferenceValues = tuple[object, ...]


class SnapshotPlatformMismatchError(SnapshotError):
    """快照平台配置或设备布局与当前模拟器不一致."""

    def __init__(
        self,
        differences: DifferenceValues,
    ) -> None:
        self.differences = differences
        super().__init__("快照平台配置与当前模拟器不一致")
