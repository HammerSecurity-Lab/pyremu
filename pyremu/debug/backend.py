#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""调试目标的后端接口与数据类型.

命令层只依赖本模块; 本地模式由 ``pyremu.debug.local.backend.LocalBackend``
直接访问 ``Emulator``, 远程模式经协议实现同一接口. 接口按调试域逐步扩展,
当前提供状态查询所需的最小集合.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from pyremu.peripheral.power_ctrl import PowerRequest

HartStatuses = tuple["HartStatus", ...]


@dataclass(frozen=True)
class HartStatus:
    """一个 hart 的运行状态与调试所需的 CSR 快照."""

    index: int
    pc: int
    mode: str
    mode_value: int
    is_halted: bool
    is_waiting: bool
    instr_count: int
    mstatus: int
    mie: int
    mpie: int
    mpp: str
    mepc: int
    mcause: int
    mtval: int
    mtvec: int
    stvec: int
    scause: int
    satp: int
    reservation_valid: bool
    reservation_addr: int


@dataclass(frozen=True)
class StatusSnapshot:
    """全部 hart 的状态与关机/复位请求."""

    harts: HartStatuses
    power_request: PowerRequest | None


class TargetBackend(ABC):
    """命令层访问调试目标的接口."""

    @property
    @abstractmethod
    def hart_count(self) -> int:
        """目标上的 hart 数."""

    @abstractmethod
    def hart_status(self, index: int) -> HartStatus:
        """读取一个 hart 的状态快照."""

    @abstractmethod
    def read_csr(self, index: int, name: str) -> int:
        """读取一个 hart 的 CSR 视图值."""

    @abstractmethod
    def power_request(self) -> PowerRequest | None:
        """受调试程序请求的关机或复位动作; 没有请求时为 None."""

    @abstractmethod
    def status_snapshot(self) -> StatusSnapshot:
        """一次性取得全部 hart 状态与关机/复位请求."""

    @abstractmethod
    def console_text(self, max_bytes: int = 16384) -> str:
        """控制台最近输出文本."""

    @abstractmethod
    def stack_frames(
        self,
        hart_id: int = 0,
        max_frames: int = 32,
    ) -> list:
        """指定 hart 的调用栈帧快照."""
