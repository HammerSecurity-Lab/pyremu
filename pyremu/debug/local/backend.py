#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""本地模式: 调试命令直接访问同进程内的 ``Emulator``."""

from __future__ import annotations

from pyremu.debug.backend import HartStatus, StatusSnapshot, TargetBackend
from pyremu.debug.stk_frame import StackWalkOps
from pyremu.debug.utils import read_va_bytes
from pyremu.emulator import Emulator
from pyremu.peripheral.assembly import stop_request
from pyremu.peripheral.power_ctrl import PowerRequest


class LocalBackend(TargetBackend, StackWalkOps):
    def __init__(
        self,
        emulator: Emulator,
    ) -> None:
        self._emu = emulator
        self._hart_id = 0
        self._image = None
        self._load_offset = 0

    @property
    def hart_count(self) -> int:
        """目标上的 hart 数."""
        return self._emu.harts_num

    def hart_status(
        self,
        index: int,
    ) -> HartStatus:
        """读取一个 hart 的状态快照."""
        h = self._emu.harts[index]
        return HartStatus(
            index=h.id,
            pc=h.pc,
            mode=h.mode.name,
            mode_value=h.mode.value,
            is_halted=bool(h._halted),
            is_waiting=bool(h._waiting),
            instr_count=int(h._total_instrs),
            mstatus=int(h.mstatus_val),
            mie=int(h.mie),
            mpie=int(h.mpie),
            mpp=h.mpp.name,
            mepc=int(h.mepc_val),
            mcause=int(h.mcause_val),
            mtval=int(h.mtval_val),
            mtvec=int(h.mtvec_val),
            stvec=int(h.stvec_val),
            scause=int(h.scause_val),
            satp=int(h.satp_val),
            reservation_valid=bool(h.reservation_valid),
            reservation_addr=int(h.reservation_addr),
        )

    def status_snapshot(self) -> StatusSnapshot:
        """一次性取得全部 hart 状态与关机/复位请求."""
        return StatusSnapshot(
            harts=tuple(
                self.hart_status(index) for index in range(self.hart_count)
            ),
            power_request=self.power_request(),
        )

    def read_csr(
        self,
        index: int,
        name: str,
    ) -> int:
        """读取一个 hart 的 CSR 视图值."""
        return int(self._emu.harts[index].read_csr_by_name(name))

    def power_request(self) -> PowerRequest | None:
        """受调试程序请求的关机或复位动作."""
        return stop_request(self._emu.peripherals)

    def console_text(self, max_bytes: int = 16384) -> str:
        """控制台最近输出文本."""
        uart = self._emu.peripherals.get("uart")
        if uart is None:
            return ""
        data = uart.tx_data()[-max(max_bytes, 1) :]
        return data.decode("utf-8", errors="replace")

    def stack_frames(
        self,
        hart_id: int = 0,
        max_frames: int = 32,
    ) -> list:
        """复用调试器的栈回溯操作."""
        if not 0 <= hart_id < self._emu.harts_num:
            raise ValueError(f"未知 hart: {hart_id}")
        previous = self._hart_id
        self._hart_id = hart_id
        try:
            frames = self._walk_frame_chain()[:max_frames]
        finally:
            self._hart_id = previous
        return frames

    @property
    def hart(self):
        """当前回溯使用的 hart."""
        return self._emu.harts[self._hart_id]

    def _try_read_va(self, va: int, size: int) -> bytes | None:
        return read_va_bytes(self._emu.bus, self.hart, va, size)

    def _is_valid_code_va(self, addr: int) -> bool:
        return self._try_read_va(addr, 4) is not None
