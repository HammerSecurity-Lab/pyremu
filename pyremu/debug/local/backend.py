#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""本地模式: 调试命令直接访问同进程内的 ``Emulator``."""

from __future__ import annotations

from pyremu.debug.backend import HartStatus, TargetBackend
from pyremu.emulator import Emulator
from pyremu.peripheral.power_ctrl import PowerRequest
from pyremu.platform.devices import stop_request


class LocalBackend(TargetBackend):
    def __init__(
        self,
        emulator: Emulator,
    ) -> None:
        self._emu = emulator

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
