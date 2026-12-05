#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""StatusOps — Hart 状态、CSR Bitfield 显示.

依赖 DebuggerBase.
"""

from rich.table import Table

from pyremu.core.trap_def import trap_cause_name
from pyremu.debug.attrs import SharedAttrs
from pyremu.debug.utils import EXC_NAMES, ip_bits, IRQ_NAMES
from pyremu.peripheral.power_ctrl import PowerRequest
from pyremu.utils.str_aux import fmt_instr_count, hex_addr


class StatusOps(SharedAttrs):
    """状态和 CSR bitfield 命令."""

    def cmd_mode(self) -> None:
        status = self._backend.hart_status(self._hart_id)
        self._console.print(
            f"Mode = [bold cyan]{status.mode}[/] ({status.mode_value})"
        )

    def cmd_mstatus(self) -> None:
        v = self._backend.hart_status(self._hart_id).mstatus
        fields = [
            ("MIE", (v >> 3) & 1),
            ("MPIE", (v >> 7) & 1),
            ("MPP", (v >> 11) & 0b11),
            ("SIE", (v >> 1) & 1),
            ("SPIE", (v >> 5) & 1),
            ("SPP", (v >> 8) & 1),
            ("MPRV", (v >> 17) & 1),
            ("SUM", (v >> 18) & 1),
            ("MXR", (v >> 19) & 1),
            ("TVM", (v >> 20) & 1),
            ("TW", (v >> 21) & 1),
            ("TSR", (v >> 22) & 1),
            ("FS", (v >> 13) & 0b11),
            ("SD", (v >> 63) & 1),
        ]
        tbl = Table(title="mstatus 内部字段情况", border_style="magenta")
        tbl.add_column("Field", style="cyan")
        tbl.add_column("Value", style="green")
        tbl.add_row("Hex", hex_addr(v))
        tbl.add_section()
        for fname, fval in fields:
            tbl.add_row(fname, str(fval))
        self._console.print(tbl)

    def cmd_mcause(self) -> None:
        status = self._backend.hart_status(self._hart_id)
        self._show_cause("mcause", status.mcause)

    def cmd_scause(self) -> None:
        status = self._backend.hart_status(self._hart_id)
        self._show_cause("scause", status.scause)

    def _show_cause(self, name: str, v: int) -> None:
        is_irq = (v >> 63) & 1
        code = v & 0x7FFF_FFFF_FFFF_FFFF
        cause_name = trap_cause_name(v)

        tbl = Table(title=f"{name} 内部字段", border_style="magenta")
        tbl.add_column("Field", style="cyan")
        tbl.add_column("Value", style="green")
        tbl.add_column("说明", style="dim")
        tbl.add_row("Hex", hex_addr(v), "")
        tbl.add_section()
        tbl.add_row("Interrupt", str(is_irq), "中断" if is_irq else "异常")
        tbl.add_row("Code", str(code), cause_name)
        self._console.print(tbl)

    def cmd_mtvec(self) -> None:
        status = self._backend.hart_status(self._hart_id)
        self._show_tvec("mtvec", status.mtvec)

    def cmd_stvec(self) -> None:
        status = self._backend.hart_status(self._hart_id)
        self._show_tvec("stvec", status.stvec)

    def _show_tvec(self, name: str, v: int) -> None:
        mode = v & 0b11
        base = v & ~0b11
        mode_names = {0: "Direct (直接)", 1: "Vectored (向量)"}

        tbl = Table(title=f"{name} 内部字段", border_style="magenta")
        tbl.add_column("Field", style="cyan")
        tbl.add_column("Value", style="green")
        tbl.add_column("说明", style="dim")
        tbl.add_row("Hex", hex_addr(v), "")
        tbl.add_section()
        tbl.add_row("BASE", hex_addr(base), f"陷态向量基址 (0x{base:016X})")
        tbl.add_row("MODE", str(mode), mode_names.get(mode, f"保留({mode})"))
        self._console.print(tbl)

    def cmd_mip(self) -> None:
        self._show_ip("mip", self._backend.read_csr(self._hart_id, "mip"))

    def cmd_mie(self) -> None:
        self._show_ip("mie", self._backend.read_csr(self._hart_id, "mie"))

    def cmd_sip(self) -> None:
        self._show_ip("sip", self._backend.read_csr(self._hart_id, "sip"))

    def cmd_sie(self) -> None:
        self._show_ip("sie", self._backend.read_csr(self._hart_id, "sie"))

    def _show_ip(self, name: str, v: int) -> None:
        tbl = Table(title=f"{name} 内部字段", border_style="magenta")
        tbl.add_column("Field", style="cyan")
        tbl.add_column("Bit", style="yellow", justify="center")
        tbl.add_column("Value", style="green", justify="center")
        tbl.add_column("说明", style="dim")
        tbl.add_row("Hex", "", hex_addr(v), "")
        tbl.add_section()
        for bit_name, bit, desc in ip_bits():
            val = (v >> bit) & 1
            tbl.add_row(bit_name, str(bit), str(val), desc)
        self._console.print(tbl)

    def cmd_medeleg(self) -> None:
        value = self._backend.read_csr(self._hart_id, "medeleg")
        self._show_deleg("medeleg", value, EXC_NAMES)

    def cmd_mideleg(self) -> None:
        value = self._backend.read_csr(self._hart_id, "mideleg")
        self._show_deleg("mideleg", value, IRQ_NAMES)

    def _show_deleg(self, name: str, v: int, names: dict[int, str]) -> None:
        tbl = Table(
            title=f"{name} 内部字段 (置位 = 委派到 S 模式)",
            border_style="magenta",
        )
        tbl.add_column("Field", style="cyan")
        tbl.add_column("Bit", style="yellow", justify="center")
        tbl.add_column("Val", style="green", justify="center")
        tbl.add_column("说明", style="dim")
        tbl.add_row("Hex", "", hex_addr(v), "")
        tbl.add_section()
        for bit in sorted(names.keys()):
            val = (v >> bit) & 1
            tbl.add_row(f"bit{bit:02d}", str(bit), str(val), names[bit])
        self._console.print(tbl)

    def cmd_status(self, hart_id_str: str | None = None) -> None:
        """显示 hart 状态. 无参数=概览, 带 hart ID=详情."""
        if hart_id_str is None:
            self._show_hart_overview()
            return
        try:
            hid = int(hart_id_str, 0)
        except ValueError:
            self._err(f"无效 hart ID: {hart_id_str}")
            return
        count = self._backend.hart_count
        if hid < 0 or hid >= count:
            self._err(f"hart ID 超出范围: 0-{count - 1}")
            return
        self._show_hart_detail(hid)

    def _show_hart_overview(self) -> None:
        """终端对齐的全部 hart 概览表."""
        total = self._backend.hart_count
        active_hart = self._hart_id

        tbl = Table(
            title=f"Total: {total} Hart(s)",
            border_style="blue",
        )
        tbl.add_column("", style="cyan", width=1)
        tbl.add_column("#", style="cyan", justify="right")
        tbl.add_column("PC", style="green")
        tbl.add_column("Mode", style="yellow", width=5)
        tbl.add_column("State", width=8)
        tbl.add_column("InstrNum", justify="right")
        request = self._backend.power_request()
        for index in range(total):
            status = self._backend.hart_status(index)
            mark = "*" if status.index == active_hart else " "
            if request is not None:
                state = "[red]off[/]"
            elif status.is_halted:
                state = "[red]halted[/]"
            elif status.is_waiting:
                state = "[dim]pending[/]"
            else:
                state = "[green]running[/]"
            instr_fmt = fmt_instr_count(status.instr_count)
            tbl.add_row(
                mark,
                str(status.index),
                hex_addr(status.pc),
                status.mode,
                state,
                instr_fmt,
            )
        self._console.print(tbl)

    def _show_hart_detail(self, hart_id: int) -> None:
        status = self._backend.hart_status(hart_id)
        request = self._backend.power_request()
        if request is PowerRequest.SHUTDOWN:
            halted_note = " [red]受调试程序已请求关机[/]"
        elif request is PowerRequest.REBOOT:
            halted_note = " [red]受调试程序已请求复位[/]"
        elif status.is_halted:
            halted_note = " [red]已暂停 — 不可恢复陷态[/]"
        else:
            halted_note = ""
        instr_fmt = fmt_instr_count(status.instr_count)
        tbl = Table(
            title=f"Hart {hart_id}  指令计数: {instr_fmt}{halted_note}",
            border_style="blue",
        )
        tbl.add_column("Field", style="cyan")
        tbl.add_column("Value", style="green")
        tbl.add_row("PC", hex_addr(status.pc))
        tbl.add_row("Mode", status.mode)
        tbl.add_row("mstatus", hex_addr(status.mstatus))
        tbl.add_row(
            "mie / mpie / mpp",
            f"{status.mie}, {status.mpie}, {status.mpp}",
        )
        tbl.add_row("mepc", hex_addr(status.mepc))
        tbl.add_row("mcause", hex_addr(status.mcause))
        tbl.add_row("mtval", hex_addr(status.mtval))
        tbl.add_row("mtvec", hex_addr(status.mtvec))
        tbl.add_row("satp", hex_addr(status.satp))
        tbl.add_row(
            "reservation",
            f"valid={status.reservation_valid}, "
            f"addr=0x{status.reservation_addr:x}",
        )
        self._console.print(tbl)
