#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""加速执行引擎的 PMP 缓冲区同步."""

import ctypes
import threading

from pyremu.emulator import Emulator
from pyremu.termio import TerminalHooks, TerminalIO


class TestSpeedupPmpBuffers:
    """加速执行期间 PMP 条目数组与各 hart 共享缓冲区的绑定."""

    @staticmethod
    def _make_speedup_emu(harts_num: int = 2) -> Emulator:
        emu = Emulator(harts_num=harts_num)
        assert emu.peripherals.get("uart") is not None
        emu._termio = TerminalIO(
            emu.peripherals.get("uart"),
            threading.Event(),
            hooks=TerminalHooks(
                ext_irq=emu._native_ext_irq,
                on_irq=emu.interrupts.sink,
            ),
        )
        emu._init_for_speedup_lib()
        return emu

    def test_hart_slices_share_buffer(self):
        """每个 hart 的条目数组是共享缓冲区中从 hid*n 开始的切片."""
        emu = self._make_speedup_emu(2)
        n = emu._native.pmp_num
        assert n > 0
        base_cfg = ctypes.addressof(emu._native.pmp_cfg_buf)
        base_addr = ctypes.addressof(emu._native.pmp_addr_buf)
        for hid, hart in enumerate(emu.harts):
            assert len(hart.pmp.flat_cfg) == n
            assert ctypes.addressof(hart.pmp.flat_cfg) == base_cfg + hid * n
            assert (
                ctypes.addressof(hart.pmp.flat_addr) == base_addr + hid * n * 8
            )

    def test_engine_write_syncs_only_changed_hart(self):
        """引擎写入某个 hart 的切片之后只同步该 hart 的 CSR."""
        emu = self._make_speedup_emu(2)
        emu._native_marshall_pmp([])
        emu.harts[1].pmp.flat_cfg[0] = 0x9F
        emu.harts[1].pmp.flat_addr[0] = 0x8000_0000
        emu._native_unmarshall_pmp()
        assert emu.harts[1].csrs["pmpcfg0"].val == 0x9F
        assert emu.harts[1].csrs["pmpaddr0"].val == 0x8000_0000
        assert emu.harts[0].csrs["pmpcfg0"].val == 0
        assert emu.harts[0].csrs["pmpaddr0"].val == 0

    def test_unchanged_buffers_skip_sync(self):
        """数组内容与快照相同时不写 CSR, 切片变化之后才写回."""
        emu = self._make_speedup_emu(1)
        hart = emu.harts[0]
        emu._native_marshall_pmp([])
        hart.csrs["pmpcfg0"].val = 0xAB
        emu._native_unmarshall_pmp()
        assert hart.csrs["pmpcfg0"].val == 0xAB
        hart.pmp.flat_cfg[0] = 0x1F
        emu._native_unmarshall_pmp()
        assert hart.csrs["pmpcfg0"].val == 0x1F
