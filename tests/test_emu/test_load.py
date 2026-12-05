#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""固件装载与 satp 写入通知."""

import pytest

from pyremu.emulator import Emulator


class TestLoadFirmware:
    """load_firmware 边界用例."""

    def test_none_image_raises_valueerror(self):
        """image=None 时抛出 ValueError."""
        emu = Emulator()
        with pytest.raises(ValueError, match="无效"):
            emu.load_firmware(None)


class TestSatpFlushNotification:
    """Python 侧写 satp 时通知加速执行引擎作废既有翻译条目."""

    def test_satp_write_bumps_tlb_flush_counter(self):
        emu = Emulator(harts_num=1)
        hart = emu.harts[0]
        before = emu.bus.tlb_flush_cnt.value
        hart.satp_val = (8 << 60) | 0x1000
        assert emu.bus.tlb_flush_cnt.value == before + 1
