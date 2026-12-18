#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""测试调试器内存读写、地址解析、pc 与内存显示命令."""

from __future__ import annotations

import pytest

from pyremu.core.hart import RiscvMode
from pyremu.debugger import HartSnapshot
from tests.conftest import (
    make_test_dbg,
    make_test_dbg_buffered,
)
from tests.test_dbg.mem_helpers import (
    _device_of,
    _enable_sv39,
    _fw_image,
    _map_page,
    CODE_PA,
    DATA_PA,
    DEVICE_SPECS,
    HOLE_PA,
    L1_BASE,
    NOP,
    RAM_BASE,
    SATP_SV39,
    UNDEFINED_PA_VALUES,
    VA_DATA,
)


class TestTryReadVa:
    def test_size_zero_returns_none(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        assert dbg._try_read_va(RAM_BASE, 0) is None

    def test_size_above_page_returns_none(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        assert dbg._try_read_va(RAM_BASE, 4097) is None

    def test_bare_mode_treats_va_as_pa(self):
        dbg, emu, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(DATA_PA, b"\x01\x02\x03\x04")
        assert dbg._try_read_va(DATA_PA, 4) == b"\x01\x02\x03\x04"

    def test_m_mode_with_sv39_treats_va_as_pa(self):
        """M 模式绕过 MMU, satp 已配置时仍按物理地址读取."""
        dbg, emu, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(DATA_PA, b"\xaa\xbb\xcc\xdd")
        hart = dbg.hart
        hart.mode = RiscvMode.M
        hart.satp_val = SATP_SV39 | (L1_BASE >> 12)
        assert dbg._try_read_va(DATA_PA, 4) == b"\xaa\xbb\xcc\xdd"

    def test_sv39_translates_before_read(self):
        dbg, emu, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(DATA_PA, b"\x11\x22\x33\x44")
        _map_page(emu.bus, VA_DATA, DATA_PA, r=True, w=True)
        _enable_sv39(dbg.hart)
        assert dbg._try_read_va(VA_DATA, 4) == b"\x11\x22\x33\x44"

    def test_sv39_unmapped_page_returns_none(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        _enable_sv39(dbg.hart)
        assert dbg._try_read_va(VA_DATA, 4) is None

    def test_sv39_x_only_page_is_readable(self):
        """调试器只做地址换算, 不判定 PTE.R; 只可执行的页面同样读出字节."""
        dbg, emu, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(DATA_PA, NOP)
        _map_page(emu.bus, VA_DATA, DATA_PA, x=True)
        _enable_sv39(dbg.hart)
        assert dbg._try_read_va(VA_DATA, 4) == NOP

    def test_sv39_u_page_is_readable_in_s_mode(self):
        """调试器不判定 PTE.U 与 mstatus.SUM; S 模式可读出 U 模式页面."""
        dbg, emu, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(DATA_PA, b"\xde\xad\xbe\xef")
        _map_page(emu.bus, VA_DATA, DATA_PA, r=True, w=True, u=True)
        _enable_sv39(dbg.hart)
        dbg.hart.mstatus_val = 0
        assert dbg._try_read_va(VA_DATA, 4) == b"\xde\xad\xbe\xef"

    def test_sv39_page_to_undefined_physical_address_returns_none(self):
        """页表把虚地址换到未定义的物理空间时, 读取失败而不是返回零字节."""
        dbg, emu, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        _map_page(emu.bus, VA_DATA, HOLE_PA, r=True)
        _enable_sv39(dbg.hart)
        assert dbg._try_read_va(VA_DATA, 4) is None

    def test_read_spanning_two_pages_concatenates(self):
        """跨页读取逐页翻译, 两页的物理地址可以不连续."""
        dbg, emu, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        next_pa = DATA_PA + 0x2000
        emu.bus.write(DATA_PA + 0xFFC, b"\x01\x02\x03\x04")
        emu.bus.write(next_pa, b"\x05\x06\x07\x08")
        _map_page(emu.bus, VA_DATA, DATA_PA, r=True)
        _map_page(emu.bus, VA_DATA + 0x1000, next_pa, r=True)
        _enable_sv39(dbg.hart)
        assert dbg._try_read_va(VA_DATA + 0xFFC, 8) == (
            b"\x01\x02\x03\x04\x05\x06\x07\x08"
        )


class TestTryReadPa:
    def test_reads_physical_bytes(self):
        dbg, emu, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(DATA_PA, b"\xde\xad\xbe\xef")
        assert dbg._try_read_pa(DATA_PA, 4) == b"\xde\xad\xbe\xef"

    @pytest.mark.parametrize("pa", UNDEFINED_PA_VALUES)
    def test_undefined_pa_returns_none(self, pa: int):
        """未落入主存与设备窗口的物理地址读取失败, 不返回零字节."""
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        assert dbg._try_read_pa(pa, 4) is None

    @pytest.mark.parametrize("dev_name, base_field, base", DEVICE_SPECS)
    def test_device_mem_is_readable(
        self, dev_name, base_field, base, legacy_plic
    ):
        """注册在总线上的设备窗口仍可从物理地址读取."""
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA,
            is_code_loaded=False,
            **{base_field: base},
        )
        dev = _device_of(dbg._emu, dev_name)
        assert dev is not None
        assert dev.base_addr == base
        assert dbg._try_read_pa(base, 4) is not None

    def test_size_zero_returns_none(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        assert dbg._try_read_pa(DATA_PA, 0) is None
        assert dbg._try_read_pa(DATA_PA, 4097) is None


class TestTryReadVaForced:
    def test_size_zero_returns_none(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        assert dbg._try_read_va_forced(RAM_BASE, 0) is None

    def test_bare_mode_returns_va_as_pa(self):
        dbg, emu, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(DATA_PA, b"\x01\x02")
        assert dbg._try_read_va_forced(DATA_PA, 2) == (DATA_PA, b"\x01\x02")

    def test_sv39_returns_translated_pa(self):
        dbg, emu, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(DATA_PA, b"\x09\x08")
        _map_page(emu.bus, VA_DATA, DATA_PA, r=True)
        _enable_sv39(dbg.hart)
        assert dbg._try_read_va_forced(VA_DATA, 2) == (DATA_PA, b"\x09\x08")

    def test_sv39_unmapped_returns_none(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        _enable_sv39(dbg.hart)
        assert dbg._try_read_va_forced(VA_DATA, 4) is None


class TestResolveAddr:
    def test_pc_keyword_returns_program_counter(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.hart.pc = DATA_PA
        assert dbg._resolve_addr("pc") == DATA_PA
        assert dbg._resolve_addr("PC") == DATA_PA

    def test_gpr_name_returns_register_value(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.hart.write_gpr(10, 0x1234)
        assert dbg._resolve_addr("a0") == 0x1234

    def test_known_csr_name_with_zero_value_returns_zero(self):
        """CSR 名解析成功而取值为 0 时返回 0, 不退化为数值解析."""
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.hart.csrs["mtvec"].val = 0
        assert dbg._resolve_addr("mtvec") == 0

    def test_known_csr_name_returns_csr_value(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.hart.csrs["mtvec"].val = 0x5678
        assert dbg._resolve_addr("mtvec") == 0x5678

    def test_image_symbol_is_offset_by_load_offset(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA,
            is_code_loaded=False,
            image=_fw_image(symbols={"main": 0x1000}),
        )
        dbg._load_offset = 0x100
        assert dbg._resolve_addr("main") == 0x1100

    def test_kernel_symbol_is_offset_by_symbol_load_offset(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg._sym_symbols = {"k_main": 0x1000}
        dbg._sym_load_offset = 0x2000
        assert dbg._resolve_addr("k_main") == 0x3000

    def test_numeric_literal(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        assert dbg._resolve_addr("0x8000") == 0x8000

    def test_negative_literal_returns_none(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        assert dbg._resolve_addr("-8") is None

    def test_literal_at_two_pow_64_returns_none(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        assert dbg._resolve_addr("0x10000000000000000") is None

    def test_unknown_name_returns_none(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        assert dbg._resolve_addr("nowhere") is None


class TestCmdPc:
    def test_unresolvable_address_reports_error(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.cmd_pc("nowhere")
        assert "无法解析地址" in buf.getvalue()

    def test_address_beyond_rv64_reports_error(self):
        """符号加装载偏移越过 2^64 时拒绝设置 PC."""
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg._image = _fw_image(symbols={"huge": 0xFFFF_FFFF_FFFF_FFF0})
        dbg._load_offset = 0x20
        dbg.cmd_pc("huge")
        assert "超出 RV64 范围" in buf.getvalue()
        assert dbg.hart.pc == CODE_PA

    def test_odd_address_warns_alignment(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.hart.pc = CODE_PA
        dbg.cmd_pc(hex(CODE_PA + 1))
        assert "未对齐" in buf.getvalue()

    def test_unreadable_pc_prints_placeholder(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        _enable_sv39(dbg.hart)
        dbg.hart.pc = VA_DATA
        dbg.cmd_pc()
        assert "无法读取" in buf.getvalue()

    def test_zero_mcause_prints_no_trap_table(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.cmd_pc()
        assert "Trap 上下文" not in buf.getvalue()

    def test_trap_table_is_printed_for_s_and_u_mode(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        hart = dbg.hart
        hart.csrs["mcause"].val = 2
        for mode in (RiscvMode.S, RiscvMode.U):
            dbg._trap_displayed_mcause = None
            hart.mode = mode
            buf.truncate(0)
            buf.seek(0)
            dbg.cmd_pc()
            assert "Trap 上下文" in buf.getvalue()

    def test_same_mcause_is_reported_only_once(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.hart.csrs["mcause"].val = 2
        dbg.cmd_pc()
        assert "Trap 上下文" in buf.getvalue()
        buf.truncate(0)
        buf.seek(0)
        dbg.cmd_pc()
        assert "Trap 上下文" not in buf.getvalue()

    def test_interrupt_mcause_marks_context_as_interrupt(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.hart.csrs["mcause"].val = (1 << 63) | 7
        dbg.cmd_pc()
        assert "中断" in buf.getvalue()

    def test_nonzero_scause_is_annotated_with_its_name(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.hart.csrs["mcause"].val = 2
        dbg.hart.csrs["scause"].val = 13
        dbg.cmd_pc()
        assert "Trap 上下文" in buf.getvalue()

    def test_nonzero_sstatus_alone_is_annotated(self):
        """scause 为 0 而 sstatus 非 0 时不带异常名, 只报告使能位与特权级."""
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.hart.csrs["mcause"].val = 2
        dbg.hart.csrs["scause"].val = 0
        # sstatus 由 mstatus 的对应位给出, 经 csrw 的写入路径设置.
        dbg.hart.write_csr(0x100, 0x100)
        dbg.cmd_pc()
        assert "SPP=1" in buf.getvalue()

    def test_waiting_hart_is_marked(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.hart._waiting = True
        dbg.cmd_pc()
        assert "WFI" in buf.getvalue()

    def test_show_pc(self):
        dbg = make_test_dbg()
        dbg.hart.pc = 0x1000
        dbg.cmd_pc()  # 应不抛异常

    def test_set_pc(self):
        dbg = make_test_dbg()
        dbg.cmd_pc("0x80000000")
        assert dbg.hart.pc == 0x80000000

    def test_set_pc_invalid_value(self):
        dbg = make_test_dbg()
        dbg.cmd_pc("not_a_number")  # decorator 捕获 ValueError

    def test_set_pc_clears_snapshot(self):
        dbg = make_test_dbg()
        dbg._snapshot = HartSnapshot(
            pc=0x1000,
            gpr_vals=[0] * 32,
            csr_vals={},
            mode=3,
            reservation_valid=False,
            reservation_addr=0,
        )
        dbg.cmd_pc("0x2000")
        assert dbg._snapshot is None
        assert dbg._mem_changes == []

    def test_set_pc_negative(self):
        """pc -1 被硬拒绝."""
        dbg = make_test_dbg()
        dbg.hart.pc = 0x1000
        dbg.cmd_pc("-1")
        assert dbg.hart.pc == 0x1000  # 未改变

    def test_set_pc_bare_out_of_ram(self):
        """Bare 模式下 PC 在 RAM 外时给出警告."""
        dbg = make_test_dbg()
        dbg.hart.pc = 0x1000
        dbg.cmd_pc("0xFFFFFFFF00000000")  # 大地址, Bare 模式警告但不阻止

    def test_set_pc_sv39_bad_sign_ext(self):
        """Sv39 下 bits[63:39] 不等于 bit 38 时警告."""
        dbg = make_test_dbg()
        dbg.hart.satp_val = (8 << 60) | 1  # Sv39 mode
        dbg.hart.pc = 0x1000
        # bits[63:39] 全 1, bit 38 = 0, 地址格式错误
        dbg.cmd_pc("0xFFFF800000010000")


class TestCmdMem:
    def test_hexdump_is_printed(self):
        dbg, emu, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(DATA_PA, b"ABCD")
        dbg.cmd_mem(hex(DATA_PA), "16")
        assert "41 42 43 44" in buf.getvalue()

    def test_unresolvable_address_reports_error(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.cmd_mem("nowhere")
        assert "无法解析地址" in buf.getvalue()

    def test_size_out_of_range_reports_error(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.cmd_mem(hex(DATA_PA), "4097")
        assert "1-4096" in buf.getvalue()

    def test_address_beyond_rv64_reports_error(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg._image = _fw_image(symbols={"huge": 0xFFFF_FFFF_FFFF_FFF0})
        dbg._load_offset = 0x20
        dbg.cmd_mem("huge")
        assert "超出 RV64 范围" in buf.getvalue()

    def test_non_integer_size_reports_error(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.cmd_mem(hex(DATA_PA), "abc")
        assert "需为整数" in buf.getvalue()

    def test_mem_default_size(self):
        dbg = make_test_dbg()
        dbg._emu.bus.write(0x80000000, b"Hello, world!")
        dbg.cmd_mem("0x80000000")

    def test_mem_custom_size(self):
        dbg = make_test_dbg()
        dbg._emu.bus.write(0x1000, b"\x00" * 128)
        dbg.cmd_mem("0x1000", "32")

    def test_mem_invalid_addr(self):
        dbg = make_test_dbg()
        dbg.cmd_mem("bad")

    def test_mem_invalid_size(self):
        dbg = make_test_dbg()
        dbg.cmd_mem("0x1000", "bad")

    def test_mem_negative_addr(self):
        dbg = make_test_dbg()
        dbg.cmd_mem("-1")

    def test_mem_addr_overflow(self):
        dbg = make_test_dbg()
        dbg.cmd_mem("1234567890123456789012345789")


class TestCmdVmem:
    def test_mapping_and_hexdump_are_printed(self):
        dbg, emu, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(DATA_PA, b"ABCD")
        _map_page(emu.bus, VA_DATA, DATA_PA, r=True, w=True)
        _enable_sv39(dbg.hart)
        dbg.cmd_vmem(hex(VA_DATA), "8")
        out = buf.getvalue()
        assert f"VA 0x{VA_DATA:016x} -> PA 0x{DATA_PA:016x}" in out
        assert "41 42 43 44" in out

    def test_unresolvable_address_reports_error(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.cmd_vmem("nowhere")
        assert "无法解析地址" in buf.getvalue()

    def test_size_out_of_range_reports_error(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.cmd_vmem(hex(VA_DATA), "0")
        assert "1-4096" in buf.getvalue()

    def test_address_beyond_rv64_reports_error(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg._image = _fw_image(symbols={"huge": 0xFFFF_FFFF_FFFF_FFF0})
        dbg._load_offset = 0x20
        dbg.cmd_vmem("huge")
        assert "超出 RV64 范围" in buf.getvalue()

    def test_bare_mode_reports_error(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.cmd_vmem(hex(DATA_PA), "8")
        assert "Bare 模式" in buf.getvalue()

    def test_pa_to_va_reverse_lookup_restores_virtual_address(self):
        dbg, emu, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(DATA_PA, b"ABCD")
        _map_page(emu.bus, VA_DATA, DATA_PA, r=True)
        _enable_sv39(dbg.hart)
        dbg._pa_to_va = {DATA_PA: VA_DATA}
        dbg.cmd_vmem(hex(DATA_PA), "4")
        assert f"PA 0x{DATA_PA:016x}" in buf.getvalue()

    def test_missing_memory_backend_reports_error(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        _enable_sv39(dbg.hart)
        dbg.hart.mem_read_phy = None
        dbg.cmd_vmem(hex(VA_DATA), "8")
        assert "内存后端未挂载" in buf.getvalue()

    def test_unmapped_va_reports_page_fault(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        _enable_sv39(dbg.hart)
        dbg.cmd_vmem(hex(VA_DATA), "8")
        assert "页表翻译失败" in buf.getvalue()

    def test_x_only_page_is_displayed_after_successful_walk(self):
        """页表遍历通过后即显示内容, 只可执行的页面同样按物理地址读出."""
        dbg, emu, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(DATA_PA, b"\xde\xad\xbe\xef\x01\x02\x03\x04")
        _map_page(emu.bus, VA_DATA, DATA_PA, x=True)
        _enable_sv39(dbg.hart)
        dbg.cmd_vmem(hex(VA_DATA), "8")
        out = buf.getvalue()
        assert "翻译后物理读取失败" not in out
        assert "de ad be ef 01 02 03 04" in out
