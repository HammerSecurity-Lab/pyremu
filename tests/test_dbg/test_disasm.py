#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""测试调试器的取指、反汇编辅助、反汇编命令与虚拟地址映射表头."""

from __future__ import annotations

import pytest

from pyremu.core.hart import RiscvMode
from pyremu.debug.disasm_view import (
    colorize_asm,
    ctrl_flow_kind,
    ctrl_flow_kind_compressed,
)
from pyremu.debugger import Debugger
from pyremu.memory.mmu import PTE, satp_root_ppn, sv39_walk
from pyremu.utils.parse_bin import FirmwareSegment
from tests.conftest import (
    make_test_dbg,
    make_test_dbg_buffered,
    TEST_PROG_PA,
    TEST_PT_L1_BASE,
    TEST_PT_L2_BASE,
    TEST_PT_L3_BASE,
)
from tests.test_dbg.mem_helpers import (
    _code_dbg,
    _enable_sv39,
    _fw_image,
    _map_page,
    _sym_dbg,
    _vdasm_dbg,
    CODE_PA,
    DATA_PA,
    HOLE_PA,
    JAL_ZERO,
    NOP,
    RAM_BASE,
    RAM_SIZE,
    VA_DATA,
)


class TestFetchAndDisasm:
    def test_compressed_instruction_uses_16_bit_hex(self):
        dbg, emu, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(DATA_PA, b"\x01\x00")  # c.nop
        result = dbg._fetch_and_disasm(DATA_PA)
        assert result is not None
        assert result[0] == "0001"

    def test_full_instruction_uses_32_bit_hex(self):
        dbg, emu, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(DATA_PA, NOP)
        result = dbg._fetch_and_disasm(DATA_PA)
        assert result is not None
        assert result[0] == "00000013"

    def test_unreadable_address_returns_none(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        _enable_sv39(dbg.hart)
        assert dbg._fetch_and_disasm(VA_DATA) is None

    def test_valid_pc(self):
        dbg = make_test_dbg(prog_cnt=TEST_PROG_PA)
        result = dbg._fetch_and_disasm(TEST_PROG_PA)
        assert result is not None
        raw_hex, asm = result
        assert "13" in raw_hex  # NOP = 0x00000013
        assert "nop" in asm.lower() or "addi" in asm.lower()

    def test_invalid_pc(self):
        """未定义的物理地址返回 None, 不按全零字节反汇编."""
        dbg = make_test_dbg()
        result = dbg._fetch_and_disasm(0xFFFF0000)
        assert result is None


class TestColorizeAsm:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("", ""),
            ("[dim]x[/]", "[dim]x[/]"),
            ("(unknown)", "(unknown)"),
            ("ld", "[cyan]ld[/]"),
            ("sd a0, 8(sp)", "[cyan]sd[/] a0, [magenta]8[/](sp)"),
            ("beq a0, a1, 16", "[green]beq[/] a0, a1, [magenta]16[/]"),
            ("fence rw, rw", "[yellow]fence[/] rw, rw"),
            ("mret", "[red]mret[/]"),
            ("mv a0, a1", "mv a0, a1"),
        ],
    )
    def test_colorize_asm_matches_expected_markup(self, text, expected):
        assert colorize_asm(text) == expected

    def test_unknown_sentinel_escaped(self):
        """<unknown 开头的指令不做 Rich 标记, 原样返回."""
        result = Debugger._colorize_asm("<unknown>")
        # unknown sentinel 不做着色, 原样返回
        assert result == "<unknown>"
        assert "[green]" not in result
        assert "[yellow]" not in result

    def test_branch_is_green(self):
        """分支指令标记为绿色."""
        result = Debugger._colorize_asm("beq     x10,x11,0x1000")
        assert "[green]" in result

    def test_jump_is_green(self):
        """跳转指令标记为绿色."""
        result = Debugger._colorize_asm("jal     ra,0x80000000")
        assert "[green]" in result

    def test_fence_is_yellow(self):
        """fence/AMO 指令标记为黄色."""
        result = Debugger._colorize_asm("fence   iorw,iorw")
        assert "[yellow]" in result

    def test_amo_is_yellow(self):
        """AMO/LR/SC 指令标记为黄色."""
        result = Debugger._colorize_asm("lr.d    x5,(x6)")
        assert "[yellow]" in result

    def test_normal_is_plain(self):
        """普通指令不着色助记符."""
        result = Debugger._colorize_asm("addi    x5,x6,42")
        assert "[green]" not in result
        assert "[yellow]" not in result

    def test_immediate_colored_magenta(self):
        """立即数标记为品红."""
        result = Debugger._colorize_asm("addi    x5,x6,0x1000")
        assert "[magenta]0x1000[/]" in result

    def test_register_not_colored(self):
        """寄存器名不应被品红着色."""
        result = Debugger._colorize_asm("addi    x5,x6,42")
        # x5, x6 不应被着色
        assert "[magenta]x5[/]" not in result
        assert "[magenta]x6[/]" not in result

    def test_no_operands(self):
        """无操作数指令仅着色助记符."""
        result = Debugger._colorize_asm("ecall   ")
        assert "ecall" in result


class TestCtrlFlowKind:
    @pytest.mark.parametrize(
        ("instr", "expected"),
        [
            (0x0000006F, "jal"),
            (0x00000067, "jalr"),
            (0x00000063, "branch"),
            (0x00000073, "ecall"),
            ((0x001 << 20) | 0x73, "ebreak"),
            ((0x302 << 20) | 0x73, "mret"),
            ((0x102 << 20) | 0x73, "sret"),
            ((0x105 << 20) | 0x73, "wfi"),
            ((0xC00 << 20) | 0x73, "csr"),
            (0x0000000F, "fence"),
            (0x0000002F, "fence"),
            (0x00000013, "normal"),
        ],
    )
    def test_ctrl_flow_kind_matches_expected(self, instr, expected):
        assert ctrl_flow_kind(instr) == expected

    def test_jal_is_term(self):
        """JAL 为无条件终止."""
        # jal zero, 16
        instr = (16 << 21) | (0 << 12) | (0 << 7) | 0b1101111
        assert Debugger._ctrl_flow_kind(instr) == "jal"

    def test_jalr_is_term(self):
        """JALR 为无条件终止."""
        instr = (0 << 20) | (1 << 15) | (0b000 << 12) | (0 << 7) | 0b1100111
        assert Debugger._ctrl_flow_kind(instr) == "jalr"

    def test_beq_is_branch(self):
        """BEQ 为条件分支."""
        # beq x0, x0, 8
        instr = (
            (0 << 25)
            | (0 << 20)
            | (0 << 15)
            | (0b000 << 12)
            | (1 << 7)
            | 0b1100011
        )
        assert Debugger._ctrl_flow_kind(instr) == "branch"

    def test_ecall_is_term(self):
        """ECALL 为终止."""
        instr = 0x00000073  # ecall
        assert Debugger._ctrl_flow_kind(instr) == "ecall"

    def test_ebreak_is_term(self):
        """EBREAK 为终止."""
        instr = 0x00100073  # ebreak
        assert Debugger._ctrl_flow_kind(instr) == "ebreak"

    def test_mret_is_term(self):
        """MRET 为终止."""
        instr = 0x30200073  # mret
        assert Debugger._ctrl_flow_kind(instr) == "mret"

    def test_sret_is_term(self):
        """SRET 为终止."""
        instr = 0x10200073  # sret
        assert Debugger._ctrl_flow_kind(instr) == "sret"

    def test_addi_is_normal(self):
        """ADDI 为普通指令."""
        instr = (0 << 20) | (0 << 15) | (0b000 << 12) | (5 << 7) | 0b0010011
        assert Debugger._ctrl_flow_kind(instr) == "normal"

    def test_c_jal_is_term(self):
        """C.JAL 为终止."""
        # funct3=001, quad=01, rd=ra
        instr16 = (0b001 << 13) | (1 << 7) | 0b01
        assert Debugger._ctrl_flow_kind_compressed(instr16) == "jal"

    def test_c_j_is_term(self):
        """C.J 为终止."""
        instr16 = (0b101 << 13) | 0b01
        assert Debugger._ctrl_flow_kind_compressed(instr16) == "jal"

    def test_c_beqz_is_branch(self):
        """C.BEQZ 为条件分支."""
        instr16 = (0b110 << 13) | 0b01
        assert Debugger._ctrl_flow_kind_compressed(instr16) == "branch"

    def test_c_bnez_is_branch(self):
        """C.BNEZ 为条件分支."""
        instr16 = (0b111 << 13) | 0b01
        assert Debugger._ctrl_flow_kind_compressed(instr16) == "branch"

    def test_c_jr_is_term(self):
        """C.JR 为终止."""
        # funct3=100, quad=10, rs1≠0
        instr16 = (0b100 << 13) | (1 << 7) | 0b10  # c.jr ra
        assert Debugger._ctrl_flow_kind_compressed(instr16) == "jalr"

    def test_c_addi_is_normal(self):
        """C.ADDI 为普通指令."""
        instr16 = (0b000 << 13) | (1 << 7) | 0b01
        assert Debugger._ctrl_flow_kind_compressed(instr16) == "normal"

    def test_c_mv_is_normal_not_term(self):
        """C.MV (0x8512) 是 rs2≠0 的普通指令, 不应被误判为 C.JR/C.JALR 终止.

        C2 quad funct3=100 编码族内, rs2=0 才是跳转 (C.JR/C.JALR/C.EBREAK),
        rs2≠0 是 C.MV / C.ADD 普通指令.
        """
        instr16 = 0x8512  # c.mv x10, x4: 真实触发 bug 的编码
        assert Debugger._ctrl_flow_kind_compressed(instr16) == "normal"

    def test_c_add_is_normal_not_term(self):
        """C.ADD 是 rs2≠0 的普通指令, 不应被误判为终止."""
        # funct3=100, quad=10, rs1=x10, rs2=x6 -> c.add x10, x6
        instr16 = (0b100 << 13) | (10 << 7) | (6 << 2) | 0b10  # 0x9526
        assert Debugger._ctrl_flow_kind_compressed(instr16) == "normal"


class TestCtrlFlowKindCompressed:
    @pytest.mark.parametrize(
        ("instr", "expected"),
        [
            ((1 << 13) | 1, "jal"),
            ((5 << 13) | 1, "jal"),
            ((4 << 13) | 2, "jalr"),
            ((4 << 13) | 2 | (1 << 2), "normal"),
            ((6 << 13) | 2, "jalr"),
            ((6 << 13) | 2 | (1 << 2), "normal"),
            ((6 << 13) | 1, "branch"),
            ((7 << 13) | 1, "branch"),
            (0x0002, "ebreak"),
            (0x0001, "normal"),
        ],
    )
    def test_ctrl_flow_kind_compressed_matches_expected(self, instr, expected):
        assert ctrl_flow_kind_compressed(instr) == expected


class TestWarnPcIfSuspect:
    def _warns(self, dbg):
        messages: list[str] = []
        dbg._warn = messages.append
        return messages

    def test_odd_value_warns_alignment(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        messages = self._warns(dbg)
        dbg._warn_pc_if_suspect(dbg.hart, 0x1001)
        assert any("未对齐" in m for m in messages)

    def test_value_beyond_rv64_warns_range(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        messages = self._warns(dbg)
        dbg._warn_pc_if_suspect(dbg.hart, 1 << 64)
        assert any("超出 RV64" in m for m in messages)

    def test_aligned_value_in_range_is_silent(self):
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        messages = self._warns(dbg)
        dbg._warn_pc_if_suspect(dbg.hart, CODE_PA)
        assert messages == []


class TestDisasmCompressed:
    """反汇编压缩指令检测."""

    def test_compressed_detected(self):
        """压缩指令 (低 2 位 ≠ 3) 应被正确识别.

        _fetch_and_disasm 总是读取 4 字节; raw_hex 显示指令十六进制值,
        压缩指令 4 位/32-bit 8 位, 带 [dim] 灰色标记.
        """
        dbg = make_test_dbg(prog_cnt=TEST_PROG_PA)
        # C.NOP = 0x0001 (16-bit 压缩指令)
        c_nop = b"\x01\x00"
        dbg._emu.load_code(TEST_PROG_PA, c_nop)
        result = dbg._fetch_and_disasm(TEST_PROG_PA)
        assert result is not None
        raw_hex, asm = result
        # 反汇编结果: 压缩指令显示 4 位十六进制指令值
        assert raw_hex == "0001", f"压缩指令 hex 应为 0001, 实际: {raw_hex}"

    def test_compressed_raw_hex_masked_to_16bit(self):
        """压缩指令 raw_hex 应掩码到低 16 位, 不混入后续指令字节.

        当 4 字节读取包含压缩指令 + 后续指令字节时,
        raw_hex 应只显示压缩指令的 2 字节 (4 hex digits).
        例如 c.addi16sp (0x7159) 后跟 c.sdsp (0xf486),
        4 字节为 0xf4867159, raw_hex 应为 "7159" 而非 "f4867159".
        """
        dbg = make_test_dbg(prog_cnt=TEST_PROG_PA)
        # C.ADDI16SP sp, -112 编码 0x7159 后跟 C.SDSP x1, 104(sp) 编码 0xf486
        # 4 字节 little-endian: 59 71 86 f4 -> int = 0xf4867159
        code = b"\x59\x71\x86\xf4"
        dbg._emu.load_code(TEST_PROG_PA, code)
        result = dbg._fetch_and_disasm(TEST_PROG_PA)
        assert result is not None
        raw_hex, asm = result
        assert len(raw_hex) == 4, (
            f"压缩指令 hex 应为 4 位, 实际 {len(raw_hex)} 位: {raw_hex}"
        )
        assert raw_hex == "7159", f"应为 7159 (仅 C.ADDI16SP), 实际: {raw_hex}"
        assert "c.addi16sp" in asm.lower(), f"应为 C.ADDI16SP, 实际: {asm}"

    def test_32bit_raw_hex_unmasked_8_digits(self):
        """32-bit 指令 raw_hex 应显示完整 8 位十六进制."""
        dbg = make_test_dbg(prog_cnt=TEST_PROG_PA)
        # ADDI x2, x2, -112 (32-bit) = 0xf9010113
        code = b"\x13\x01\x01\xf9"
        dbg._emu.load_code(TEST_PROG_PA, code)
        result = dbg._fetch_and_disasm(TEST_PROG_PA)
        assert result is not None
        raw_hex, _ = result
        assert len(raw_hex) == 8, (
            f"32-bit 指令 hex 应为 8 位, 实际 {len(raw_hex)} 位: {raw_hex}"
        )
        assert raw_hex == "f9010113", f"应为 f9010113, 实际: {raw_hex}"


class TestCountInstrsBetween:
    def test_start_outside_ram_returns_none(self):
        """起始地址不在主存内时距离无法确定."""
        dbg, _, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        assert dbg._count_instrs_between(HOLE_PA, RAM_BASE + RAM_SIZE) is None

    def test_counts_mixed_compressed_and_full_instructions(self):
        dbg, emu, _ = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(CODE_PA, b"\x01\x00" + NOP)  # c.nop + nop = 6 字节
        assert dbg._count_instrs_between(CODE_PA, CODE_PA + 6) == 2


class TestCmdDisasm:
    def test_unresolvable_address_reports_error(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.cmd_disasm("nowhere")
        assert "无法解析地址" in buf.getvalue()

    def test_instruction_count_out_of_range_reports_error(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.cmd_disasm("0x1000", "0")
        assert "1-512" in buf.getvalue()

    def test_address_beyond_rv64_reports_error(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg._image = _fw_image(symbols={"huge": 0xFFFF_FFFF_FFFF_FFF0})
        dbg._load_offset = 0x20
        dbg.cmd_disasm("huge")
        assert "超出 RV64 范围" in buf.getvalue()

    def test_odd_address_is_aligned_with_warning(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.cmd_disasm(hex(CODE_PA + 1), "1")
        assert "对齐" in buf.getvalue()

    def test_symbol_scope_line_is_printed_once(self):
        dbg, _, buf = _sym_dbg()
        dbg.cmd_disasm(hex(CODE_PA), "2")
        out = buf.getvalue()
        assert "k_main" in out
        assert out.count("k_main") == 1

    def test_scope_line_carries_segment_name(self):
        segment = FirmwareSegment(
            vaddr=CODE_PA, data=b"", memsz=0x1000, name=".text"
        )
        image = _fw_image(segments=[segment])
        dbg, _, buf = _sym_dbg()
        dbg._image = image
        dbg.cmd_disasm(hex(CODE_PA), "1")
        out = buf.getvalue()
        assert ".text" in out and "k_main" in out

    def test_terminator_at_reference_pc_ends_step_advance(self):
        """分支指令之后不再给出相对步数, 且基准步数不再前移."""
        dbg, emu, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        emu.bus.write(CODE_PA, JAL_ZERO + NOP)
        dbg.hart.pc = CODE_PA
        dbg.cmd_disasm(hex(CODE_PA), "2")
        assert "─" * 8 in buf.getvalue()
        assert dbg._disasm_base_step is None

    def test_forward_count_outside_ram_reports_unknown(self):
        """PC 不在 RAM 内且低于反汇编地址: 距离无法确定, 不显示步数."""
        dbg, _, buf = _code_dbg()
        dbg.hart.pc = 0
        dbg.cmd_disasm(hex(CODE_PA), "2")
        assert dbg._disasm_base_step is None
        assert "+" not in buf.getvalue().split("\n", 1)[1]

    def test_backward_count_outside_ram_reports_unknown(self):
        """PC 高于反汇编地址且不在 RAM 内: 距离无法确定."""
        dbg, _, _ = _code_dbg()
        dbg.hart.pc = HOLE_PA
        dbg.cmd_disasm(hex(CODE_PA), "1")
        assert dbg._disasm_base_step is None

    def test_relative_step_prefix_before_terminator(self):
        dbg, _, buf = _code_dbg()
        dbg.hart.pc = CODE_PA
        dbg.cmd_disasm(hex(CODE_PA + 8), "2")
        assert "+2" in buf.getvalue()

    def test_continue_from_next_address_keeps_step_base(self):
        dbg, _, _ = _code_dbg()
        dbg.cmd_disasm(hex(CODE_PA), "2")
        assert dbg._disasm_next_addr == CODE_PA + 8
        base = dbg._disasm_base_step
        dbg.cmd_disasm(hex(dbg._disasm_next_addr), "2")
        assert dbg._disasm_next_addr == CODE_PA + 16
        assert base == 2

    def test_read_window_is_not_cut_mid_instruction(self):
        """读取窗口长度为请求条数的四倍, 窗口内不会出现半个指令.

        窗口长为 4*inst_count, 而进入循环的每次迭代至多推进 4 字节, 且循环在
        收集到 inst_count 条时结束, 故已消费字节数不超过 4*(inst_count-1),
        剩余字节数不小于 4, 不小于任何一条指令的长度.
        """
        dbg, emu, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        cut_code = b"\x01\x00" * 3 + JAL_ZERO  # 三条压缩指令 + 一条四字节指令
        emu.bus.write(CODE_PA, cut_code)
        dbg.hart.pc = CODE_PA
        dbg.cmd_disasm(hex(CODE_PA), "2")
        out = buf.getvalue()
        assert "截断" not in out
        assert dbg._disasm_next_addr == CODE_PA + 4

    def test_image_symbol_address_is_disassembled(self):
        dbg, emu, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA,
            is_code_loaded=False,
            image=_fw_image(symbols={"main": CODE_PA}),
        )
        emu.bus.write(CODE_PA, NOP)
        dbg.cmd_disasm("main", "1")
        assert "00000013" in buf.getvalue()

    def test_disasm_default(self):
        dbg = make_test_dbg()
        # 在 0x1000 有 NOP
        dbg.cmd_disasm("0x1000")

    def test_disasm_custom_length(self):
        dbg = make_test_dbg()
        dbg.cmd_disasm("0x1000", "32")

    def test_disasm_invalid_addr(self):
        dbg = make_test_dbg()
        dbg.cmd_disasm("bad")

    def test_disasm_negative_addr(self):
        dbg = make_test_dbg()
        dbg.cmd_disasm("-1")

    def test_disasm_addr_overflow(self):
        dbg = make_test_dbg()
        dbg.cmd_disasm("1234567890123456789012345789")

    def test_disasm_sets_next_addr(self):
        dbg = make_test_dbg(prog_cnt=TEST_PROG_PA)
        dbg._disasm_next_addr = None
        dbg.cmd_disasm(hex(TEST_PROG_PA), "32")
        assert dbg._disasm_next_addr is not None

    def test_disasm_zero_length(self):
        dbg = make_test_dbg()
        dbg.cmd_disasm("0x1000", "0")  # 报错

    def test_count_instrs_non_ram_addr_returns_none(self):
        """非 RAM 地址 (MMIO/空洞) 距离无法确定, 返回 None 且不做遍历."""
        dbg = make_test_dbg()
        # 0x10000000 是 UART MMIO, 不在 RAM 范围内
        assert dbg._count_instrs_between(0x10000000, 0x10000100) is None

    def test_count_instrs_iteration_limit_returns_none(self):
        """遍历条数超过扫描上限时停止遍历并返回 None."""
        dbg = make_test_dbg(ram_size=0x200000)  # 2 MiB RAM
        # RAM 范围内的大区间, 指令条数超过扫描上限
        ram_base = dbg._emu.bus.ram_base
        result = dbg._count_instrs_between(ram_base, ram_base + 0x100000)
        assert result is None

    def test_disasm_far_from_ref_no_hang(self):
        """ref_pc 与 disasm 地址相距甚远时不挂死, 且不显示步数."""
        dbg = make_test_dbg()
        dbg._disasm_ref_pc = 0x80000000  # kernel 入口
        dbg.cmd_disasm("0x10000000", "32")  # UART 地址: 远在 ref_pc 之上
        # 到达这里即通过
        assert dbg._disasm_base_step is None

    def test_count_instrs_empty_range(self):
        """start >= end 时返回 0."""
        dbg = make_test_dbg()
        assert dbg._count_instrs_between(0x80001000, 0x80001000) == 0
        assert dbg._count_instrs_between(0x80002000, 0x80001000) == 0

    def test_disasm_step_accumulates_through_negative(self):
        """Enter 重复时负步数也累积推进, 抵达 ref_pc 后正确显示 +N."""
        dbg = make_test_dbg()
        # 将 hart PC 设在较远处, 从 ref_pc 之前开始 disasm
        dbg.hart.pc = 0x80001000

        # 第一段: ref_pc 之前, 写入 4 条 nop
        for off in range(0, 16, 4):
            dbg._emu.bus.write(0x80000FF0 + off, b"\x13\x00\x00\x00")
        dbg.cmd_disasm("0x80000ff0", "4")
        step_after_first = dbg._disasm_base_step
        # 4 条 nop 之后步数到达 ref_pc, next_base 应为 0
        assert step_after_first <= 0, (
            f"ref_pc 之前 base_step 应 <=0, 实际 {step_after_first}"
        )

        # 模拟 Enter 重复: 推进到 ref_pc 所在块
        dbg._disasm_next_addr = 0x80001000
        dbg._emu.bus.write(0x80001000, b"\x13\x00\x00\x00" * 4)
        dbg.cmd_disasm(hex(dbg._disasm_next_addr), "4")
        step_after_second = dbg._disasm_base_step
        # Enter 重复后, ref_pc 已过, 步数应为正
        assert step_after_second > 0, (
            f"过 ref_pc 后 base_step 应为正, 实际 {step_after_second}"
        )

    def test_disasm_odd_addr_auto_aligns(self):
        """非 2-字节对齐地址自动向下对齐并警告."""
        dbg = make_test_dbg()
        # 写入已知指令以便反汇编
        dbg._emu.bus.write(0x80000FF0, b"\x13\x00\x00\x00" * 4)
        # 奇数地址
        dbg.cmd_disasm("0x80000ff1", "16")
        # 不应挂死, 且 _disasm_next_addr 应从对齐后的地址计算
        assert dbg._disasm_next_addr is not None
        # 对齐后应从 0x80000FF0 开始, next_addr >= 0x80000FF0 + 4*nop
        assert dbg._disasm_next_addr >= 0x80000FF0 + 4, (
            f"应从对齐地址开始反汇编, next_addr=0x{dbg._disasm_next_addr:x}"
        )

    def test_disasm_aligned_addr_no_warning(self):
        """对齐地址不应触发警告."""
        dbg = make_test_dbg()
        dbg._emu.bus.write(0x80001000, b"\x13\x00\x00\x00" * 4)
        dbg.cmd_disasm("0x80001000", "16")
        # 正常完成
        assert dbg._disasm_next_addr is not None

    def test_disasm_always_uses_physical_address(self):
        """disasm 始终直读物理地址 (即使 MMU 使能)."""
        dbg = make_test_dbg(ram_size=0x200000)
        hart = dbg.hart
        bus = dbg._emu.bus

        # 在 PA 0x80010000 写入两条已知指令: NOP + ADDI a0,a0,1
        target_pa = 0x80010000
        code = (
            b"\x13\x00\x00\x00"  # nop
            b"\x13\x05\x15\x00"  # addi a0, a0, 1
        )
        bus.write(target_pa, code)

        # 切换到 S 模式并启用 Sv39 MMU
        hart.mode = RiscvMode.S
        hart.satp_val = (8 << 60) | 0x100  # 任意 root PPN, 不影响 PA 直读

        # disasm 物理地址: 直接读 PA, 不翻译
        dbg.cmd_disasm(hex(target_pa), "2")

        # 验证下一条地址: 两条 4 字节指令 = 8 字节后
        assert dbg._disasm_next_addr is not None
        assert dbg._disasm_next_addr == target_pa + 8, (
            f"disasm PA: next_addr=0x{dbg._disasm_next_addr:x}, "
            f"期望 0x{target_pa + 8:x}"
        )

    def test_disasm_mmu_bare_falls_back_to_physical(self):
        """Bare 模式下 disasm 直接使用物理地址 (无翻译)."""
        dbg = make_test_dbg(prog_cnt=TEST_PROG_PA)
        # 在 TEST_PROG_PA 处写两条指令
        dbg._emu.bus.write(TEST_PROG_PA, b"\x13\x00\x00\x00\x13\x05\x15\x00")
        dbg.hart.satp_val = 0  # Bare
        dbg.cmd_disasm(hex(TEST_PROG_PA), "2")
        # 两条 4 字节指令, next_addr 应在 TEST_PROG_PA + 8
        assert dbg._disasm_next_addr == TEST_PROG_PA + 8

    def test_vdisasm_2mib_megapage_ppn_to_pa(self):
        """vdisasm 在 2 MiB 超级页下正确计算 VA->PA.

        验证两项修复:
        1. PPN 掩码 9-bit (∼0x1FF) 而非 10-bit (∼0x3FF): bit 9 保留.
        2. sv39_walk 返回 PPN, 调用方必须计算 PA = (ppn << 12) | page_off.
        """
        dbg = make_test_dbg(ram_size=0x400000)
        hart = dbg.hart
        bus = dbg._emu.bus

        # 2 MiB 超级页: L1 指针指向 L2 大页叶, PPN 的 bit 9 为 1
        target_va_2m = 0x200000  # VA 在 2 MiB 对齐边界
        vpn2 = (target_va_2m >> 30) & 0x1FF
        vpn1 = (target_va_2m >> 21) & 0x1FF  # 2 MiB 页: L2 索引为 vpn1

        def _write_pte(pa, ppn, **flags):
            pte = PTE()
            pte.ppn = ppn & 0xF_FFFF_FFFF
            for f, v in flags.items():
                setattr(pte, f, v)
            bus.write(pa, pte.to_int().to_bytes(8, "little"))

        # L1: 指针 -> L2 页表
        _write_pte(TEST_PT_L1_BASE + vpn2 * 8, TEST_PT_L2_BASE >> 12, v=True)
        # L2: 2 MiB 大页叶, PPN=0x80200, bit 9 为 1, bits[8:0] 全为 0
        mega_ppn = 0x80200
        _write_pte(
            TEST_PT_L2_BASE + vpn1 * 8, mega_ppn, v=True, r=True, w=True, x=True
        )

        # 在映射目标 PA 处写入两条已知指令
        target_pa = 0x80200000
        # nop + addi a0,a0,1
        bus.write(target_pa, b"\x13\x00\x00\x00\x13\x05\x15\x00")

        hart.mode = RiscvMode.S
        hart.satp_val = (8 << 60) | (TEST_PT_L1_BASE >> 12)
        hart.dtlb.flush_all()
        hart.itlb.flush_all()

        # vdisasm 经 _try_read_va_forced 与 sv39_walk,
        # PA 由 ppn << 12 | off 算出
        dbg.cmd_vdisasm(hex(target_va_2m), "2")

        # 验证 next_addr 正确 (两条 4 字节指令, 共 8 字节)
        assert dbg._vdisasm_next_addr is not None
        assert dbg._vdisasm_next_addr == target_va_2m + 8, (
            f"vdisasm 2M: next_addr=0x{dbg._vdisasm_next_addr:x}, "
            f"期望 0x{target_va_2m + 8:x}"
        )

    def test_vdisasm_ppn_not_pa(self):
        """sv39_walk 返回 PPN 而非 PA: vdisasm 必须经 << 12 | offset 换算.

        若调用方将 sv39_walk 的第二个返回值当作 PA 直接使用,
        读出的物理地址会少 12 个 bit, 读到全零或错误数据.
        """
        dbg = make_test_dbg(ram_size=0x200000)
        hart = dbg.hart
        bus = dbg._emu.bus

        # 在 PA 0x80005000 写入 NOP (与映射的 PPN 差 12 bit 位移)
        target_pa = 0x80005000
        bus.write(target_pa, b"\x13\x00\x00\x00")  # nop

        target_va_4k = 0x5000
        vpn2 = (target_va_4k >> 30) & 0x1FF
        vpn1 = (target_va_4k >> 21) & 0x1FF
        vpn0 = (target_va_4k >> 12) & 0x1FF

        def _write_pte(pa, ppn, **flags):
            pte = PTE()
            pte.ppn = ppn & 0xF_FFFF_FFFF
            for f, v in flags.items():
                setattr(pte, f, v)
            bus.write(pa, pte.to_int().to_bytes(8, "little"))

        _write_pte(TEST_PT_L1_BASE + vpn2 * 8, TEST_PT_L2_BASE >> 12, v=True)
        _write_pte(TEST_PT_L2_BASE + vpn1 * 8, TEST_PT_L3_BASE >> 12, v=True)
        _write_pte(
            TEST_PT_L3_BASE + vpn0 * 8,
            target_pa >> 12,
            v=True,
            r=True,
            w=True,
            x=True,
        )

        hart.mode = RiscvMode.S
        hart.satp_val = (8 << 60) | (TEST_PT_L1_BASE >> 12)
        hart.dtlb.flush_all()
        hart.itlb.flush_all()

        # 直接调 sv39_walk: 返回 PPN, 不是 PA
        root_ppn = satp_root_ppn(hart.satp_val)
        assert hart.mem_read_phy is not None
        ok, ppn, _perm, _ps = sv39_walk(
            root_ppn, target_va_4k, hart.mem_read_phy
        )
        assert ok, "sv39_walk 应成功"
        # PPN != PA: 若调用方把 PPN 当 PA 用, 会读到错误地址
        page_off = target_va_4k & 0xFFF
        actual_pa = (ppn << 12) | page_off
        assert actual_pa == target_pa, (
            f"PA 计算错误: ppn=0x{ppn:x}, 正确 PA=0x{target_pa:x}, "
            f"若把 PPN 当 PA 则会得到 0x{ppn:x}"
        )
        # 关键回归: PPN 本身 != 目标物理地址 (差异超过页内偏移)
        assert ppn != target_pa, (
            f"PPN=0x{ppn:x} 不应等于目标 PA=0x{target_pa:x}; "
            f"sv39_walk 返回的是 PPN, 调用方必须 << 12 | offset"
        )


class TestCmdVdisasm:
    def test_unresolvable_address_reports_error(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.cmd_vdisasm("nowhere")
        assert "无法解析地址" in buf.getvalue()

    def test_instruction_count_out_of_range_reports_error(self):
        dbg, _, buf = _vdasm_dbg()
        dbg.cmd_vdisasm(hex(VA_DATA), "0")
        assert "1-512" in buf.getvalue()

    def test_address_beyond_rv64_reports_error(self):
        dbg, _, buf = _vdasm_dbg()
        dbg._image = _fw_image(symbols={"huge": 0xFFFF_FFFF_FFFF_FFF0})
        dbg._load_offset = 0x20
        dbg.cmd_vdisasm("huge")
        assert "超出 RV64 范围" in buf.getvalue()

    def test_bare_mode_reports_error(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.cmd_vdisasm(hex(DATA_PA), "1")
        assert "Bare 模式" in buf.getvalue()

    def test_pa_to_va_reverse_lookup_restores_virtual_address(self):
        """以物理地址提交时经 _pa_to_va 反查回虚地址再遍历页表."""
        dbg, _, buf = _vdasm_dbg()
        dbg._pa_to_va = {DATA_PA: VA_DATA}
        dbg.cmd_vdisasm(hex(DATA_PA), "1")
        assert "00000013" in buf.getvalue()

    def test_odd_address_is_aligned_with_warning(self):
        dbg, _, buf = _vdasm_dbg()
        dbg.cmd_vdisasm(hex(VA_DATA + 1), "1")
        assert "对齐" in buf.getvalue()

    def test_missing_memory_backend_reports_error(self):
        dbg, _, buf = _vdasm_dbg()
        dbg.hart.mem_read_phy = None
        dbg.cmd_vdisasm(hex(VA_DATA), "1")
        assert "内存后端未挂载" in buf.getvalue()

    def test_unmapped_va_reports_page_fault(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        _enable_sv39(dbg.hart)
        dbg.cmd_vdisasm(hex(VA_DATA), "1")
        assert "页表翻译失败" in buf.getvalue()

    def test_symbol_scope_line_is_printed(self):
        dbg, _, buf = _vdasm_dbg()
        dbg._sym_symbols = {"k_main": VA_DATA}
        dbg._sym_ranges = []
        dbg.cmd_vdisasm(hex(VA_DATA), "2")
        assert "k_main" in buf.getvalue()

    def test_terminator_instruction_is_underlined(self):
        dbg, _, buf = _vdasm_dbg(JAL_ZERO + NOP)
        dbg.cmd_vdisasm(hex(VA_DATA), "2")
        assert "─" * 8 in buf.getvalue()

    def test_read_window_is_not_cut_mid_instruction(self):
        """读取窗口长度为请求条数的四倍, 循环在收满条数或读完窗口时结束."""
        dbg, _, buf = _vdasm_dbg(b"\x01\x00" * 3 + JAL_ZERO)
        dbg.cmd_vdisasm(hex(VA_DATA), "2")
        out = buf.getvalue()
        assert "截断" not in out
        assert dbg._vdisasm_next_addr == VA_DATA + 4

    def test_reference_pc_is_marked(self):
        dbg, _, buf = _vdasm_dbg()
        dbg.hart.pc = VA_DATA
        dbg.cmd_vdisasm(hex(VA_DATA), "2")
        assert "pc ->" in buf.getvalue()


class TestShowVaMappingHeader:
    def test_walk_on_tlb_miss_then_hit(self):
        """首次遍历填充 TLB, 第二次由 TLB 命中取出 ppn 与权限位."""
        dbg, emu, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        _map_page(emu.bus, VA_DATA, DATA_PA, r=True)
        _enable_sv39(dbg.hart)
        dbg._show_va_mapping_header(VA_DATA, 4)
        first = buf.getvalue()
        assert f"VA 0x{VA_DATA:016x} -> PA 0x{DATA_PA:016x}" in first
        # 遍历成功后 TLB 命中, 输出内容不变
        dbg._show_va_mapping_header(VA_DATA, 4)
        assert (
            buf.getvalue().count(f"VA 0x{VA_DATA:016x} -> PA 0x{DATA_PA:016x}")
            == 2
        )

    def test_perm_letters_come_from_pte_bits(self):
        """权限字母取自 PTE 的 R/W/X/U 位, 不按下标推断."""
        dbg, emu, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        _map_page(emu.bus, VA_DATA, DATA_PA, r=True, w=True)
        _enable_sv39(dbg.hart)
        dbg._show_va_mapping_header(VA_DATA, 4)
        assert "[rw-s]" in buf.getvalue()

    def test_unmapped_page_is_reported_as_missing(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        _enable_sv39(dbg.hart)
        dbg._show_va_mapping_header(VA_DATA, 4)
        assert "缺页" in buf.getvalue()

    def test_missing_memory_backend_is_reported(self):
        dbg, _, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        dbg.hart.mem_read_phy = None
        dbg._show_va_mapping_header(VA_DATA, 4)
        assert "内存后端未挂载" in buf.getvalue()

    def test_size_spanning_two_pages_reports_both(self):
        """起始地址在页内偏移 0x800 处, 4096 字节的区间跨过页边界."""
        dbg, emu, buf = make_test_dbg_buffered(
            prog_cnt=CODE_PA, is_code_loaded=False
        )
        next_pa = DATA_PA + 0x1000
        _map_page(emu.bus, VA_DATA, DATA_PA, r=True, w=True, x=True, u=True)
        _map_page(emu.bus, VA_DATA + 0x1000, next_pa, r=True)
        _enable_sv39(dbg.hart)
        dbg._show_va_mapping_header(VA_DATA + 0x800, 4096)
        out = buf.getvalue()
        assert f"VA 0x{VA_DATA:016x} -> PA 0x{DATA_PA:016x}" in out
        assert f"VA 0x{VA_DATA + 0x1000:016x} -> PA 0x{next_pa:016x}" in out
