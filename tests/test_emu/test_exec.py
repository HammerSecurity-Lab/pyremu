#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""执行循环、状态导出、访存与边界条件."""

import pytest

from pyremu.emulator import Emulator


class TestEmulatorExecution:
    """执行循环."""

    def test_step_executes_all_harts(self):
        """step() 每个 hart 执行一条指令."""
        emu = Emulator(
            harts_num=4,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=0x2000,
        )
        # 载入 NOP 指令 (ADDI x0, x0, 0 = 0x00000013)
        emu.load_code(0x1000, b"\x13\x00\x00\x00")
        initial_pc = emu.harts[0].pc
        executed = emu.step()
        assert executed == 4
        # 每条指令后 PC 应 +4
        for h in emu.harts:
            assert h.pc == initial_pc + 4

    def test_pc_advances_per_step(self):
        """每条 ADDI x0,x0,0 后 PC 推进 4 字节."""
        emu = Emulator(
            harts_num=1,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=0x2000,
        )
        # 载入多条 NOP 保证有足够的指令
        emu.load_code(0x1000, b"\x13\x00\x00\x00" * 10)
        assert emu.harts[0].pc == 0x1000
        emu.step()
        assert emu.harts[0].pc == 0x1004
        emu.step()
        assert emu.harts[0].pc == 0x1008

    def test_hart_gpr_write_independent(self):
        """hart 间寄存器独立: hart 0 写 x5, 不影响 hart 1 的 x5."""
        emu = Emulator(
            harts_num=4,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=0x2000,
        )
        # ADDI x5, x10, 0 -> x5 = x10 (每条 hart 的 x10 不同)
        # Instr: imm[11:0]=0, rs1=x10, funct3=000, rd=x5, op=0010011
        instr = (0 << 20) | (10 << 15) | (5 << 7) | 0b0010011
        emu.load_code(0x1000, instr.to_bytes(4, "little"))
        # 各 hart 的 x10 不同
        emu.harts[0].gprs[10] = 0
        emu.harts[1].gprs[10] = 100
        emu.harts[2].gprs[10] = 200
        emu.harts[3].gprs[10] = 300
        emu.step()
        assert emu.harts[0].gprs[5] == 0
        assert emu.harts[1].gprs[5] == 100
        assert emu.harts[2].gprs[5] == 200
        assert emu.harts[3].gprs[5] == 300

    def test_read_gpr_by_name(self):
        """Hart.read_gpr_by_name 按名称/别名查找 GPR."""
        emu = Emulator()
        h = emu.harts[0]
        h.write_gpr(10, 0x1234_5678_9ABC)
        # 按 x 编号
        assert h.read_gpr_by_name("x10") == 0x1234_5678_9ABC
        # 按 ABI 别名
        assert h.read_gpr_by_name("a0") == 0x1234_5678_9ABC
        # zero 永远为 0
        assert h.read_gpr_by_name("zero") == 0
        assert h.read_gpr_by_name("x0") == 0
        # 不存在 -> 0
        assert h.read_gpr_by_name("nonexistent") == 0

    def test_read_csr_by_name(self):
        """Hart.read_csr_by_name 按名称查找 CSR."""
        emu = Emulator()
        h = emu.harts[0]
        # mtvec 默认值 0
        assert h.read_csr_by_name("mtvec") == 0
        # 写 CSR 后读取
        h.csrs["mtvec"].val = 0x378
        assert h.read_csr_by_name("mtvec") == 0x378
        # mstatus: UXL 与 SXL 为只读派生位, 读出值含两个字段的 2
        h.csrs["mstatus"].val = 0x1800
        expected = 0x1800 | (2 << 32) | (2 << 34)
        assert h.read_csr_by_name("mstatus") == expected
        # 不存在 -> 0
        assert h.read_csr_by_name("nonexistent") == 0


class TestEmulatorState:
    """状态导出."""

    def test_dump_hart_regs(self):
        """dump_hart_regs 导出关键状态."""
        emu = Emulator(harts_num=2, prog_cnt=0x80000000)
        regs = emu.dump_hart_regs(0)
        assert regs["hart_id"] == 0 and regs["pc"] == 0x80000000
        assert "x0" in regs["gprs"] and "x31" in regs["gprs"]

    def test_mem_hexdump(self):
        """mem_hexdump 输出格式化 hex 字符串."""
        emu = Emulator(harts_num=1)
        emu.bus.write(0x1000, b"Hello, RISC-V!")
        dump = emu.mem_hexdump(0x1000, 14)
        assert "Hello, RISC-V!" in dump
        assert "1000" in dump


class TestEmulatorStoreMemory:
    """通过 hart 执行 store 指令写入物理内存.

    验证完整的 store 路径: exec_instr -> handle_st -> _mem_write ->
    _translate_full -> mem_write_phy -> Bus.write -> RAM/L2。
    这是对 #sw-not-writing-to-ram 的回归测试。
    """

    RAM_BASE = 0x8000_0000  # 默认 DRAM 基址

    @pytest.fixture
    def emu(self) -> Emulator:
        return Emulator(harts_num=1)

    def test_sw_in_ram_range(self, emu):
        """SW 写入 RAM 范围内的地址, 应能通过 Bus 读回."""
        h = emu.harts[0]
        # sp 指向 RAM 内
        h.gprs[2] = self.RAM_BASE + 0x1000  # sp
        h.gprs[1] = 0xCAFE_BABE  # ra (x1)

        # sw x1, 0(x2):  opcode=0100011 funct3=010 rs2=1 rs1=2 imm=0
        instr = (0 << 25) | (1 << 20) | (2 << 15) | (2 << 12) | (0x23)
        h.exec_instr(instr)

        data = emu.bus.read(self.RAM_BASE + 0x1000, 4)
        assert data == b"\xbe\xba\xfe\xca", (
            f"SW 写入失败: 期望 b'\\xbe\\xba\\xfe\\xca', 实际 {data.hex()}"
        )

    def test_sw_multiple_stores(self, emu):
        """连续 SW 写入不同偏移, 数据不互相覆盖."""
        h = emu.harts[0]
        base = self.RAM_BASE + 0x2000
        h.gprs[2] = base  # sp
        h.gprs[8] = 0xAAAA_BBBB  # s0
        h.gprs[9] = 0xCCCC_DDDD  # s1

        # sw s0, 0(sp)
        instr0 = (0 << 25) | (8 << 20) | (2 << 15) | (2 << 12) | (0x23)
        h.exec_instr(instr0)
        # sw s1, 4(sp)
        instr1 = (0 << 25) | (9 << 20) | (2 << 15) | (2 << 12) | (0x23)
        # 手动构造 imm=4: bit 7=1, bits 8-11=0, bits 25-31=0
        instr1 = (
            (0 << 25) | (9 << 20) | (2 << 15) | (2 << 12) | (4 << 7) | (0x23)
        )
        h.exec_instr(instr1)

        data = emu.bus.read(base, 8)
        assert data[:4] == b"\xbb\xbb\xaa\xaa", f"偏移 0: {data[:4].hex()}"
        assert data[4:8] == b"\xdd\xdd\xcc\xcc", f"偏移 4: {data[4:8].hex()}"

    def test_sd_doubleword_store(self, emu):
        """SD 写入 8 字节, 验证双字 store 的 PMA."""
        h = emu.harts[0]
        addr = self.RAM_BASE + 0x3000
        h.gprs[2] = addr  # sp
        h.gprs[1] = 0xDEAD_BEEF_CAFE_BABE  # ra

        # sd x1, 0(x2): opcode=0100011 funct3=011 rs2=1 rs1=2 imm=0
        instr = (0 << 25) | (1 << 20) | (2 << 15) | (3 << 12) | (0x23)
        h.exec_instr(instr)

        data = emu.bus.read(addr, 8)
        expected = (0xDEAD_BEEF_CAFE_BABE).to_bytes(8, "little")
        assert data == expected, (
            f"SD 写入失败: 期望 {expected.hex()}, 实际 {data.hex()}"
        )

    def test_store_at_ram_base_edge(self, emu):
        """SW 写入 RAM 基址 (ram_base) 边界, 确保不越界."""
        h = emu.harts[0]
        # 恰好从 ram_base 开始
        h.gprs[2] = self.RAM_BASE
        h.gprs[1] = 0x1234_5678
        instr = (0 << 25) | (1 << 20) | (2 << 15) | (2 << 12) | (0x23)
        h.exec_instr(instr)
        assert emu.bus.read(self.RAM_BASE, 4) == b"\x78\x56\x34\x12"


class TestStepEdgeCases:
    """step() 的边界行为."""

    def test_halted_hart_is_skipped(self):
        """已停止的 hart 在 step() 中被跳过."""
        emu = Emulator(
            harts_num=2,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=0x2000,
        )
        emu.load_code(0x1000, b"\x13\x00\x00\x00" * 10)
        emu.harts[0]._halted = True
        executed = emu.step()
        # 仅 hart 1 执行了
        assert executed == 1
        assert emu.harts[0].pc == 0x1000  # 跳过的 hart PC 未变
        assert emu.harts[1].pc == 0x1004  # 正常执行的 hart PC+4

    def test_not_implemented_error_delivers_ill_instr(self):
        """未实现的操作码触发 IllInstr 陷态, hart 不崩溃."""
        emu = Emulator(
            harts_num=1,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=0x2000,
        )
        # 构造一个未实现的自定义 opcode (bits[1:0]=11 保证 32-bit 编码)
        bad_instr = 0x7F | (10 << 7) | (10 << 15) | (10 << 20)
        emu.load_code(0x1000, bad_instr.to_bytes(4, "little"))
        h = emu.harts[0]
        h.csrs["mtvec"].val = 0x80000000  # 设置 trap handler
        emu.step()
        # 应投递 IllInstr 后跳转到 mtvec
        assert h.pc == 0x80000000
        assert (h.mcause_val & 0x7FFF_FFFF_FFFF_FFFF) == 2  # IllInstr
