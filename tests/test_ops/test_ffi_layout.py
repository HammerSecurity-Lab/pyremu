#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""FFI 结构布局、状态编组与设备状态的跨轮同步."""

from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import threading
import time

import pytest

from pyremu.configs_gen import CPU_FREQ_HZ
from pyremu.core.hart import RatifiedHartAttrs, RiscvMode
from pyremu.emu.hart import Hart
from pyremu.emulator import Emulator, RunStopReason
from pyremu.interrupt.imsic import IMSIC
from pyremu.lib import (
    CompressedFields,
    DecodedFields,
    defs_gen,
    HartState,
    InstrToBeExec,
    IsaExtBits,
    loaded_lib,
    TlbEntry,
)
from pyremu.nexus.instr.decode import decode_compressed, decode_fields
from pyremu.nexus.interrupt import ClintInfo, ClintMarshal
from pyremu.utils.isa import ISA_EXT_IDS, isa_ext_list
from pyremu.utils.mask import mask64


class TestDecodeInto:
    """字段结构复用路径."""

    def test_fields_into_reuses_struct(self):
        out = DecodedFields()
        result = decode_fields(0x02A00293, out)
        assert result is out
        assert result.opcode == 0x13
        assert result.rd == 5

        result = decode_fields(0x00100073, out)
        assert result is out
        assert result.opcode == 0x73

    def test_compressed_into_reuses_struct(self):
        out = CompressedFields()
        result = decode_compressed(0x4522, out)
        assert result is out
        assert result.imm == 8


class TestNativeBatchLayout:
    """Python ctypes ↔ Rust repr(C) 结构体布局一致性验证.

    Rust 侧将 TLB 存储为 ``[TlbEntry; 32]`` (array-of-structs).
    若 Python 侧错误地使用分离数组 (如 itlb_vpn, itlb_ppn, ...)
    会造成内存布局不匹配 -> SIGBUS (Bus error).
    这些用例在每次构建后锁死布局合约.
    """

    def test_tlb_entry_size_40(self) -> None:
        assert ctypes.sizeof(TlbEntry) == 40, (
            f"TlbEntry 应为 40 字节, 实际 {ctypes.sizeof(TlbEntry)}B"
        )

    def test_hart_state_8byte_aligned(self) -> None:
        """HartState 必须 8 字节对齐."""
        assert ctypes.sizeof(HartState) % 8 == 0
        assert ctypes.sizeof(HartState) < 65536
        assert ctypes.sizeof(InstrToBeExec) % 8 == 0

    def test_itlb_is_array_of_structs(self) -> None:
        """itlb 确保 array-of-structs 而非 struct-of-arrays.

        struct-of-arrays 会导致 Rust 在 offsetof(itlb[i].ppn) 读到错误数据,
        引发 SIGBUS.
        """
        hs = HartState()
        assert len(hs.tlb.itlb) % 32 == 0
        assert hasattr(hs.tlb.itlb[0], "vpn")
        assert hasattr(hs.tlb.itlb[0], "ppn")
        assert hasattr(hs.tlb.itlb[0], "valid")

    def test_dtlb_is_array_of_structs(self) -> None:
        """dtlb 确保 array-of-structs."""
        hs = HartState()
        assert len(hs.tlb.dtlb) % 32 == 0
        assert hasattr(hs.tlb.dtlb[0], "vpn")
        assert hasattr(hs.tlb.dtlb[0], "ppn")
        assert hasattr(hs.tlb.dtlb[0], "valid")

    def test_isa_ext_bits_layout(self) -> None:
        """扩展能力载荷与组数的布局与 Rust ``state::IsaExtBits`` 相同.

        两侧的组数、载荷宽度与位序任一不符, 引擎读到的开关就会落到其他扩展上.
        此处锁死的偏移与 Rust 侧 ``isa_ext_bits_layout`` 用例相同.
        """
        assert ctypes.sizeof(IsaExtBits) == 40
        assert IsaExtBits.words.offset == 0
        assert IsaExtBits.len.offset == 32
        fields = dict(IsaExtBits._fields_)
        assert ctypes.sizeof(fields["words"]) == 32
        assert fields["len"] is ctypes.c_uint32
        # isa_exts 的完整布局须落在 HartState 内
        extent = (
            HartState.exec.offset
            + defs_gen.HartExecState.isa_exts.offset
            + ctypes.sizeof(IsaExtBits)
        )
        assert extent <= ctypes.sizeof(HartState)

    def test_marshall_isa_exts_writes_bits(self) -> None:
        """平台声明决定载荷中的位, 未声明的扩展保持为 0."""
        declared = "rv64imac_zicsr_zifencei"
        h = Hart(
            id=0,
            ratified_hart_attrs=RatifiedHartAttrs.from_platform(16, declared),
        )
        state = HartState()
        h.marshall_isa_exts(state)
        assert state.exec.isa_exts.len == 1
        present = set(isa_ext_list(declared))
        for name, index in ISA_EXT_IDS.items():
            got = bool(state.exec.isa_exts.words[0] >> index & 1)
            assert got == (name in present)

    def test_marshalled_bits_match_engine(self) -> None:
        """Python 编组出的载荷与加速执行引擎读到的位逐一一致."""
        h = Hart(
            id=0,
            ratified_hart_attrs=RatifiedHartAttrs.from_platform(
                16, "rv64imac_zicsr_zifencei_svadu"
            ),
        )
        state = HartState()
        h.marshall_isa_exts(state)
        has_ext = loaded_lib().isa_ext_bits_has
        addr = ctypes.addressof(state.exec.isa_exts)
        for name, index in ISA_EXT_IDS.items():
            got = bool(has_ext(addr, index))
            assert got == h.ratified_hart_attrs.has_ext(name)

    def test_marshall_to_leaves_isa_exts_untouched(self) -> None:
        """逐轮编组与解组都不写扩展能力.

        扩展能力是平台的静态属性, 只在状态数组分配时写入一次. 若 marshall_to
        恢复为逐轮写入, 该用例中预先置位的位会被平台的取值覆盖.
        """
        h = Hart(
            id=0,
            ratified_hart_attrs=RatifiedHartAttrs.from_platform(16, "rv64i"),
        )
        state = HartState()
        state.exec.isa_exts.words[0] = 1 << ISA_EXT_IDS["sstc"]
        state.exec.isa_exts.len = 1
        h.marshall_to(state)
        h.unmarshall_from(state)
        assert state.exec.isa_exts.words[0] == 1 << ISA_EXT_IDS["sstc"]
        assert state.exec.isa_exts.len == 1


class TestNativePmpSlice:
    """每个 hart 的 PMP 切片步长取该 hart 的实际条目数.

    旧实现按固定 64 项划分切片, 并把每 hart 的条目数报为 64. 配置 16 项时,
    加速执行引擎因此把 pmpaddr16..63 视为已实现, 与 Python 侧实际实现的条目数
    不符; 芯片设备树声明其余条目数时同样错位.
    """

    @pytest.mark.parametrize("entries", [16, 32, 57, 64])
    def test_slice_stride_equals_entry_count(self, entries: int) -> None:
        """切片总长与每 hart 条目数均为配置值; 57 等非 2 的幂同样适用."""
        emu = Emulator(harts_num=2, pmp_entries=entries)
        info = emu._native_marshall_pmp([])
        assert info.num == entries
        assert len(info.cfg) == entries * 2
        assert len(info.addr) == entries * 2

    def test_configured_16_entries_report_16(self) -> None:
        """配置 16 项时引擎看到的条目数为 16, 不再是修复前的 64."""
        emu = Emulator(harts_num=1, pmp_entries=16)
        info = emu._native_marshall_pmp([])
        assert info.num == 16
        assert info.num != 64

    def test_each_hart_slice_is_independent(self) -> None:
        """写入一个 hart 的切片不改变另一个 hart 的切片."""
        emu = Emulator(harts_num=2, pmp_entries=16)
        emu.harts[0].csrs["pmpcfg0"].val = 0x1F
        emu.harts[0]._pmp.invalidate_cache()
        info = emu._native_marshall_pmp([])
        assert info.cfg[0] == 0x1F
        assert info.cfg[16] == 0


@pytest.mark.usefixtures("legacy_plic")
class TestPlicNativeInline:
    """Rust 内联处理 PLIC MMIO 时的数组共享约定.

    claim、complete、enable、threshold 与 priority 的访问由 Rust 在加速
    执行期间内联处理, 不退回 Python 的 MMIO 路径. PLIC 对象持有全部 ctypes
    数组, 引擎与 Python 侧读写同一份存储, marshall 只传递地址; 设备线程经
    ``irq_sink`` 写入 pending 与 level, 保证加速执行期间新设备中断对 Rust
    内联仲裁可见.
    """

    def test_marshall_plic_shares_plic_arrays(self):
        """marshall 返回的数组就是 PLIC 持有的数组, 不做复制."""
        emu = Emulator(harts_num=2)
        plic = emu.interrupts.plic
        assert plic is not None
        plic.priority[10] = 5
        plic.enable[0 * plic.num_enable_words + 0] = 1 << 10
        plic.enable[0 * plic.num_enable_words + 1] = 1 << 1
        plic.enable[1 * plic.num_enable_words + 0] = 1 << 7
        info = emu._native_marshall_plic()
        assert info is not None
        assert info.base == plic.base_addr
        assert info.irqs_num == plic.irqs_num
        assert info.num_contexts == plic.num_contexts
        assert info.priority is plic.priority
        assert info.pending is plic.pending
        assert info.level is plic.level
        assert info.enable is plic.enable
        assert info.threshold is plic.threshold
        assert info.claimed is plic.claimed
        assert info.priority[10] == 5
        nw = plic.num_enable_words
        assert info.enable[0 * nw + 0] & (1 << 10) != 0, (
            "source 10 应落 word 0 bit 10"
        )
        assert info.enable[0 * nw + 1] & (1 << 1) != 0, (
            "source 33 应落 word 1 bit 1"
        )
        assert info.enable[1 * nw + 0] & (1 << 7) != 0, "context 1 source 7"

    def test_claim_and_complete_use_shared_arrays(self):
        """引擎内联 claim/complete 改写的数组就是 PLIC 仲裁读取的数组."""
        emu = Emulator(harts_num=2)
        plic = emu.interrupts.plic
        assert plic is not None
        plic.priority[10] = 5
        plic.enable[0] = 1 << 10
        plic.set_irq(10, True)
        info = emu._native_marshall_plic()
        assert info is not None and info.pending is plic.pending
        # claim: 清 pending 并记录 claimed, 仲裁随即看不到该源
        claimed = int.from_bytes(plic.read(0x200004, 4), "little")
        assert claimed == 10
        assert plic.pending[10] == 0
        assert plic.claimed[0] == 10
        assert plic.level[10] == 1
        assert plic.get_pending_mip(0) & (1 << 11) == 0
        # complete 时电平仍高, 重新置位 pending
        plic.write(0x200004, (10).to_bytes(4, "little"))
        assert plic.claimed[0] == 0
        assert plic.pending[10] == 1
        assert plic.get_pending_mip(0) & (1 << 11) != 0

    def test_irq_sink_write_through(self):
        """设备线程经 irq_sink 写入 PLIC 持有的数组,
        使加速执行期间对 Rust 可见."""
        emu = Emulator(harts_num=2)
        emu.interrupts.sink(25, True)
        assert emu.interrupts.plic.pending[25] == 1
        assert emu.interrupts.plic.level[25] == 1
        emu.interrupts.sink(25, False)
        assert emu.interrupts.plic.pending[25] == 0
        assert emu.interrupts.plic.level[25] == 0

    def test_marshall_plic_none_when_no_plic(self):
        """无 PLIC 时 marshall 返回 None (native 侧回落 MMIO)."""
        emu = Emulator(harts_num=1)
        emu.interrupts.plic = None
        assert emu._native_marshall_plic() is None


class TestClockDecoupling:
    """指令计数时钟模型: mtime 按已执行指令数推进, mcycle 按时钟源推进.

    回归: 旧实现按时钟源 (time.monotonic()) 推进 mtime, 使 mtime 速率与执行
    速度无关: 固件忙等 (rdtime 自旋) 期间 mtime 仍推进, SMP bringup 超时.
    改为 mtime 按指令计数推进 (100 指令 = 1 tick), mcycle 仍按时钟源推进.
    """

    @pytest.fixture
    def nop_emu(self) -> Emulator:
        """单 hart 模拟器, 加载 4096 条 NOP: 无 WFI/ECALL/trap.

        时钟源频率固定为 10 MHz, 使换算结果不随 TIMER_FREQ 变化.
        """
        emu = Emulator(harts_num=1, timebase_freq=10_000_000)
        nops = b"\x13\x00\x00\x00" * 4096  # addi x0, x0, 0
        emu.load_code(0x8000_0000, nops)
        try:
            yield emu
        finally:
            emu.close()

    def test_mtime_advances_per_100_instructions(self, nop_emu):
        """mtime 按指令计数推进: 100 条指令 = 20 tick
        (10 MHz × NS_PER_INSTR=20ns)."""
        emu = nop_emu
        mtime_before = emu.interrupts.clint.get_mtime()
        for _ in range(100):
            emu.step()
        assert emu.interrupts.clint.get_mtime() - mtime_before == 20, (
            "100 条指令应推进 mtime 恰好 20 tick (5 指令/tick)"
        )

    def test_advance_mtime_instr_conversion(self, nop_emu):
        """_advance_mtime_instr 按 timebase_freq*NS_PER_INSTR 换算,
        余数跨调用累积."""
        emu = nop_emu
        mtime_before = emu.interrupts.clint.get_mtime()

        # 5 指令 -> 恰好 1 tick (10 MHz × 20ns/instr)
        emu._advance_mtime_instr(5)
        assert emu.interrupts.clint.get_mtime() - mtime_before == 1

        # 4 指令 -> 0 tick (余数累积 0.8); 再 1 指令 -> 满 1 tick
        emu._advance_mtime_instr(4)
        assert emu.interrupts.clint.get_mtime() - mtime_before == 1
        emu._advance_mtime_instr(1)
        assert emu.interrupts.clint.get_mtime() - mtime_before == 2

    def test_advance_mcycle_clock_source(self, nop_emu, monkeypatch):
        """_advance_mcycle 按时钟源推进 mcycle, 不动 mtime."""
        now_holder = {"t": 100.0}
        monkeypatch.setattr(time, "monotonic", lambda: now_holder["t"])
        emu = nop_emu
        emu._exec.last_clock_sync = 100.0
        cyc_before = emu._exec.cycles
        mtime_before = emu.interrupts.clint.get_mtime()

        now_holder["t"] = 101.0
        emu._advance_mcycle()
        assert emu._exec.cycles - cyc_before == CPU_FREQ_HZ
        assert emu.interrupts.clint.get_mtime() == mtime_before

    def test_marshall_clint_no_mtime_advance(self, nop_emu, monkeypatch):
        """_native_marshall_clint 不按时钟源推进 mtime, 两者解耦."""
        now_holder = {"t": 300.0}
        monkeypatch.setattr(time, "monotonic", lambda: now_holder["t"])
        emu = nop_emu
        emu._exec.last_clock_sync = 300.0
        mtime_before = emu.interrupts.clint.get_mtime()

        now_holder["t"] = 300.5
        info = emu._native_marshall_clint()
        assert emu.interrupts.clint.get_mtime() == mtime_before, (
            "marshall_clint 不得再按时钟源推进 mtime"
        )
        assert info.mtime == mtime_before

    def test_clint_marshall_carries_instr_fraction(self):
        info = ClintInfo(mtime=7, frac=600_000_000)
        marshall = ClintMarshal(info, 1)
        assert marshall.frac.value == 600_000_000
        assert marshall.ctx.mtime_frac == ctypes.addressof(marshall.frac)
        marshall.frac.value = 200_000_000
        marshall.sync_back(info)
        assert info.frac == 200_000_000

    def test_native_clint_passes_instr_fraction(self, nop_emu):
        emu = nop_emu
        emu._exec.mtime_instr_frac = 123_456_789
        info = emu._native_marshall_clint()
        assert info.frac == 123_456_789
        info.frac = 42
        emu._native_unmarshall_clint(info)
        assert emu._exec.mtime_instr_frac == 42

    def test_native_batch_mtime_follows_clock_src(self, nop_emu):
        """加速执行引擎下 mtime 按宿主流逝时间推进.

        普通运行使用虚拟时钟, 客户机定时器按真实时间到期; 指令计数只决定
        执行量, 不再决定 mtime.
        """
        emu = nop_emu
        assert emu._native.hart_states is not None, (
            "回归测试必须走 native batch"
        )
        # 断点设在第 2000 条 NOP 之后, run() 经 native batch 返回
        emu._bp_addrs = [0x8000_0000 + 2000 * 4]
        t0 = time.monotonic()
        emu.run(timeout=15)
        elapsed = time.monotonic() - t0
        assert emu._exec.stop_reason == RunStopReason.BREAKPOINT, (
            f"应命中断点, 实际 reason={emu._exec.stop_reason}"
        )
        assert emu._exec.total_instrs == 2000, (
            f"应恰好执行 2000 条 NOP, 实际 {emu._exec.total_instrs}"
        )
        mtime = emu.interrupts.clint.get_mtime()
        expected = int(elapsed * 10_000_000)
        assert mtime <= expected + 1000, (
            f"mtime 应不超过宿主流逝对应的 {expected + 1000} tick, 实际 {mtime}"
        )

    def test_no_clk_src_leak_on_idle(self, nop_emu):
        """无指令执行时, mtime 不随流逝时间推进 (无实时泄漏).

        回归: 实时/混合模型在空闲批次 instr_delta=0 时仍按真实流逝推进 mtime,
        与 Python 侧 ``_wfi_sleep_if_idle`` 的 clint.tick 实时补偿叠加成
        ~2× real 双倍计数, 重新制造 tick 风暴压力. 修复后空闲期 mtime 静止,
        由 WFI 补偿独占实时源.
        """
        emu = nop_emu
        emu._bp_addrs = [0x8000_0000 + 2000 * 4]
        emu.run(timeout=15)
        assert emu._exec.stop_reason == RunStopReason.BREAKPOINT
        mtime_before = emu.interrupts.clint.get_mtime()
        threading.Event().wait(0.3)  # 无指令执行, 流逝 300ms
        assert emu.interrupts.clint.get_mtime() == mtime_before, (
            "空闲期 mtime 不得随流逝时间推进 (实时泄漏)"
        )


class TestMarshalUnmarshallRoundtrip:
    """marshall_to 与 unmarshall_from 的双向数据完整性验证.

    batch 边界 marshall/unmarshall 是 Python HartWithRegs ↔ Rust HartState
    的唯一数据通道.  若任一字段在往返过程中丢失或损坏, batch 内部的 Rust
    执行会基于错误状态继续运行: 产生静默错误 (如 ld-linux s4=-1 消失).

    本测试覆盖 HartState 中所有非 pad 字段的往返保真度.
    """

    @staticmethod
    def _fresh_hart(hart_id: int = 0) -> Hart:
        """创建一个处于 M 模式的 Hart (__init__ 默认)."""
        return Hart(id=hart_id)

    @staticmethod
    def _roundtrip(hart: Hart) -> Hart:
        """把状态编组后解组到新 hart, 返回新 hart."""
        state = HartState()
        hart.marshall_to(state)
        out = Hart(id=hart.id + 1)
        out.unmarshall_from(state)
        return out

    def test_gpr_all_zero_init(self) -> None:
        """所有 GPR 初始为 0 时往返不变."""
        hart = self._fresh_hart()
        out = self._roundtrip(hart)
        for i in range(32):
            assert out.gprs[i] == 0, f"gprs[{i}] = {out.gprs[i]}, expected 0"

    def test_gpr_fills_pattern_roundtrip(self) -> None:
        """每寄存器写入唯一值后往返不变."""
        hart = self._fresh_hart()
        for i in range(32):
            hart.gprs[i] = mask64(
                i * 0x1111_1111_1111_1111 + 0xDEAD_BEEF_CAFE_BABE
            )
        # x0 写保护: GprFile 应忽略写入
        hart.gprs[0] = 0  # explicitly ensure
        out = self._roundtrip(hart)
        assert out.gprs[0] == 0, "x0 must always be 0"
        for i in range(1, 32):
            expected = mask64(i * 0x1111_1111_1111_1111 + 0xDEAD_BEEF_CAFE_BABE)
            assert out.gprs[i] == expected, (
                f"gprs[{i}] = {out.gprs[i]:#018x}, expected {expected:#018x}"
            )

    def test_s4_negative_one_preserved(self) -> None:
        """s4 (x20) = -1 (0xFFFF_FFFF_FFFF_FFFF) 在往返后必须保持.

        ld-linux 用 s4=-1 作为循环退出哨兵.  若 unmarshall 在某处将其清零
        或截断, BNE s2,s4 将永不退出: 继续迭代到 DT_RELA=7 -> LoadPageFault.
        """
        hart = self._fresh_hart()
        hart.gprs[20] = 0xFFFF_FFFF_FFFF_FFFF  # s4 = -1
        out = self._roundtrip(hart)
        assert out.gprs[20] == 0xFFFF_FFFF_FFFF_FFFF, (
            f"s4 = {out.gprs[20]:#018x}, expected -1"
        )

    def test_gpr_edge_values_roundtrip(self) -> None:
        """GPR 极端值 (0, -1, MAX, 符号位, 交替 bits) 往返不变."""
        hart = self._fresh_hart()
        test_values = {
            1: 0,  # zero
            2: 0xFFFF_FFFF_FFFF_FFFF,  # -1 (ld-linux s4 sentinel)
            3: 0x7FFF_FFFF_FFFF_FFFF,  # max positive signed
            4: 0x8000_0000_0000_0000,  # min negative signed
            5: 0xAAAA_AAAA_AAAA_AAAA,  # alternating bits
            6: 0x5555_5555_5555_5555,  # alternating bits (inverted)
            7: 0x0000_0000_0000_0001,  # 1 (smallest non-zero)
            8: 0x8000_0000_0000_0001,  # sign bit + 1
        }
        for idx, val in test_values.items():
            hart.gprs[idx] = val
        out = self._roundtrip(hart)
        for idx, val in test_values.items():
            assert out.gprs[idx] == val, (
                f"gprs[{idx}] = {out.gprs[idx]:#018x}, expected {val:#018x}"
            )

    @pytest.mark.parametrize(
        "csr_name,val",
        [
            ("mstatus", 0x0000000A00001800),  # MPP=M, SPP=S, FS=1, XS=1
            ("mtvec", 0x80001000),  # vectored M-mode
            ("stvec", 0x80200000),  # direct S-mode
            ("mepc", 0x80001234),
            ("sepc", 0x3FFF_FFFF_F000),
            ("mcause", 0x8000_0000_0000_000D),  # LoadPageFault interrupt
            ("scause", 0x0000_0000_0000_0008),  # EcallFromUmode
            ("mtval", 0x0000_0033D),
            ("stval", 0x3FFF_FFFF_F000),
            ("satp", 0x8000_0000_0001_2345),  # Sv39, PPN=0x12345
            ("mie", 0x888),  # MEIE | SEIE | MTIE
            ("mip", 0x080),  # STIP
            ("medeleg", 0xBEEF),
            ("mideleg", 0xDEAD),
        ],
    )
    def test_csr_roundtrip(self, csr_name: str, val: int) -> None:
        """关键 CSR 往返不变."""
        hart = self._fresh_hart()
        hart.csrs[csr_name].val = val
        out = self._roundtrip(hart)
        actual = out.csrs[csr_name].val
        assert actual == val, (
            f"{csr_name}: {actual:#018x} ≠ expected {val:#018x}"
        )

    def test_unmarshall_keeps_tlb_when_satp_unchanged(self) -> None:
        """satp 往返取值相同时保持既有 TLB 条目."""
        hart = self._fresh_hart()
        hart.satp_val = (8 << 60) | 0x12345
        hart.itlb.insert(0xABC, 0xDEF, 5)
        hart.dtlb.insert(0xABC, 0xDEF, 3)
        state = HartState()
        hart.marshall_to(state)
        hart.unmarshall_from(state)
        assert hart.itlb.lookup(0xABC)[0] is True
        assert hart.dtlb.lookup(0xABC)[0] is True

    def test_unmarshall_flushes_tlb_when_satp_changed(self) -> None:
        """satp 往返取值不同时刷新 TLB."""
        hart = self._fresh_hart()
        hart.satp_val = (8 << 60) | 0x12345
        hart.dtlb.insert(0xABC, 0xDEF, 3)
        state = HartState()
        hart.marshall_to(state)
        state.satp = (8 << 60) | 0x54321
        hart.unmarshall_from(state)
        assert hart.dtlb.lookup(0xABC)[0] is False

    def test_pc_roundtrip(self) -> None:
        hart = self._fresh_hart()
        hart.pc = 0x3FFF_FFFF_3ABA
        out = self._roundtrip(hart)
        assert out.pc == 0x3FFF_FFFF_3ABA

    @pytest.mark.parametrize("mode", [RiscvMode.U, RiscvMode.S, RiscvMode.M])
    def test_mode_roundtrip(self, mode: RiscvMode) -> None:
        hart = Hart(id=0)
        hart.mode = mode
        out = self._roundtrip(hart)
        assert out.mode == mode

    def test_mmu_mode_roundtrip(self) -> None:
        hart = self._fresh_hart()
        hart._mmu_mode = 8  # Sv39
        out = self._roundtrip(hart)
        assert out.mmu_mode == 8

    def test_reservation_roundtrip(self) -> None:
        hart = self._fresh_hart()
        hart._reservation_valid = True
        hart._reservation_addr = 0x8000_1234
        out = self._roundtrip(hart)
        assert out._reservation_valid is True
        assert out._reservation_addr == 0x8000_1234

    def test_reservation_invalid_roundtrip(self) -> None:
        hart = self._fresh_hart()
        hart._reservation_valid = False
        out = self._roundtrip(hart)
        assert out._reservation_valid is False

    def test_waiting_wfi_woken_roundtrip(self) -> None:
        hart = self._fresh_hart()
        hart._waiting = True
        hart._wfi_woken = True
        out = self._roundtrip(hart)
        assert out._waiting is True
        assert out._wfi_woken is True

    def test_halted_roundtrip(self) -> None:
        hart = self._fresh_hart()
        hart._halted = True
        out = self._roundtrip(hart)
        assert out._halted is True

    def test_mdid_pmpsplit_roundtrip(self) -> None:
        hart = self._fresh_hart()
        hart.mdid_val = 5
        hart.pmpsplit_val = 2
        out = self._roundtrip(hart)
        assert out.mdid_val == 5
        assert out.pmpsplit_val == 2
        # 解组须经 setter 同时更新 CSR 镜像: 调试器的 `csr mdid` 从 csrs 读取,
        # 只写缓存值会使加速执行后读到 0.
        assert out.csrs["mdid"].val == 5
        assert out.csrs["pmpsplit"].val == 2

    def test_mdid_above_255_roundtrip(self) -> None:
        hart = self._fresh_hart()
        hart._mdid_val = 300
        out = self._roundtrip(hart)
        assert out.mdid_val == 300
        assert out.csrs["mdid"].val == 300

        hart2 = self._fresh_hart()
        hart2._mdid_val = 256
        out2 = self._roundtrip(hart2)
        assert out2.mdid_val == 256
        assert out2.csrs["mdid"].val == 256

    def test_extra_csrs_roundtrip(self) -> None:
        hart = self._fresh_hart()
        hart.csrs["mscratch"].val = 0xDEAD_BEEF_0000_1111
        hart.csrs["sscratch"].val = 0xCAFE_BABE_2222_3333

        # mhartid is read-only (set in __init__ to hart.id)
        # Write mcounteren directly
        hart.csrs["mcounteren"].val = 0x0000_0000_0000_0007  # CY|TM|IR

        out = self._roundtrip(hart)
        assert out.csrs["mscratch"].val == 0xDEAD_BEEF_0000_1111
        assert out.csrs["sscratch"].val == 0xCAFE_BABE_2222_3333
        assert out.csrs["mhartid"].val == 0  # original hart had id=0
        assert out.csrs["mcounteren"].val == 0x0000_0000_0000_0007

    def test_total_instrs_roundtrip(self) -> None:
        hart = self._fresh_hart()
        hart._total_instrs = 123456789
        out = self._roundtrip(hart)
        assert out._total_instrs == 123456789

    def test_fpr_roundtrip(self) -> None:
        hart = self._fresh_hart()
        for i in range(32):
            hart.fpr_bits[i] = mask64(
                0x3FF0_0000_0000_0000 + i * 0x1000_0000_0000
            )
        out = self._roundtrip(hart)
        for i in range(32):
            expected = mask64(0x3FF0_0000_0000_0000 + i * 0x1000_0000_0000)
            assert out.fpr_bits[i] == expected, f"fpr[{i}] mismatch"

    def test_fcsr_roundtrip(self) -> None:
        hart = self._fresh_hart()
        hart.csrs["fcsr"].val = 0x0000_0000_0000_00A0  # FRM=2, NV|DZ flags
        out = self._roundtrip(hart)
        assert out.csrs["fcsr"].val == 0x0000_0000_0000_00A0


class TestImsicMarshalRoundtrip:
    """IMISC 的 eip 与 eie 在编组与解组之间的取值.

    eip 与 eie 各为 64 个 32 位字, 编组按字整体拷贝. 解组时引擎写回的 eip 需
    与编组之后由接收线程置位的位合并; eie 由引擎写回, 不参与合并.
    """

    _EIP_WORDS = 64
    _LAST_WORD = 63

    @staticmethod
    def _make_hart() -> tuple[Hart, IMSIC]:
        """创建一个接 IMSIC 的 hart, 编号为 0."""
        hart = Hart(id=0)
        hart.imsic = IMSIC(
            harts_num=1,
            m_base_addr=0x2400_0000,
            s_base_addr=0x2800_0000,
        )
        return hart, hart.imsic

    @staticmethod
    def _eip_of(state: HartState, priv: str) -> tuple[int, ...]:
        mirror = state.imsic.m if priv == "M" else state.imsic.s
        return struct.unpack_from("<64I", bytes(mirror.eip))

    @staticmethod
    def _eie_of(state: HartState, priv: str) -> tuple[int, ...]:
        mirror = state.imsic.m if priv == "M" else state.imsic.s
        return struct.unpack_from("<64I", bytes(mirror.eie))

    def test_eip_last_word_copied(self) -> None:
        """中断号 2047 落在第 63 个字, 编组之后该字必须带位.

        只拷贝前 63 个字时该中断号丢失.
        """
        hart, imsic = self._make_hart()
        imsic.set_ip_number(0, "M", 2047)
        state = HartState()
        hart.marshall_to(state)
        words = self._eip_of(state, "M")
        assert words[self._LAST_WORD] == 1 << 31
        assert all(w == 0 for w in words[: self._LAST_WORD])

    def test_s_file_eip_copied(self) -> None:
        """S 模式的 eip 单独编组到 imsic_s, 不混入 M 模式."""
        hart, imsic = self._make_hart()
        imsic.set_ip_number(0, "S", 40 * 32 + 5)
        state = HartState()
        hart.marshall_to(state)
        assert self._eip_of(state, "S")[40] == 1 << 5
        assert all(w == 0 for w in self._eip_of(state, "M"))

    def test_ipi_only_is_not_external(self) -> None:
        """只有软件中断 (中断号 1 与 3) 挂起时 eip_ext_any 为 0."""
        hart, imsic = self._make_hart()
        imsic.set_ip_number(0, "M", 1)
        imsic.set_ip_number(0, "M", 3)
        state = HartState()
        hart.marshall_to(state)
        assert state.imsic.m.eip_ext_any == 0

    def test_external_bit_sets_ext_any(self) -> None:
        """中断号不小于 6 的位挂起时 eip_ext_any 为 1."""
        hart, imsic = self._make_hart()
        imsic.set_ip_number(0, "M", 10)
        state = HartState()
        hart.marshall_to(state)
        assert state.imsic.m.eip_ext_any == 1

    def test_bit_set_after_marshall_survives_unmarshall(self) -> None:
        """编组之后由接收线程置位的 eip 位在解组之后仍然存在.

        引擎写回的 eip 是编组时刻的旧值, 直接覆盖会丢掉这一位.
        """
        hart, imsic = self._make_hart()
        state = HartState()
        hart.marshall_to(state)
        imsic.set_ip_number(0, "M", 10)
        hart.unmarshall_from(state)
        state2 = HartState()
        hart.marshall_to(state2)
        assert self._eip_of(state2, "M")[0] == 1 << 10

    def test_engine_set_bit_applied(self) -> None:
        """引擎写回的 eip 位在解组之后进入中断文件."""
        hart, imsic = self._make_hart()
        state = HartState()
        hart.marshall_to(state)
        state.imsic.m.eip[0] = 1 << 12
        hart.unmarshall_from(state)
        state2 = HartState()
        hart.marshall_to(state2)
        assert self._eip_of(state2, "M")[0] == 1 << 12

    def test_engine_eie_overwrites_file(self) -> None:
        """引擎写回的 eie 覆盖中断文件的 eie."""
        hart, imsic = self._make_hart()
        imsic.csr_write(0, "M", 0xC0, 1 << 10)
        state = HartState()
        hart.marshall_to(state)
        assert self._eie_of(state, "M")[0] == 1 << 10
        state.imsic.m.eie[0] = 0
        hart.unmarshall_from(state)
        assert imsic.csr_read(0, "M", 0xC0) == 0

    def test_eie_last_word_roundtrip(self) -> None:
        """eie 的第 63 个字双向可传, 且不影响相邻的字."""
        hart, imsic = self._make_hart()
        imsic.csr_write(0, "M", 0xFF, 0x8000_0001)
        state = HartState()
        hart.marshall_to(state)
        assert self._eie_of(state, "M")[self._LAST_WORD] == 0x8000_0001
        state.imsic.m.eie[self._LAST_WORD] = 0x1
        hart.unmarshall_from(state)
        assert imsic.csr_read(0, "M", 0xFF) == 0x1

    def test_no_imsic_clears_present(self) -> None:
        """未接 IMSIC 的 hart 编组之后 present 为 0."""
        hart = Hart(id=0)
        state = HartState()
        state.imsic.m.present = 1
        state.imsic.s.present = 1
        hart.marshall_to(state)
        assert state.imsic.m.present == 0
        assert state.imsic.s.present == 0


class TestFfiSpecDrift:
    """生成物与 Rust 导出函数集合互为镜像.

    ``pyremu/lib/ffi_spec.json`` 与 ``defs_gen.py`` 均由 defs_aux.py
    从 Rust 侧 LLVM IR 生成; Rust 侧新增或删除 ``#[no_mangle]``
    ``pub extern "C" fn`` 后未重新生成时, 本类用例失败.
    """

    REPO_ROOT = Path(__file__).resolve().parents[2]
    NATIVE_DIR = REPO_ROOT / "pyremu" / "lib"
    EXPORT_PATTERN = re.compile(
        r"#\[no_mangle\]\s*(?:#[^\n]*\n\s*)*"
        r'pub (?:unsafe )?extern "C" fn (\w+)'
    )

    @classmethod
    def _declared(
        cls,
        lib_name: str,
    ) -> set[str]:
        spec = json.loads((cls.NATIVE_DIR / "ffi_spec.json").read_text("utf-8"))
        return {entry["name"] for entry in spec["functions"][lib_name]}

    @classmethod
    def _exported(
        cls,
        source_dir: Path,
    ) -> set[str]:
        names: set[str] = set()
        for path in source_dir.rglob("*.rs"):
            names.update(cls.EXPORT_PATTERN.findall(path.read_text("utf-8")))
        return names

    @classmethod
    def _assert_mirrored(
        cls,
        lib_name: str,
        source_dir: Path,
    ) -> None:
        exported = cls._exported(source_dir)
        declared = cls._declared(lib_name)
        assert exported == declared, (
            f"{lib_name} 库导出与声明不一致: 多出 {exported - declared}, "
            f"缺少 {declared - exported}"
        )

    def test_cpu_exports_match_spec(self) -> None:
        self._assert_mirrored("cpu", self.NATIVE_DIR / "cpu" / "src")
        self._assert_mirrored("termio", self.NATIVE_DIR / "termio" / "src")

    def test_struct_sizes_match_rust_layout(self) -> None:
        """每个生成的结构体, ctypes 字节数等于 Rust 侧 DI 元数据给出的字节数."""
        for name, cls in defs_gen.STRUCTS.items():
            assert ctypes.sizeof(cls) == defs_gen.STRUCT_SIZES[name], name


def test_native_lib_import_leaves_no_tmp_copies(tmp_path: Path) -> None:
    """导入加速库后不在 TMPDIR 留下动态库副本."""
    env = dict(os.environ)
    env["TMPDIR"] = str(tmp_path)
    subprocess.run(
        [
            sys.executable,
            "-c",
            "import os, pyremu.lib; os._exit(0)",
        ],
        cwd=Path(__file__).resolve().parents[2],
        env=env,
        check=True,
    )
    assert list(tmp_path.iterdir()) == []
