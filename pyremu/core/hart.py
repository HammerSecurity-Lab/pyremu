#!/usr/bin/env python3
# -*- encoding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""
Hart (硬件线程) 的寄存器文件定义，包含:
- 通用整数寄存器 (GPR x0-x31)
- 浮点寄存器 (FPR f0-f31)
- 控制和状态寄存器 (CSR)
- mstatus 等关键 CSR 位字段的快捷属性

特权级与 mstatus 位字段定义位于 priv_defs, 本模块导入其中使用到的取值.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
import weakref

from pyremu.basic_types import IntPair
from pyremu.configs_gen import ISA, PMP_ENTRIES, TLB_ENTRIES
from pyremu.core.mem_check_aux import MemoryAccessOps
from pyremu.core.priv_defs import RiscvMode
from pyremu.core.registers import (
    csr_addr_from_name,
    csr_bank,
    CSRValue,
    gpr_idx_from_name,
    register_csr,
)
from pyremu.core.trap_handler import TrapOps
from pyremu.memory.pmp import Pmp
from pyremu.memory.tlb import TLB
from pyremu.utils.isa import encode_misa, ISA_EXT_IDS, isa_ext_list
from pyremu.utils.mask import mask64

if TYPE_CHECKING:
    from pyremu.interrupt.controller import InterruptController
    from pyremu.interrupt.imsic import IMSIC
    from pyremu.interrupt.plic import PLIC
    from pyremu.memory.bus import Bus


class HartGroup:
    """一组 hart 的弱引用视图, 供广播操作 (如 mfence.did, SFENCE.VMA) 遍历.

    模拟器持有的 hart 列表若原样交给每个 hart, 列表与其中的 hart 互相引用, 该
    环使 hart 与 hart 持有的总线不经引用计数释放. 本对象只保存弱引用, 已终止的
    成员在遍历时跳过, 成员数不随构造之后列表的增长而变化.
    """

    __slots__ = ("_refs",)

    def __init__(self, harts: Iterable[HartWithRegs]) -> None:
        self._refs = [weakref.ref(h) for h in harts]

    def __iter__(self) -> Iterator[HartWithRegs]:
        for ref in self._refs:
            hart = ref()
            if hart is not None:
                yield hart

    def __bool__(self) -> bool:
        """是否有成员仍然存活."""
        return any(ref() is not None for ref in self._refs)


class GprFile:
    """GPR 寄存器文件: 32 个 64-bit 整数, x0 硬连线为 0.

    用法与 ``list[int]`` 一致: ``gprs[10]`` 读, ``gprs[10] = v`` 写.
    x0 (索引 0) 写入被静默丢弃, 读取恒返回 0.
    """

    __slots__ = ("_r",)

    def __init__(self) -> None:
        self._r = [0] * 32

    def __getitem__(self, idx: int) -> int:
        return self._r[idx & 0x1F]

    def __setitem__(self, idx: int, val: int) -> None:
        i = idx & 0x1F
        if i != 0:
            self._r[i] = mask64(val)

    def __iter__(self):
        return iter(self._r)

    def __len__(self) -> int:
        return 32

    def assign(self, values: Iterable[int]) -> None:
        """整体写入 32 个寄存器的取值; x0 在写入之后仍为 0."""
        self._r[:] = values
        self._r[0] = 0

    def as_list(self) -> list[int]:
        return self._r.copy()


@dataclass
class RatifiedHartAttrs:
    """经平台配置确认的 hart 属性.

    isa_exts 的键为扩展名, 取值为 True; 未声明的扩展不在表中.
    交给加速执行引擎的扩展能力由 isa_exts 在编组时按登记表生成; misa 在
    构造时由 isa_exts 算出, 是 misa CSR 的复位值.
    """

    pmp_entries: int = PMP_ENTRIES
    isa_exts: dict[str, bool] = field(
        default_factory=lambda: dict.fromkeys(isa_ext_list(ISA), True)
    )
    misa: int = field(init=False, compare=False)

    def __post_init__(self) -> None:
        self.misa = encode_misa(self.isa_exts)

    def has_ext(
        self,
        name: str,
    ) -> bool:
        """扩展 name 是否已声明; 未登记的扩展名给出 False."""
        return name in ISA_EXT_IDS and bool(self.isa_exts.get(name))

    @classmethod
    def from_platform(
        cls,
        pmp_entries: int,
        isa: str,
    ) -> RatifiedHartAttrs:
        """按平台给出的 PMP 条目数与 ISA 字符串构造属性."""
        return cls(
            pmp_entries=pmp_entries,
            isa_exts=dict.fromkeys(isa_ext_list(isa), True),
        )


class HartWithRegs(MemoryAccessOps, TrapOps):
    """硬件线程的寄存器文件.

    每个 hart 拥有独立的 GPR、FPR、CSR 以及指令/数据 TLB.
    本类提供寄存器读写方法以及 mstatus/mtvec 等关键 CSR 的快捷属性访问.

    数据访存由 mem_check_aux 的 MemoryAccessOps 提供, 地址翻译与 CSR 操作
    分别来自 mmu_ops 与 csr_ops, 陷态处理来自 trap_handler 的
    TrapOps, 均以 hart 自身为接收者. 与加速执行引擎的状态编组由
    ``pyremu.emu.hart`` 组合的 HartFfiOps 提供.
    """

    def __init__(
        self,
        id: int,
        ratified_hart_attrs: RatifiedHartAttrs | None = None,
    ):
        self.id = id
        # 未给出平台属性时取编译期配置的 PMP 条目数与 ISA 字符串.
        self.ratified_hart_attrs = RatifiedHartAttrs()
        if ratified_hart_attrs is not None:
            self.ratified_hart_attrs = ratified_hart_attrs
        self.gprs = GprFile()
        # 浮点寄存器原始位模式, 单精度结果经 NaN-boxing 写入, 为浮点状态的唯一
        # 存储.
        self.fpr_bits = [0] * 32
        self.csrs = register_csr()
        # 按 CSR 地址索引的每 hart 值表; 地址取低 12 位.
        self.csr_by_addr: list[CSRValue | None] = [None] * 4096
        for addr, csr in csr_bank.items():
            self.csr_by_addr[addr] = self.csrs[csr.name]

        # 机器信息寄存器: 只读, 复位时写入
        self.csrs["mhartid"].val = id
        self.csrs["mvendorid"].val = 0  # 非商业实现
        self.csrs["marchid"].val = 0  # 未指定架构 ID
        self.csrs["mimpid"].val = 1  # 实现版本
        self.csrs["misa"].val = self.ratified_hart_attrs.misa

        self.pc = 0
        self.mode = RiscvMode.M
        self._init_virtual_state()

        # TLB: 指令 TLB 和数据 TLB 分开
        # MMIO 地址禁止 CPU 缓存
        self.itlb = TLB(size=int(TLB_ENTRIES))
        self.dtlb = TLB(size=int(TLB_ENTRIES))

        # PMP: 物理内存保护: 条目数为运行时只读的平台约束
        # 超范围 CSR 访问在 _check_csr 中通过 _pmp_csr_valid 触发 IllInstr
        self._pmp = Pmp(
            self.csrs, num_entries=self.ratified_hart_attrs.pmp_entries
        )

        # 由装配方直接赋值
        # 调用约定: mem_read_phy(addr: int, size: int) -> bytes
        #           mem_write_phy(addr: int, data: bytes) -> None
        self.mem_read_phy: Callable[[int, int], bytes] | None = None
        self.mem_write_phy: Callable[[int, bytes], None] | None = None

        # 共享总线引用: 用于判断 MMIO 地址和预留失效
        self._bus: Bus | None = None

        # 全 hart 引用: 用于 mfence.did 等需要广播到所有 hart 的操作
        self._all_harts: HartGroup | None = None

        # 中断控制器引用，每条指令执行后在指令边界检查是否有待处理中断
        self._interrupt_ctrl: InterruptController | None = None

        # PLIC 维护外部中断 MEIP/SEIP
        self._plic: PLIC | None = None

        # AIA IMSIC 维护外部与通过MSI发出的软件中断
        self._imsic: IMSIC | None = None
        self._imsic_select_m: int = 0  # miselect (0x350) 缓存
        self._imsic_select_s: int = 0  # siselect (0x150) 缓存
        self._imsic_pre_m_eip: bytes | None = None  # _marshall_imsic 快照
        self._imsic_pre_s_eip: bytes | None = None  # _marshall_imsic 快照

        # LR/SC 预留
        # 执行 LR 时记录预留地址; 任何 hart 向该地址写入时清除预留;
        # SC 仅在预留有效时成功, 否则失败; trap 发生时也清除预留
        self._reservation_addr: int = 0
        self._reservation_valid: bool = False
        self._reservation_value: int = 0

        # 页表遍历模式: 由 satp CSR 的 MODE 字段决定
        # Bare=0, Sv39=8, Sv48=9, Sv57=10, Sv64=11
        self._mmu_mode = 0

        # 异常/陷态追踪
        self._halted: bool = False  # 进入不可恢复陷态后置位

        # mdid 缓存
        self._mdid_val: int = 0
        # pmpsplit 缓存: PMP 条目拆分
        # 低 [0, split) 归 host, 高 [split, N)归飞地
        self._pmpsplit_val: int = 0

        # WFI 低功耗等待状态
        # 当 hart 执行 WFI 且无可处理中断时置位; 中断挂起且使能时硬件唤醒
        self._waiting: bool = False

        # WFI 唤醒标记: 从 WFI 被中断唤醒后置位, mret/sret 或重新进入 WFI 时
        # 清零. 此期间的指令不计入 _total_instrs, 以保证指令计数器反映的是
        # 固件实际执行的非中断上下文指令.
        self._wfi_woken: bool = False

        # semihosting 停机标记: 由 mret 之前的停机序列置位, 由执行循环消费.
        self._semihosting_sys_exit: bool = False

        # 每 hart 指令计数: 该 hart 实际执行的指令数.
        # 允许跨动态链接库调用时累加; 加速用动态链接库内通过 state.total_instrs
        # 更新, 纯 Python 路径中由 sync_counters 递增.
        self._total_instrs: int = 0
        # sync_counters 已计入 minstret 的 _total_instrs 取值, 以及写
        # minstret 的指令需要抑制的计数增量.
        self._instret_last_total, self._instret_suppress = 0, False

        # 与 Rust HartState.stip_deadline/mtip_deadline 一一对应.
        # Rust 侧由 write_stimecmp/write_mtimecmp 在写入 timecmp 时设定;
        # 仅随 marshall/unmarshall 往返保持与 Rust 一致。
        self._stip_deadline: int = 0
        self._mtip_deadline: int = 0

        # 加速执行引擎的 TLB 计数: 由引擎在地址翻译时累加, 从不清零, 跨批处理
        # 保留. 与 Python 侧 itlb/dtlb 的计数互不相干: 后者只统计本解释器完成的
        # 翻译.
        self._speedup_itlb_hits: int = 0
        self._speedup_itlb_misses: int = 0
        self._speedup_dtlb_hits: int = 0
        self._speedup_dtlb_misses: int = 0

        # 软件写入的 mip.SEIP (位 9).
        # 外部中断线的取值另存于 csrs["mip"], 两者
        # 取或后共同构成 mip 的读出值.
        self._software_seip: int = 0

    def _init_virtual_state(self) -> None:
        """初始化 H 扩展虚拟模式与最近翻译故障记录."""
        self._virtual: bool = False
        self._last_translation_fault = None
        self._last_guest_fault_gpa: int = 0
        self._last_guest_fault_tinst: int = 0
        self._last_translation_is_gva: bool = False

    def snapshot_state(self) -> dict:
        """导出 hart 的可序列化运行状态, 不包含 TLB 与加速引擎临时上下文."""
        return {
            "pc": int(self.pc),
            "gprs": self.gprs.as_list(),
            "fpr_bits": [int(v) for v in self.fpr_bits],
            "mode": self.mode.value,
            "virtual": bool(self._virtual),
            "csrs": {name: int(csr.val) for name, csr in self.csrs.items()},
            "pmp": self._pmp.snapshot_state(),
            "reservation_valid": bool(self._reservation_valid),
            "reservation_addr": int(self._reservation_addr),
            "reservation_value": int(self._reservation_value),
            "mmu_mode": int(self._mmu_mode),
            "halted": bool(self._halted),
            "mdid": int(self._mdid_val),
            "pmpsplit": int(self._pmpsplit_val),
            "waiting": bool(self._waiting),
            "wfi_woken": bool(self._wfi_woken),
            "total_instrs": int(self._total_instrs),
            "stip_deadline": int(self._stip_deadline),
            "mtip_deadline": int(self._mtip_deadline),
            "software_seip": int(self._software_seip),
            "imsic_select_m": int(self._imsic_select_m),
            "imsic_select_s": int(self._imsic_select_s),
            "speedup_itlb_hits": int(self._speedup_itlb_hits),
            "speedup_itlb_misses": int(self._speedup_itlb_misses),
            "speedup_dtlb_hits": int(self._speedup_dtlb_hits),
            "speedup_dtlb_misses": int(self._speedup_dtlb_misses),
        }

    def restore_state(self, state: dict) -> None:
        """恢复快照中的 hart 状态; TLB 与引擎临时缓存清空后重新建立."""
        self.pc = mask64(int(state["pc"]))
        self.gprs.assign(int(v) for v in state["gprs"])
        self.fpr_bits = [int(v) for v in state["fpr_bits"]]
        self.mode = RiscvMode(int(state["mode"]))
        csr_vals = state["csrs"]
        satp_val = csr_vals.get("satp")
        vsatp_val = csr_vals.get("vsatp")
        hgatp_val = csr_vals.get("hgatp")
        for name, value in csr_vals.items():
            if name not in self.csrs:
                continue
            if name in ("satp", "vsatp", "hgatp"):
                continue
            self.csrs[name].val = int(value)
        if satp_val is not None:
            self.satp_val = int(satp_val)
        if vsatp_val is not None:
            self.vsatp_val = int(vsatp_val)
        if hgatp_val is not None:
            self.hgatp_val = int(hgatp_val)
        self._virtual = bool(state.get("virtual", False))
        self._pmp.restore_state(state["pmp"])
        self._reservation_valid = bool(state["reservation_valid"])
        self._reservation_addr = int(state["reservation_addr"])
        self._reservation_value = int(state["reservation_value"])
        self._mmu_mode = int(state["mmu_mode"])
        self._halted = bool(state["halted"])
        self._mdid_val = int(state["mdid"])
        self._pmpsplit_val = int(state["pmpsplit"])
        self._waiting = bool(state["waiting"])
        self._wfi_woken = bool(state["wfi_woken"])
        self.restore_total_instrs(int(state["total_instrs"]))
        self._stip_deadline = int(state["stip_deadline"])
        self._mtip_deadline = int(state["mtip_deadline"])
        self._software_seip = int(state["software_seip"])
        self._imsic_select_m = int(state["imsic_select_m"])
        self._imsic_select_s = int(state["imsic_select_s"])
        self._speedup_itlb_hits = int(state["speedup_itlb_hits"])
        self._speedup_itlb_misses = int(state["speedup_itlb_misses"])
        self._speedup_dtlb_hits = int(state["speedup_dtlb_hits"])
        self._speedup_dtlb_misses = int(state["speedup_dtlb_misses"])
        self._imsic_pre_m_eip = None
        self._imsic_pre_s_eip = None
        self.itlb.flush_all()
        self.dtlb.flush_all()

    def restore_total_instrs(self, total_instrs: int) -> None:
        """恢复指令总数并重置 minstret 同步状态."""
        self._total_instrs = total_instrs
        self._instret_last_total = total_instrs
        self._instret_suppress = False

    def read_gpr(self, reg_id: int) -> int:
        return self.gprs[reg_id & 0x1F]

    def write_gpr(self, reg_id: int, val: int):
        self.gprs[reg_id & 0x1F] = val

    def read_gpr_by_name(self, name: str) -> int:
        """按名称读取 GPR (例: x12, t0, a0, sp, zero). 未找到返回 0."""
        idx = gpr_idx_from_name(name)
        if idx is None:
            return 0
        return self.read_gpr(idx)

    def read_csr_by_name(self, name: str) -> int:
        """按名称读取 CSR (例: mtvec, mstatus, mepc, misa). 未找到返回 0."""
        addr = csr_addr_from_name(name)
        if addr is None:
            return 0
        return self.read_csr(addr)

    @property
    def bus(self):
        """共享总线 (用于 MMIO 地址检测)."""
        return self._bus

    @bus.setter
    def bus(self, b):
        self._bus = b

    def note_tlb_flush(self) -> None:
        """
        登记一次 TLB 刷新, 使加速执行引擎内既有的翻译条目作废.

        调用方须先刷新本 hart 在 Python 侧的两个 TLB; 本方法只负责让引擎在下一轮
        开始处判定条目已陈旧.
        """
        if self._bus is None:
            return
        self._bus.note_tlb_flush()

    @property
    def is_virtual(self) -> bool:
        """当前是否处于 VS/VU 虚拟模式."""
        return self._virtual

    @is_virtual.setter
    def is_virtual(self, value: bool) -> None:
        self._virtual = bool(value)

    @property
    def interrupt_ctrl(self):
        """中断控制器 CLINT / 未来 IMSIC 等."""
        return self._interrupt_ctrl

    @interrupt_ctrl.setter
    def interrupt_ctrl(self, ctrl):
        self._interrupt_ctrl = ctrl

    @property
    def plic(self):
        """PLIC 中断控制器 (外部中断 MEIP/SEIP)."""
        return self._plic

    @plic.setter
    def plic(self, p):
        self._plic = p

    @property
    def imsic(self):
        """AIA IMSIC 中断控制器 (MSI 外部 + 软件中断)."""
        return self._imsic

    @imsic.setter
    def imsic(self, im):
        self._imsic = im

    @property
    def all_harts(self) -> HartGroup | None:
        """所有 hart 的弱引用视图 (用于广播操作, 如 mfence.did)."""
        return self._all_harts

    @all_harts.setter
    def all_harts(self, harts: Iterable[HartWithRegs]):
        self._all_harts = HartGroup(harts)

    @property
    def speedup_itlb_counts(self) -> IntPair:
        """指令 TLB 的 (命中次数, 未命中次数): 由加速执行引擎累计."""
        return self._speedup_itlb_hits, self._speedup_itlb_misses

    @property
    def speedup_dtlb_counts(self) -> IntPair:
        """数据 TLB 的 (命中次数, 未命中次数): 由加速执行引擎累计."""
        return self._speedup_dtlb_hits, self._speedup_dtlb_misses
