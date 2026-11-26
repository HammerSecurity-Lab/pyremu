#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""
RISC-V AIA Incoming MSI Controller (IMSIC).

每个 hart 有 M-mode 和 S-mode 两个 interrupt file，分别管理 2048 个
外部 + 软件中断 MSI 身份 (identity 1-2047)。

    M-file 范围 (base = 0x2400_0000):
        base + hart_id * 0x1000 + 0x0000  M-file seteipnum，写即设 eip[val]
        base + hart_id * 0x1000 + 0x0008  M-file clreipnum，写即清 eip[val]

    S-file 范围 (base = 0x2800_0000):
        base + hart_id * 0x1000 + 0x0000  S-file seteipnum
        base + hart_id * 0x1000 + 0x0008  S-file clreipnum

Linux 内核通过 ``local->msi_pa = base + hart * 0x1000`` 计算 MSI 目标地址
(IMSIC_MMIO_PAGE_SHIFT=12), 因此每 hart stride 必须为 0x1000 而非 0x2000。

与 CLINT 集成: IMSIC 不实现 InterruptController ABC，而是与 PLIC 相同的角色 —
在 check_pending_interrupts 中将 get_pending_mip() 返回的 MEIP/SEIP 位合并
到 mip 寄存器。CLINT 保留处理软件中断 (MSIP via msip MMIO) 和定时器 (MTIP)。

用法:
    imsic = IMSIC(harts_num=4, m_base_addr=0x2400_0000, s_base_addr=0x2800_0000)
    imsic.set_ip_number(hart_id=0, priv='M', eip_num=10)
    mip_bits = imsic.get_pending_mip(hart_id=0)  # -> MEIP | SEIP
"""

from __future__ import annotations

import threading

from pyremu.memory.bus import Device
from pyremu.utils.mask import mask32

# 每 hart MSI doorbell 页大小
_PAGE_STRIDE = 0x1000

# MMIO 寄存器
_EIPNUM_SET_OFF = 0x0000  # seteipnum — 写入 eip_num 即置 pending
_EIPNUM_CLR_OFF = 0x0008  # clreipnum — 写入 eip_num 即清 pending

# CSR select 索引
_SEL_EIDELIVERY = 0x70
_SEL_EITHRESHOLD = 0x72
_SEL_EIP_BASE = 0x80  # eip0 .. eip63
_SEL_EIP_END = 0xBF
# Per-bit eip/eie CSR indirect access
# 写入 minor IID 到 sireg 时 set/clear 对应 eip/eie 位.
_SEL_SETEIPNUM = 0x58
_SEL_CLREIPNUM = 0x59
_SEL_SETEIENUM = 0x5A
_SEL_CLREIENUM = 0x5B

_SEL_EIE_BASE = 0xC0  # eie0 .. eie63
_SEL_EIE_END = 0xFF

# 中断文件总数 (per hart: M + S)
_FILES_PER_HART = 2

# 中断号即优先级
# 返回的 topei 值 = (IID << 16) | priority
_MAX_INTERRUPT_IDS = 2048
_EIP_WORDS = 64  # 2048 bits / 32 bits per word
IID_S_IPI = 1  # OpenSBI IPI minor identity (M-file)
IID_M_IPI = 3  # legacy M-file IPI minor identity
# 外部中断起始 identity. 1 与 3 是软件中断 identity, 设备 MSI 的 eiid 取本值
# 及以上: 取 1 或 3 会被 _bit_is_set / peek_topei 的软件中断快路径当作 IPI,
# 与 M 文件上真实的 IPI 混为一路.
IID_EXT_MIN = 6


class _ImsicFile:
    """单个 IMSIC interrupt file (M-mode 或 S-mode).

    eip 与 eie 为 u32 列表; 中断号除以 32 的商为索引, 除以 32 的余数为位号.
    """

    __slots__ = (
        "eip",
        "eie",
        "eidelivery",
        "eithreshold",
        "_any_ext",
        "_pending_words",
    )

    def __init__(self) -> None:
        self.eip: list[int] = [0] * _EIP_WORDS
        self.eie: list[int] = [0] * _EIP_WORDS
        self.eidelivery: int = 0
        self.eithreshold: int = 0
        self._any_ext: bool = False  # cached: any external (>=6) eip bit set
        # 按字记录 eip 与 eie 中是否存在外部中断, 与 Rust 侧的摘要一致.
        self._pending_words: int = 0

    def _refresh_word(self, word: int) -> None:
        """重算第 word 个字的摘要位."""
        bits = self.eip[word] & self.eie[word]
        if word == 0:
            bits &= ~((1 << IID_M_IPI) | (1 << IID_S_IPI))
        mask = 1 << word
        if bits:
            self._pending_words |= mask
        else:
            self._pending_words &= ~mask

    def _update_any_ext(self) -> None:
        """Recompute _any_ext after eip modification.

        All IMSIC interrupts (software IID=1,3 and external IID>=6)
        contribute to _any_ext.  IPIs route through MEIP/SEIP per AIA spec.
        """
        any_ext = False
        for i in range(_EIP_WORDS):
            if self.eip[i]:
                any_ext = True
            self._refresh_word(i)
        self._any_ext = any_ext

    def set_pending(self, eip_num: int) -> None:
        """置挂起位; 全部中断号 (含软件中断) 都使 _any_ext 置位."""
        if 0 < eip_num < _MAX_INTERRUPT_IDS:
            word = eip_num >> 5
            bit = eip_num & 31
            self.eip[word] |= 1 << bit
            self._any_ext = True
            self._refresh_word(word)

    def clear_pending(self, eip_num: int) -> None:
        """清 pending 位."""
        if 0 < eip_num < _MAX_INTERRUPT_IDS:
            word = eip_num >> 5
            bit = eip_num & 31
            self.eip[word] &= ~(1 << bit)
            self._refresh_word(word)
            self._update_any_ext()

    def _bit_is_set(self, eip_num: int) -> bool:
        """检查指定 identity 的 pending & enabled.

        Software interrupts (IID=1,3): eip only — eie 不参与.
        External interrupts (IID>=6): eip & eie.
        """
        if not self.eidelivery:
            return False
        word = eip_num >> 5
        bit = eip_num & 31
        is_sw = eip_num in (IID_M_IPI, IID_S_IPI)
        if is_sw:
            return (self.eip[word] & (1 << bit)) != 0
        return (self.eip[word] & self.eie[word] & (1 << bit)) != 0

    def has_ext_pending(self) -> bool:
        """任意外部中断 (identity >= 6) pending & enabled.

        Fast-path: ``_any_ext`` flag avoids O(64) scan when no external
        eip bits are set — the common case during boot.
        """
        if not self.eidelivery or not self._any_ext:
            return False
        for i in range(_EIP_WORDS):
            pending = self.eip[i] & self.eie[i]
            if i == 0:
                pending &= ~((1 << IID_M_IPI) | (1 << IID_S_IPI))
            if pending:
                return True
        return False

    def has_pending(self) -> bool:
        """任一 pending 且 eidelivery=1.

        Software interrupts (IID=1,3) only need eip — no eie requirement.
        External interrupts (IID>=6) need both eip & eie.
        """
        if not self.eidelivery:
            return False
        sw_mask = (1 << IID_M_IPI) | (1 << IID_S_IPI)
        ext_mask = ~sw_mask & 0xFFFFFFFF
        for i in range(_EIP_WORDS):
            if i == 0:
                pending = (self.eip[i] & sw_mask) | (
                    self.eip[i] & self.eie[i] & ext_mask
                )
            else:
                pending = self.eip[i] & self.eie[i]
            if pending:
                return True
        return False

    def peek_topei(self) -> int:
        """返回 top interrupt identity + priority, 不修改 pending 位.

        mtopi (0xFB0) 使用此方法 — 只读, 不 claim.
        返回 (IID << 16) | priority, 或 0 表示无中断.

        软件中断的中断号为 1 与 3: 只看 eip, eie 不参与, 后者只管控外部中断.
        外部中断的中断号不小于 6: 取 eip 与 eie 的按位与.
        """
        # IPI fast-path: software interrupts (IID=1,3) are always "enabled"
        # when pending — they do NOT require eie NOR eidelivery.
        # eidelivery only gates external interrupts (IID >= 6).
        # Checking IPIs first ensures pending IPIs are visible even before
        # the kernel sets eidelivery, matching the Rust imsic_topei_peek.
        sw_mask = (1 << IID_M_IPI) | (1 << IID_S_IPI)
        ipi_pending = (self.eip[0] & sw_mask) != 0
        if ipi_pending:
            bit = (self.eip[0] & sw_mask).bit_length() - 1
            iid = bit
            prio = iid & 0xFF
            return (iid << 16) | prio
        if not self.eidelivery:
            return 0
        ext_mask = mask32(~sw_mask)
        if not self._any_ext:
            return 0
        for i in range(_EIP_WORDS - 1, -1, -1):
            pending_enabled = self.eip[i] & self.eie[i]
            if i == 0:
                pending_enabled = (self.eip[i] & sw_mask) | (
                    pending_enabled & ext_mask
                )

            if pending_enabled == 0:
                continue
            bit = pending_enabled.bit_length() - 1
            iid = (i << 5) + bit
            prio = iid & 0xFF
            if prio > self.eithreshold:
                return (iid << 16) | prio
        return 0

    def read_topei(self) -> int:
        """返回 top interrupt identity + priority 并 claim.

        mtopei (0x35C) / stopei (0x15C) 使用此方法 — 读并清除 pending.
        返回 (IID << 16) | priority, 或 0 表示无中断.

        Software interrupts (IID=1,3): eip only — eie 不参与.
        External interrupts (IID>=6): eip & eie.
        """
        # IPI fast-path: software interrupts (IID=1,3) are always "enabled"
        # when pending — they do NOT require eie NOR eidelivery (matching
        # both peek_topei above and Rust's imsic_topei_peek).
        sw_mask = (1 << IID_M_IPI) | (1 << IID_S_IPI)
        ipi_pending = (self.eip[0] & sw_mask) != 0
        if ipi_pending:
            bit = (self.eip[0] & sw_mask).bit_length() - 1
            iid = bit
            self.eip[0] &= ~(1 << bit)
            self._update_any_ext()
            prio = iid & 0xFF
            return (iid << 16) | prio
        if not self.eidelivery:
            return 0
        ext_mask = mask32(~sw_mask)
        if not self._any_ext:
            return 0
        # 从高优先级向低扫描
        for i in range(_EIP_WORDS - 1, -1, -1):
            pending_enabled = self.eip[i] & self.eie[i]
            if i == 0:
                pending_enabled = (self.eip[i] & sw_mask) | (
                    pending_enabled & ext_mask
                )
            if pending_enabled == 0:
                continue
            bit = pending_enabled.bit_length() - 1
            iid = (i << 5) + bit
            # claim: 清除 pending 位
            self.eip[i] &= ~(1 << bit)
            self._update_any_ext()
            # 优先级 = IID 的低 8 位 (简化, 符合 AIA identity-based priority)
            prio = iid & 0xFF
            if prio > self.eithreshold:
                return (iid << 16) | prio
        return 0

    def csr_read(self, select: int) -> int:
        """根据 miselect/siselect 索引读取寄存器."""
        if select == _SEL_EIDELIVERY:
            return self.eidelivery
        if select == _SEL_EITHRESHOLD:
            return self.eithreshold
        if _SEL_EIP_BASE <= select <= _SEL_EIP_END:
            idx = select - _SEL_EIP_BASE
            lo = self.eip[idx]
            hi = self.eip[idx + 1] if idx + 1 < _EIP_WORDS else 0
            return lo | (hi << 32)
        if _SEL_EIE_BASE <= select <= _SEL_EIE_END:
            idx = select - _SEL_EIE_BASE
            lo = self.eie[idx]
            hi = self.eie[idx + 1] if idx + 1 < _EIP_WORDS else 0
            return lo | (hi << 32)
        return 0

    def csr_write(self, select: int, val: int) -> None:
        """根据 miselect/siselect 索引写入寄存器."""
        if select == _SEL_EIDELIVERY:
            self.eidelivery = val & 1
        elif select == _SEL_EITHRESHOLD:
            self.eithreshold = val & 0x3FF
        elif _SEL_EIP_BASE <= select <= _SEL_EIP_END:
            self._write_eip_word(select - _SEL_EIP_BASE, val)
        elif _SEL_EIE_BASE <= select <= _SEL_EIE_END:
            self._write_eie_word(select - _SEL_EIE_BASE, val)
        else:
            self._write_numbered_bit(select, val)

    def _write_eip_word(self, idx: int, val: int) -> None:
        """写入 eip 的两个 32 位字, 并更新外部中断挂起状态."""
        self.eip[idx] = mask32(val)
        if idx + 1 < _EIP_WORDS:
            self.eip[idx + 1] = mask32(val >> 32)
        self._update_any_ext()

    def _write_eie_word(self, idx: int, val: int) -> None:
        """写入 eie 的两个 32 位字, 并更新摘要."""
        self.eie[idx] = mask32(val)
        self._refresh_word(idx)
        if idx + 1 < _EIP_WORDS:
            self.eie[idx + 1] = mask32(val >> 32)
            self._refresh_word(idx + 1)

    def _write_numbered_bit(self, select: int, val: int) -> None:
        """按中断号置位或清除 eip/eie 的单个比特."""
        eip_num = val & 0x7FF
        if eip_num >= _MAX_INTERRUPT_IDS:
            return
        word = eip_num >> 5
        bit = 1 << (eip_num & 31)
        if select == _SEL_SETEIPNUM:
            self.eip[word] |= bit
            self._any_ext = True
            self._refresh_word(word)
        elif select == _SEL_CLREIPNUM:
            self.eip[word] &= ~bit
            self._update_any_ext()
        elif select == _SEL_SETEIENUM:
            self.eie[word] |= bit
            self._refresh_word(word)
        elif select == _SEL_CLREIENUM:
            self.eie[word] &= ~bit
            self._refresh_word(word)


class IMSIC(Device):
    """RISC-V AIA Incoming MSI Controller — 每 hart 两个 interrupt file.

    所有 IMSIC 中断 (软件 IPI IID=1,3 和外部 IID>=6) 通过外部中断线
    (MEIP/SEIP) 投递，符合 AIA 规范。get_pending_mip() 将 eip 映射到
    mip.MEIP/mip.SEIP，M-mode handler 通过 MTOPEI/STOPEI 读取 IID。

    M-file 和 S-file 使用独立地址范围, 每 hart stride 0x1000.
    """

    def __init__(  # noqa: PLR0913, PLR0917
        self,
        harts_num: int,
        m_base_addr: int = 0x2400_0000,
        s_base_addr: int = 0x2800_0000,
        ipi_target=None,
        kick=None,
        wake=None,
    ) -> None:
        self.harts_num = harts_num
        self.m_base_addr = m_base_addr
        self.s_base_addr = s_base_addr

        # IPI 路由目标
        self._ipi_target = ipi_target
        self._kick = kick
        self._wake = wake

        # 每 hart 的 M/S interrupt file: _files[hart_id] = (m_file, s_file)
        self._files: list[tuple[_ImsicFile, _ImsicFile]] = [
            (_ImsicFile(), _ImsicFile()) for _ in range(harts_num)
        ]
        # 总 MMIO 覆盖范围: M 区 + S 区, 每 hart stride 0x1000.
        # M 区和 S 区大小均对齐到 2^ceil(log2(harts_num)) * 0x1000
        # 以满足 OpenSBI imsic_data_check 的 power-of-2 对齐要求.
        if harts_num > 1:
            _hib = (harts_num - 1).bit_length()
        else:
            _hib = 0
        self._padded_file_count = 1 << _hib  # >= harts_num 的 2 的幂
        self._padded_region = self._padded_file_count * _PAGE_STRIDE
        self.size = 2 * self._padded_region  # M 区 + S 区
        self.base_addr = m_base_addr  # 保留旧接口兼容

        # 并发安全: RX daemon 经 set_ip_number 写 eip, 主线程经 get_pending_mip/
        # csr_read/csr_write/claim/read_topei 读/写 eip — 共享状态访问需互斥.
        # 锁顺序 APLIC -> IMSIC (APLIC.set_irq -> _deliver_from_source ->
        # set_ip_number), 不得反向.
        self._lock = threading.Lock()

        # 加速执行引擎持有的 hart 状态 ctypes 数组, 由 Emulator 注入;
        # 未启用加速执行引擎时为 None. 见 bind_ffi_states / _publish_eip.
        self._ffi_states = None

    def _resolve_mmio_ofs(
        self, offset: int
    ) -> tuple[int, _ImsicFile, int] | None:
        """
        根据 MMIO 偏移解析 (hart_id, file, offset_within_file).
        contiguous layout (padded to power-of-2):
          - M-files: offset [0,              padded_region)
          - S-files: offset [padded_region,  2*padded_region)
        padded_region = 2^ceil(log2(harts_num)) * 0x1000.
        每范围内 stride = 0x1000 (IMSIC_MMIO_PAGE_SZ).
        仅 hart_id < harts_num 有效; 补齐区域返回 None.
        """
        region = self._padded_region

        if 0 <= offset < region:
            # M-file 范围
            hart_id = offset // _PAGE_STRIDE
            if hart_id >= self.harts_num:
                return None  # padding slot
            off = offset % _PAGE_STRIDE
            return (hart_id, self._files[hart_id][0], off)
        if region <= offset < 2 * region:
            # S-file 范围
            rel = offset - region
            hart_id = rel // _PAGE_STRIDE
            if hart_id >= self.harts_num:
                return None  # padding slot
            off = rel % _PAGE_STRIDE
            return (hart_id, self._files[hart_id][1], off)
        return None

    def _file_for(
        self,
        hart_id: int,
        priv: str,
    ) -> _ImsicFile | None:
        """返回指定 hart + privilege 的 interrupt file."""
        if not (0 <= hart_id < self.harts_num):
            return None
        mf, sf = self._files[hart_id]
        if priv == "M":
            return mf
        if priv == "S":
            return sf
        return None

    def read(self, offset: int, size: int) -> bytes:
        """IMSIC MMIO 读 — seteipnum/clreipnum 为只写, 返回 0."""
        return b"\x00" * size

    def write(self, offset: int, data: bytes) -> None:
        """IMSIC MMIO 写 — seteipnum / clreipnum.

        所有 IMSIC 中断 (软件 IPI IID=1,3 和外部 IID>=6) 通过
        MEIP/SEIP 外部中断线投递。
        get_pending_mip()将 eip 映射到mip.MEIP/mip.SEIP，
        check_pending_interrupts 检测到后投递 MEI/SEI trap。
        M-mode handler 通过 CSR_MTOPEI读取中断 identity 并 dispatch。

        seteipnum = N在被寻址的 interrupt file 中置
        ``eip[N]`` 并驱动该文件的 external 中断线写入MINOR外部中断编号。

        *offset* 是相对于 device.base_addr 的偏移.
        """
        with self._lock:
            resolved = self._resolve_mmio_ofs(offset)
            if resolved is None:
                return
            _hart_id, file, file_off = resolved
            val = int.from_bytes(data, "little", signed=False)
            val32 = mask32(val)

            if file_off == _EIPNUM_SET_OFF:
                file.set_pending(val32)
                priv = "M" if file is self._files[_hart_id][0] else "S"
                self._publish_mip(_hart_id, priv)
            elif file_off == _EIPNUM_CLR_OFF:
                file.clear_pending(val32)

    def get_pending_mip(self, hart_id: int) -> int:
        """返回该 hart 的中断 pending bits.

        所有 IMSIC 中断 (软件 IPI IID=1,3 和外部 IID>=6) 通过外部中断线
        (MEIP/SEIP) 投递，符合 AIA 规范。 M-mode trap handler 从 MTOPEI/STOPEI
        读取中断 identity，并通过 MTOPEI/STOPEI 写操作 claim。

        Uses peek_topei which correctly handles IPI IID=1,3 even when
        eidelivery=0 (IPI fast-path bypasses eidelivery).  External interrupts
        (IID>=6) require eidelivery=1 — when eidelivery=0 they are managed
        by the legacy PLIC path or Rust ext_irq drain.
        """
        with self._lock:
            if not (0 <= hart_id < self.harts_num):
                return 0
            mip = 0

            # 直接读内层 _ImsicFile.peek_topei
            # 避免与 self.peek_topei 的锁产生 re-entrant 死锁.
            mf, sf = self._files[hart_id]
            if mf.peek_topei() != 0:
                mip |= 1 << 11  # MEIP
            if sf.peek_topei() != 0:
                mip |= 1 << 9  # SEIP

            return mip

    def is_delivery_active(self, hart_id: int) -> bool:
        """Return True if IMSIC delivery is enabled for this hart.

        When eidelivery=0 for both M and S files, external interrupts are
        managed by the legacy PLIC path and IMSIC should not gate MEIP/SEIP.
        """
        with self._lock:
            mf = self._file_for(hart_id, "M")
            sf = self._file_for(hart_id, "S")
            return (mf is not None and mf.eidelivery != 0) or (
                sf is not None and sf.eidelivery != 0
            )

    def bind_ffi_states(self, states) -> None:
        """绑定加速引擎使用的 hart 状态 ctypes 数组 (无 native 时为 None).

        绑定后 set_ip_number / clear_ip_number 会把 eip 即时设置到共享数组,
        使加速引擎在单轮加速执行内即可依据 live eip 投递外部中断 (见
        _publish_eip 与 Rust sync_ext_irq_mip).
        """
        with self._lock:
            self._ffi_states = states

    def _publish_eip(self, hart_id: int, priv: str) -> None:
        states = self._ffi_states
        if states is None or not (0 <= hart_id < self.harts_num):
            return
        file = self._file_for(hart_id, priv)
        if file is None:
            return
        state = states[hart_id]
        mirror = state.imsic_m if priv == "M" else state.imsic_s
        for i in range(_EIP_WORDS):
            mirror.eip[i] = file.eip[i]
        # 仅外部中断门控位; 软件中断 (IID 1/3) 由 Rust 侧 IPI 快路径覆盖,
        # 不看该标志. 取"任一位非零"这一保守上界即可, 宁多扫不得漏判.
        mirror.eip_ext_any = int(file._any_ext)

    def _publish_mip(self, hart_id: int, priv: str) -> None:
        """把 eip 变化同步到目标 hart 的 mip 并唤醒其线程."""
        states = self._ffi_states
        if states is None or not (0 <= hart_id < self.harts_num):
            return
        bit = 1 << (11 if priv == "M" else 9)
        state = states[hart_id]
        state.mip = state.mip | bit
        if self._kick is not None:
            self._kick()
        if self._wake is not None:
            self._wake()

    def reset(self) -> None:
        """恢复上电复位状态: 清空每个 hart 的 M 文件与 S 文件."""
        for m_file, s_file in self._files:
            for f in (m_file, s_file):
                for i in range(len(f.eip)):
                    f.eip[i] = 0
                    f.eie[i] = 0
                f.eidelivery = 0
                f.eithreshold = 0
                f._update_any_ext()

    def set_ip_number(self, hart_id: int, priv: str, eip_num: int) -> None:
        """向指定 hart 的指定 privilege IMSIC file 注入 MSI.

        所有 IMSIC 中断 (软件 IPI 和外部) 通过 MEIP/SEIP 投递。
        get_pending_mip() 将 eip 映射到 mip 位，check_pending_interrupts
        检测并投递 MEI/SEI trap。M-mode handler 通过 MTOPEI 读取 IID。
        """
        with self._lock:
            file = self._file_for(hart_id, priv)
            if file is not None:
                file.set_pending(eip_num)
                self._publish_eip(hart_id, priv)
                self._publish_mip(hart_id, priv)

    def clear_ip_number(self, hart_id: int, priv: str, eip_num: int) -> None:
        """清除指定 hart 的指定 privilege IMSIC file 的 pending 位.

        供 APLIC set_irq(source, False) 在设备撤除 level-triggered
        中断时调用, 将 IMSIC eip 同步清除 (受调试程序已通过 stopei claim,
        但设备端仍需通知 IMSIC 中断已不存在).
        """
        with self._lock:
            file = self._file_for(hart_id, priv)
            if file is not None:
                file.clear_pending(eip_num)
                self._publish_eip(hart_id, priv)

    def claim_mtopi_iid(self, hart_id: int, iid: int) -> int:
        """M-mode mtopi claim: 认领 IID 并返回需清除的 mip 位掩码.

        覆盖全部 M 模式 IID:
          IID=0: no-op
          IID=3 (MSIP):  清 IMSIC M-file eip[3] + mip.MSIP
          IID=7 (MTIP):  清 mip.MTIP (bump mtimecmp 由调用方负责)
          IID=11 (MEIP): 清 IMSIC M-file 最高 eip + mip.MEIP
          其他外部 IID:  清 IMSIC M-file 指定 eip + mip.MEIP
        """
        with self._lock:
            if iid == 0:
                return 0
            mf = self._file_for(hart_id, "M")
            if iid == 7 or mf is None:
                return 1 << iid
            if iid == 11:
                # MEI major identity: claim TOP M-file eip (kernel read MTOPEI
                # first for minor IID).  clear_pending(11) would target eip[11]
                # which is NOT the correct pending bit.
                mf.read_topei()
                return 1 << 11
            mf.clear_pending(iid)
            return 1 << iid

    def claim_stopi_iid(self, hart_id: int, iid: int) -> int:
        """S-mode stopi claim: 认领 IID 并返回需清除的 mip 位掩码.

        覆盖全部 S 模式 IID:
          IID=0: no-op
          IID=1 (SSIP):  清 IMSIC S-file eip[1] + mip.SSIP
          IID=5 (STIP):  清 mip.STIP (bump stimecmp 由调用方负责)
          IID=9 (SEIP):  清 IMSIC S-file 最高 eip (major->top claim)
          其他外部 IID:  清 IMSIC S-file 指定 eip + mip.SEIP
        """
        with self._lock:
            if iid == 0:
                return 0
            sf = self._file_for(hart_id, "S")
            if iid == 5 or sf is None:
                return 1 << iid
            if iid == 9:
                # SEI major identity: claim TOP S-file eip (kernel read STOPEI
                # first for minor IID).  clear_pending(9) would target eip[9]
                # which is NOT the correct pending bit.
                sf.read_topei()
                return 1 << 9
            sf.clear_pending(iid)
            return 1 << iid

    def csr_read(self, hart_id: int, priv: str, select: int) -> int:
        """根据 miselect/siselect 读 IMSIC 寄存器."""
        with self._lock:
            file = self._file_for(hart_id, priv)
            if file is None:
                return 0
            return file.csr_read(select)

    def csr_write(self, hart_id: int, priv: str, select: int, val: int) -> None:
        """根据 miselect/siselect 写 IMSIC 寄存器."""
        with self._lock:
            file = self._file_for(hart_id, priv)
            if file is not None:
                file.csr_write(select, val)

    def peek_topei(self, hart_id: int, priv: str) -> int:
        """返回 (IID << 16) | priority, 不修改 pending 位 (mtopi 用)."""
        with self._lock:
            file = self._file_for(hart_id, priv)
            if file is None:
                return 0
            return file.peek_topei()

    def read_topei(self, hart_id: int, priv: str) -> int:
        """返回 (IID << 16) | priority, 同时 claim (清 pending)."""
        with self._lock:
            file = self._file_for(hart_id, priv)
            if file is None:
                return 0
            return file.read_topei()
