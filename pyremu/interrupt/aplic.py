#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""
RISC-V AIA Advanced Platform-Level Interrupt Controller (APLIC).

APLIC 将传统有线中断 (level/edge-triggered) 转换为 MSI 消息，
经 ``msi-parent`` (IMSIC) 投递到目标 hart。本实现面向 **MSI 投递模式**
(``msimode``)。


    +0x0000            domaincfg
    +0x0004 + (i-1)*4  sourcecfg[i]  : SM 触发类型 (0=inactive, 4=edge_rise,
                                        5=edge_fall, 6=level_high, 7=level_low)
    +0x1bc0            mmsicfgaddr / +0x1bc4 mmsicfgaddrH
    +0x1bc8            smsicfgaddr / +0x1bcc smsicfgaddrH
    +0x1c00            setip         : 置 pending 位图
    +0x1cdc            setipnum      : 单源置 pending
    +0x1d00            clrip         : 清 pending 位图
    +0x1ddc            clripnum
    +0x1e00            setie         : 置 enable 位图
    +0x1edc            setienum
    +0x1f00            clrie         : 清 enable 位图
    +0x1fdc            clrienum
    +0x2000            setipnum_le   : 单源置 pending (小端, 供 EOI retrigger)
    +0x3000            genmsi
    +0x3004 + (i-1)*4  target[i]     : hart_idx << 18 | guest_idx << 12 | eiid
    +0x4000            IDC 结构 (MSI 模式不使用)
"""

from __future__ import annotations

import threading

from pyremu.interrupt.consts import (
    APLIC_BITFIELD_WORDS,
    APLIC_CLRIE_BASE,
    APLIC_CLRIENUM,
    APLIC_CLRIP_BASE,
    APLIC_CLRIPNUM,
    APLIC_DOMAINCFG,
    APLIC_DOMAINCFG_DM,
    APLIC_DOMAINCFG_IE,
    APLIC_MAX_SOURCES,
    APLIC_REGION_SIZE,
    APLIC_SETIE_BASE,
    APLIC_SETIENUM,
    APLIC_SETIP_BASE,
    APLIC_SETIPNUM,
    APLIC_SETIPNUM_LE,
    APLIC_SM_EDGE_FALL,
    APLIC_SM_EDGE_RISE,
    APLIC_SM_INACTIVE,
    APLIC_SM_LEVEL_HIGH,
    APLIC_SM_LEVEL_LOW,
    APLIC_SM_MASK,
    APLIC_SOURCECFG_BASE,
    APLIC_STATE_ENABLED,
    APLIC_STATE_INPUT,
    APLIC_STATE_PENDING,
    APLIC_TARGET_BASE,
    APLIC_TARGET_EIID_MASK,
    APLIC_TARGET_GUEST_IDX_MASK,
    APLIC_TARGET_GUEST_IDX_SHIFT,
    APLIC_TARGET_HART_IDX_MASK,
    APLIC_TARGET_HART_IDX_SHIFT,
)
from pyremu.interrupt.imsic import IMSIC
from pyremu.memory.bus import Device
from pyremu.utils.mask import mask32


class APLIC(Device):
    """RISC-V AIA APLIC: 把有线中断转换为 MSI 消息, 按 MSI 投递模式工作。

    外设调用 ``set_irq(source_num, level)`` 时, 依据 ``sourcecfg`` 的 SM 触发
    类型更新 pending, 并在 pending & enabled & domaincfg.IE 时经 ``target``
    路由投递 MSI 到目标 hart 的 IMSIC 文件 ``eip[eiid]``: ``is_mmode`` 取假值时
    投进 S 文件, 取真值时投进 M 文件。
    """

    def __init__(
        self,
        imsic: IMSIC,
        base_addr: int = 0x0C00_0000,
        irqs_num: int = APLIC_MAX_SOURCES,
        is_mmode: bool = False,
    ) -> None:
        self._imsic: IMSIC = imsic
        self.base_addr = base_addr
        self.irqs_num = irqs_num
        self.size = APLIC_REGION_SIZE
        # 真值把 MSI 投进 IMSIC 的 M 文件, 假值投进 S 文件
        self.is_mmode = is_mmode

        # sourcecfg[i]: SM 触发类型 (bits[9:0]).
        self._sourcecfg: list[int] = [0] * (irqs_num + 1)
        # target[i]: (hart_idx << 18) | (guest_idx << 12) | eiid.
        self._target: list[int] = [0] * (irqs_num + 1)
        # state[i]: input(bit8) | enabled(bit1) | pending(bit0).
        self._state: list[int] = [0] * (irqs_num + 1)

        self._domaincfg: int = APLIC_DOMAINCFG_IE  # IE=1 (默认使能)

        # 并发安全: 外设线程经 set_irq 写 state, 主线程经 read/write 读/写
        # sourcecfg/target/state: 共享状态访问需互斥.
        # 锁顺序 APLIC -> IMSIC, 不得反向.
        self._lock = threading.Lock()

    @property
    def priv(self) -> str:
        """MSI 所投 IMSIC 文件所属的特权域."""
        return "M" if self.is_mmode else "S"

    #  外设编程接口
    def reset(self) -> None:
        """恢复上电复位状态: 清空 sourcecfg、target 与输入状态."""
        with self._lock:
            for i in range(self.irqs_num + 1):
                self._sourcecfg[i] = 0
                self._target[i] = 0
                self._state[i] = 0
            self._domaincfg = APLIC_DOMAINCFG_IE

    def set_irq(self, source_num: int, level: bool = True) -> None:
        """外设调用入口: 拉高/拉低指定 wired 中断源输入电平。

        依据 SM 触发类型与电平变化决定是否置 pending, 并尝试 MSI 投递。

        - level=True  -> 输入电平拉高 (设备断言中断线)
        - level=False -> 输入电平拉低 (设备撤除中断线)
        """
        with self._lock:
            if not (0 < source_num <= self.irqs_num):
                return

            sm = self._sourcecfg[source_num] & APLIC_SM_MASK
            if sm == APLIC_SM_INACTIVE:
                return

            old_state = self._state[source_num]
            old_input = (old_state & APLIC_STATE_INPUT) != 0
            is_pending = (old_state & APLIC_STATE_PENDING) != 0

            # 更新输入电平
            if level:
                self._state[source_num] |= APLIC_STATE_INPUT
            else:
                self._state[source_num] &= ~APLIC_STATE_INPUT

            # 依据触发类型决定是否置 pending
            update = False
            if sm == APLIC_SM_LEVEL_HIGH and level and not is_pending:
                self._state[source_num] |= APLIC_STATE_PENDING
                update = True
            elif sm == APLIC_SM_LEVEL_LOW and not level and not is_pending:
                self._state[source_num] |= APLIC_STATE_PENDING
                update = True
            elif (
                sm == APLIC_SM_EDGE_RISE
                and level
                and not old_input
                and not is_pending
            ):
                self._state[source_num] |= APLIC_STATE_PENDING
                update = True
            elif (
                sm == APLIC_SM_EDGE_FALL
                and not level
                and old_input
                and not is_pending
            ):
                self._state[source_num] |= APLIC_STATE_PENDING
                update = True

            if update:
                self._deliver_from_source(source_num)

    def bind_source(self, source_num: int, hart_id: int, eiid: int) -> None:
        """
        把一个源配成高电平触发并投递到hart_id的eiid, 同时打开使能.
        供没有软件写 MMIO 的域预置路由: 源停留在 inactive 时 set_irq 直接丢弃.
        """
        with self._lock:
            if not (0 < source_num <= self.irqs_num) or not (
                0 <= hart_id <= APLIC_TARGET_HART_IDX_MASK
            ):
                return
            self._sourcecfg[source_num] = APLIC_SM_LEVEL_HIGH
            self._target[source_num] = (
                hart_id << APLIC_TARGET_HART_IDX_SHIFT
            ) | (eiid & APLIC_TARGET_EIID_MASK)
            self._state[source_num] |= APLIC_STATE_ENABLED

    #  Device 接口 (MMIO)
    def read(self, offset: int, size: int) -> bytes:
        with self._lock:
            val = self._mmio_read(offset)
            return val.to_bytes(size, "little", signed=False)

    def write(self, offset: int, data: bytes) -> None:
        with self._lock:
            val = int.from_bytes(data, "little", signed=False)
            self._mmio_write(offset, mask32(val))

    #  MMIO 内部方法
    def _mmio_read(self, offset: int) -> int:
        if offset == APLIC_DOMAINCFG:
            return self._domaincfg

        if (
            APLIC_SOURCECFG_BASE
            <= offset
            < APLIC_SOURCECFG_BASE + self.irqs_num * 4
        ):
            idx = (offset - APLIC_SOURCECFG_BASE) // 4 + 1
            return self._sourcecfg[idx] if 1 <= idx <= self.irqs_num else 0

        if APLIC_TARGET_BASE <= offset < APLIC_TARGET_BASE + self.irqs_num * 4:
            idx = (offset - APLIC_TARGET_BASE) // 4 + 1
            return self._target[idx] if 1 <= idx <= self.irqs_num else 0

        # setipnum/clripnum/setienum/clrienum/setipnum_le 与
        # mmsicfgaddr/smsicfgaddr/genmsi/IDC
        return self._read_bitfield_word(offset)

    def _read_bitfield_word(self, offset: int) -> int:
        """读取 setip/clrip/setie/clrie 四组位图字, 其余偏移读零."""
        pending_bases = (APLIC_SETIP_BASE, APLIC_CLRIP_BASE)
        enabled_bases = (APLIC_SETIE_BASE, APLIC_CLRIE_BASE)
        for base in pending_bases:
            if base <= offset < base + APLIC_BITFIELD_WORDS * 4:
                return self._read_word(offset, base, APLIC_STATE_PENDING)
        for base in enabled_bases:
            if base <= offset < base + APLIC_BITFIELD_WORDS * 4:
                return self._read_word(offset, base, APLIC_STATE_ENABLED)
        return 0

    def _mmio_write(self, offset: int, val: int) -> None:
        if offset == APLIC_DOMAINCFG:
            self._write_domaincfg(val)
        elif (
            APLIC_SOURCECFG_BASE
            <= offset
            < APLIC_SOURCECFG_BASE + self.irqs_num * 4
        ):
            self._write_sourcecfg(offset, val)
        elif (
            APLIC_SETIP_BASE
            <= offset
            < APLIC_SETIP_BASE + APLIC_BITFIELD_WORDS * 4
        ):
            self._write_word(
                offset,
                APLIC_SETIP_BASE,
                val,
                set_bit=True,
                bit=APLIC_STATE_PENDING,
            )
        elif (
            APLIC_CLRIP_BASE
            <= offset
            < APLIC_CLRIP_BASE + APLIC_BITFIELD_WORDS * 4
        ):
            self._write_word(
                offset,
                APLIC_CLRIP_BASE,
                val,
                set_bit=False,
                bit=APLIC_STATE_PENDING,
            )
        elif (
            APLIC_SETIE_BASE
            <= offset
            < APLIC_SETIE_BASE + APLIC_BITFIELD_WORDS * 4
        ):
            self._write_word(
                offset,
                APLIC_SETIE_BASE,
                val,
                set_bit=True,
                bit=APLIC_STATE_ENABLED,
            )
        elif (
            APLIC_CLRIE_BASE
            <= offset
            < APLIC_CLRIE_BASE + APLIC_BITFIELD_WORDS * 4
        ):
            self._write_word(
                offset,
                APLIC_CLRIE_BASE,
                val,
                set_bit=False,
                bit=APLIC_STATE_ENABLED,
            )
        elif (
            APLIC_TARGET_BASE <= offset < APLIC_TARGET_BASE + self.irqs_num * 4
        ):
            self._write_target(offset, val)
        else:
            # 按源号写入, 以及 genmsi/mmsicfgaddr/smsicfgaddr/IDC 的写入
            self._write_numbered(offset, val)

    def _write_domaincfg(self, val: int) -> None:
        """写入 domaincfg: 保留 IE (bit 8) 与 DM (bit 2) 位, 丢弃保留位.

        Linux irq-riscv-aplic-main.c 写入 IE|DM 后回读校验, 若丢弃 DM 会误报
        "unable to write 0x104 in domaincfg".
        """
        self._domaincfg = val & (APLIC_DOMAINCFG_IE | APLIC_DOMAINCFG_DM)
        if not self._domaincfg & APLIC_DOMAINCFG_IE:
            return
        # IE 0->1: 投递所有已 pending 且 enabled 的源
        for src in range(1, self.irqs_num + 1):
            self._deliver_from_source(src)

    def _write_sourcecfg(self, offset: int, val: int) -> None:
        """写入 sourcecfg: 仅保留 SM 触发类型 (bits[2:0])."""
        idx = (offset - APLIC_SOURCECFG_BASE) // 4 + 1
        if not 1 <= idx <= self.irqs_num:
            return
        # 无 APLIC 时清除 D (bit 10).
        self._sourcecfg[idx] = val & APLIC_SM_MASK
        if (val & APLIC_SM_MASK) == APLIC_SM_INACTIVE:
            # 配成 INACTIVE 时清除 pending 与 enabled
            self._state[idx] &= ~(APLIC_STATE_PENDING | APLIC_STATE_ENABLED)
        elif self._input_active(idx):
            # 配成活动类型且输入已有效: 重新置 pending
            self._state[idx] |= APLIC_STATE_PENDING

    def _write_target(self, offset: int, val: int) -> None:
        """写入 target: 源号超出范围时忽略."""
        idx = (offset - APLIC_TARGET_BASE) // 4 + 1
        if 1 <= idx <= self.irqs_num:
            self._target[idx] = val

    def _write_numbered(self, offset: int, val: int) -> None:
        """按源号写入 setipnum/clripnum/setienum/clrienum/setipnum_le.

        genmsi/mmsicfgaddr/smsicfgaddr/IDC 接受写入但无副作用.
        """
        if not 0 < val <= self.irqs_num:
            return
        if APLIC_SETIPNUM <= offset < APLIC_SETIPNUM + 4:
            if self._set_pending(val, True):
                self._deliver_from_source(val)
        elif APLIC_CLRIPNUM <= offset < APLIC_CLRIPNUM + 4:
            self._set_pending(val, False)
        elif APLIC_SETIENUM <= offset < APLIC_SETIENUM + 4:
            self._state[val] |= APLIC_STATE_ENABLED
            self._deliver_from_source(val)
        elif APLIC_CLRIENUM <= offset < APLIC_CLRIENUM + 4:
            self._state[val] &= ~APLIC_STATE_ENABLED
        elif APLIC_SETIPNUM_LE <= offset < APLIC_SETIPNUM_LE + 4:
            # 小端 setipnum: EOI retrigger (AIA §4.9.2): 仅源仍有效时置 pending
            if self._set_pending(val, True):
                self._deliver_from_source(val)

    #  位图辅助
    def _read_word(self, offset: int, base: int, bit: int) -> int:
        word = (offset - base) // 4
        result = 0
        for i in range(32):
            src = word * 32 + i
            if 0 < src <= self.irqs_num and (self._state[src] & bit):
                result |= 1 << i
        return result

    def _write_word(
        self, offset: int, base: int, val: int, *, set_bit: bool, bit: int
    ) -> None:
        word = (offset - base) // 4
        for i in range(32):
            if not (val & (1 << i)):
                continue
            src = word * 32 + i
            if not (0 < src <= self.irqs_num):
                continue
            if bit == APLIC_STATE_PENDING:
                # pending 位图走电平感知写入, 避免电平触发源在输入已撤除时
                # 被 setip 位图错误地重新置 pending (AIA §4.9.2)
                if self._set_pending(src, set_bit):
                    self._deliver_from_source(src)
                continue
            if set_bit:
                self._state[src] |= bit
            else:
                self._state[src] &= ~bit
            # 置 enable 或置 pending 都可能使源变为可投递
            self._deliver_from_source(src)

    def _input_active(self, src: int) -> bool:
        """源 ``src`` 的输入是否处于有效电平 (已应用低有效极性)。

        LEVEL_LOW / EDGE_FALL 源取输入电平反相, 其余同相。
        """
        sm = self._sourcecfg[src] & APLIC_SM_MASK
        if sm == APLIC_SM_INACTIVE:
            return False
        raw = (self._state[src] & APLIC_STATE_INPUT) != 0
        return raw ^ (sm in (APLIC_SM_LEVEL_LOW, APLIC_SM_EDGE_FALL))

    def _set_pending(self, src: int, pending: bool) -> bool:
        """置/清源 ``src`` 的 pending 位, 电平触发源需输入仍有效。

        电平触发 (LEVEL_HIGH/LEVEL_LOW)
        源在 MSI 模式下, ``setipnum``/``setipnum_le`` 仅在输入仍处于有效电平时
        才重新置 pending (AIA 规范 §4.9.2); 否则每次 EOI retrigger 都会无条件
        重投, 形成中断风暴。

        返回 pending 位是否被实际置起 (供调用方决定是否投递)。
        """
        sm = self._sourcecfg[src] & APLIC_SM_MASK
        if sm == APLIC_SM_INACTIVE:
            return False

        if sm in (APLIC_SM_LEVEL_HIGH, APLIC_SM_LEVEL_LOW):
            if not pending:
                self._state[src] &= ~APLIC_STATE_PENDING
                return False
            if not self._input_active(src):
                return False
            self._state[src] |= APLIC_STATE_PENDING
            return True

        # 边沿触发: 直接置/清 pending
        if pending:
            self._state[src] |= APLIC_STATE_PENDING
            return True
        self._state[src] &= ~APLIC_STATE_PENDING
        return False

    #  MSI 投递
    def _deliver_from_source(self, src: int) -> None:
        """
        源处于挂起且使能状态, 且 domaincfg.IE 置位时, 投递 MSI 到 target[src],
        并在投递时清除挂起位.
        """
        if (self._domaincfg & APLIC_DOMAINCFG_IE) == 0:
            return
        state = self._state[src]
        both = APLIC_STATE_PENDING | APLIC_STATE_ENABLED
        if (state & both) != both:
            return

        # 清除 pending 后投递 (MSI 模式)
        self._state[src] &= ~APLIC_STATE_PENDING

        target = self._target[src]
        hart_idx = (
            target >> APLIC_TARGET_HART_IDX_SHIFT
        ) & APLIC_TARGET_HART_IDX_MASK
        guest_idx = (
            target >> APLIC_TARGET_GUEST_IDX_SHIFT
        ) & APLIC_TARGET_GUEST_IDX_MASK
        eiid = target & APLIC_TARGET_EIID_MASK
        if eiid == 0:
            return
        if guest_idx:
            self._imsic.set_guest_ip_number(hart_idx, guest_idx, eiid)
        else:
            self._imsic.set_ip_number(hart_idx, self.priv, eiid)
