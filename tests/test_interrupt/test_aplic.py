#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""APLIC (Advanced Platform Level Interrupt Controller) 单元测试 — AIA MSI 模式.

寄存器布局与语义对齐 RISC-V AIA 规范 §4 与 QEMU ``riscv_aplic.c`` /
Linux ``irq-riscv-aplic-msi.c``。测试通过 MMIO 配置 sourcecfg/target/setie,
再经 ``set_irq`` 模拟外设中断线, 验证 MSI 投递到 IMSIC S-file。
"""

from pyremu.interrupt.aplic import APLIC
from pyremu.interrupt.consts import (
    APLIC_DOMAINCFG,
    APLIC_SETIENUM,
    APLIC_SETIP_BASE,
    APLIC_SETIPNUM,
    APLIC_SETIPNUM_LE,
    APLIC_SM_EDGE_RISE,
    APLIC_SM_LEVEL_HIGH,
    APLIC_SOURCECFG_BASE,
    APLIC_TARGET_BASE,
    APLIC_TARGET_HART_IDX_SHIFT,
)
from pyremu.interrupt.imsic import IMSIC


def _make_aplic(harts_num: int = 2, irqs_num: int = 64) -> APLIC:
    imsic = IMSIC(harts_num=harts_num, m_base_addr=0x2400_0000)
    return APLIC(imsic=imsic, base_addr=0x0C00_0000, irqs_num=irqs_num)


def _w(dev: APLIC, offset: int, val: int) -> None:
    dev.write(offset, val.to_bytes(4, "little"))


def _r(dev: APLIC, offset: int) -> int:
    return int.from_bytes(dev.read(offset, 4), "little")


def _configure(
    a: APLIC,
    src: int,
    hart: int,
    eiid: int,
    *,
    level: bool,
) -> None:
    """通过 MMIO 配置一个源 — 模拟内核 aplic_msi_write_msg + set_type 流程."""
    # 目标寄存器写入 hart 编号左移 18 位后与 EIID 的并集
    _w(
        a,
        APLIC_TARGET_BASE + (src - 1) * 4,
        (hart << APLIC_TARGET_HART_IDX_SHIFT) | eiid,
    )
    # sourcecfg[src] = SM 触发类型
    _w(
        a,
        APLIC_SOURCECFG_BASE + (src - 1) * 4,
        APLIC_SM_LEVEL_HIGH if level else APLIC_SM_EDGE_RISE,
    )
    # 通过 SETIENUM 使能该源
    _w(a, APLIC_SETIENUM, src)


# ============================================================
#  MMIO 寄存器偏移 (AIA 规范)
# ============================================================


class TestAplicMMIO:
    """APLIC MMIO 寄存器读写 — 偏移与 AIA 规范对齐."""

    def test_domaincfg_rw(self):
        """domaincfg IE 位往返."""
        a = _make_aplic()
        _w(a, APLIC_DOMAINCFG, 1 << 8)
        assert _r(a, APLIC_DOMAINCFG) == (1 << 8), "domaincfg IE bit round-trip"

    def test_sourcecfg_rw(self):
        """sourcecfg[1] 写入 SM_LEVEL_HIGH 往返."""
        a = _make_aplic()
        _w(a, APLIC_SOURCECFG_BASE, APLIC_SM_LEVEL_HIGH)
        assert a._sourcecfg[1] == APLIC_SM_LEVEL_HIGH

    def test_target_rw(self):
        """target[1] 写入 hart + eiid 往返."""
        a = _make_aplic()
        val = (3 << APLIC_TARGET_HART_IDX_SHIFT) | 0x2A
        _w(a, APLIC_TARGET_BASE, val)
        assert a._target[1] == val

    def test_setip_bitmap(self):
        """setip 位图对活动源设置 pending."""
        a = _make_aplic()
        # 边沿触发源无输入电平要求, setip 位图直接置 pending
        _w(a, APLIC_SOURCECFG_BASE + 2 * 4, APLIC_SM_EDGE_RISE)  # source 3
        _w(a, APLIC_SETIP_BASE, 1 << 3)
        assert a._state[3] & 1, "source 3 pending bit should be set"


# ============================================================
#  MSI 投递路由
# ============================================================


class TestAplicRouting:
    """sourcecfg + target -> set_irq -> IMSIC S-file 投递."""

    def test_edge_trigger_delivers_seip(self):
        """边沿触发: 外设拉高电平时投递到 hart 0 S-file 的 eiid."""
        a = _make_aplic()
        imsic = a._imsic
        imsic.csr_write(0, "S", 0x70, 1)  # S-file eidelivery=1
        imsic.csr_write(0, "S", 0xC0, 1 << 6)  # S-file eie bit 6
        _configure(a, 1, hart=0, eiid=6, level=False)
        a.set_irq(1, True)
        mip = imsic.get_pending_mip(0)
        assert mip & (1 << 9), f"SEIP should be set, got mip={mip:#x}"

    def test_level_trigger_keeps_pending_until_clear(self):
        """电平触发: 拉高投递, 撤除后输入电平回落."""
        a = _make_aplic()
        imsic = a._imsic
        imsic.csr_write(0, "S", 0x70, 1)
        imsic.csr_write(0, "S", 0xC0, 1 << 6)
        _configure(a, 1, hart=0, eiid=6, level=True)
        a.set_irq(1, True)
        assert a._state[1] & 1 << 8, "input level should be high"
        # 投递后 pending 被清除 (MSI 模式)
        assert not (a._state[1] & 1), "pending cleared after MSI delivery"
        a.set_irq(1, False)
        assert not (a._state[1] & 1 << 8), "input level should drop"

    def test_hart_routing_via_target(self):
        """target 路由: 源投递到 target 指定的 hart, 不影响其他 hart."""
        a = _make_aplic()
        imsic = a._imsic
        # hart 0 与 hart 1 均使能 eiid 7
        for h in (0, 1):
            imsic.csr_write(h, "S", 0x70, 1)
            imsic.csr_write(h, "S", 0xC0, 1 << 7)
        _configure(a, 1, hart=1, eiid=7, level=False)
        a.set_irq(1, True)
        assert imsic.get_pending_mip(1) & (1 << 9), "hart 1 should get SEIP"
        assert imsic.get_pending_mip(0) == 0, "hart 0 should be unaffected"

    def test_inactive_source_no_delivery(self):
        """sourcecfg=INACTIVE 时外设中断不投递."""
        a = _make_aplic()
        imsic = a._imsic
        imsic.csr_write(0, "S", 0x70, 1)
        imsic.csr_write(0, "S", 0xC0, 1 << 6)
        # target 已设但 sourcecfg 仍 INACTIVE
        _w(a, APLIC_TARGET_BASE, (0 << APLIC_TARGET_HART_IDX_SHIFT) | 6)
        a.set_irq(1, True)
        assert imsic.get_pending_mip(0) == 0, (
            "inactive source should not deliver"
        )


# ============================================================
#  setipnum / EOI retrigger
# ============================================================


class TestAplicSetipnum:
    """setipnum 单源置 pending — 供 EOI retrigger 使用."""

    def test_setipnum_retriggers_delivery(self):
        """setipnum 置 pending 后投递 MSI."""
        a = _make_aplic()
        imsic = a._imsic
        imsic.csr_write(0, "S", 0x70, 1)
        imsic.csr_write(0, "S", 0xC0, 1 << 15)
        _configure(a, 8, hart=0, eiid=15, level=True)
        # 拉高输入使源保持有效, EOI 后软件写 setipnum 重新检查
        a.set_irq(8, True)
        _w(a, APLIC_SETIPNUM, 8)
        mip = imsic.get_pending_mip(0)
        assert mip & (1 << 9), (
            f"setipnum retrigger should deliver, got mip={mip:#x}"
        )

    def test_setipnum_le_level_high_input_low_no_retrigger(self):
        """电平触发源输入已撤除时, setipnum_le 不重挂起 (AIA §4.9.2 防风暴)."""
        a = _make_aplic()
        imsic = a._imsic
        imsic.csr_write(0, "S", 0x70, 1)
        imsic.csr_write(0, "S", 0xC0, 1 << 15)
        _configure(a, 8, hart=0, eiid=15, level=True)
        # 拉高投递后再撤除: 输入回落, pending 已由投递清除
        a.set_irq(8, True)
        a.set_irq(8, False)
        assert not (a._state[8] & (1 << 8)), (
            "input should be low after deassert"
        )
        # EOI retrigger: 输入已低, 不应重新置 pending
        _w(a, APLIC_SETIPNUM_LE, 8)
        assert not (a._state[8] & 1), (
            "pending must stay clear when input deasserted"
        )

    def test_setipnum_le_level_high_input_high_retriggers(self):
        """电平触发源输入仍有效时, setipnum_le 重挂起并投递."""
        a = _make_aplic()
        imsic = a._imsic
        imsic.csr_write(0, "S", 0x70, 1)
        imsic.csr_write(0, "S", 0xC0, 1 << 15)
        _configure(a, 8, hart=0, eiid=15, level=True)
        # 拉高输入 (投递清除 pending 但输入保持有效)
        a.set_irq(8, True)
        assert not (a._state[8] & 1), "pending cleared after delivery"
        # EOI retrigger: 输入仍有效, 重新置 pending
        _w(a, APLIC_SETIPNUM_LE, 8)
        assert not (a._state[8] & 1), "pending cleared after redelivery"
        assert imsic.get_pending_mip(0) & (1 << 9), (
            "SEIP should remain asserted"
        )


# ============================================================
#  domaincfg IE 门控
# ============================================================


class TestAplicDomaincfg:
    """domaincfg.IE 门控 MSI 投递."""

    def test_domaincfg_ie_disabled_blocks(self):
        """IE=0 时不投递, 待 IE=1 时投递 pending 源."""
        a = _make_aplic()
        imsic = a._imsic
        imsic.csr_write(0, "S", 0x70, 1)
        imsic.csr_write(0, "S", 0xC0, 1 << 6)
        _configure(a, 1, hart=0, eiid=6, level=True)
        _w(a, APLIC_DOMAINCFG, 0)  # IE=0
        a.set_irq(1, True)
        assert imsic.get_pending_mip(0) == 0, "IE=0 should block delivery"
        # 恢复 IE=1 后投递 pending 源
        _w(a, APLIC_DOMAINCFG, 1 << 8)
        assert imsic.get_pending_mip(0) & (1 << 9), (
            "IE re-enable should deliver"
        )
