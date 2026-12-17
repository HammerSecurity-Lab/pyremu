#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""AIA 集成测试: emulator + IMSIC + APLIC 端到端."""

import pytest

from pyremu import configs_gen
from pyremu.configs_gen import VIRTIO_NET0_IRQ, VIRTIO_NET1_IRQ
from pyremu.emulator import Emulator
from pyremu.interrupt.aplic import APLIC
from pyremu.interrupt.consts import IID_EXT_MIN
from pyremu.platform import InterruptMode, PlatformConfig


@pytest.fixture(autouse=True)
def _disable_aia_compile_override(monkeypatch):
    """Disable PYREMU_AIA compile-time override.

    Tests use explicit configs: basic_machine() for legacy,
    basic_aia_machine() for AIA.
    """
    monkeypatch.setattr(configs_gen, "PYREMU_AIA", False)


# ============================================================
#  辅助工厂
# ============================================================


def _make_legacy_emu(harts_num: int = 1) -> Emulator:
    cfg = PlatformConfig.basic_machine()
    cfg.harts_num = harts_num
    cfg.ram_base = 0x4000_0000
    cfg.prog_cnt = 0x4000_0000
    cfg.rom_base = 0
    cfg.reserved_memory_ranges = []
    return Emulator(cfg)


# ============================================================
#  Emulator 创建
# ============================================================


class TestAiaEmulator:
    """Emulator 在 AIA 模式下正确创建 IMSIC+APLIC, 不创建 PLIC."""

    def test_missing_aia_bases_is_rejected(self):
        """AIA 模式缺少基址时给出明确错误, 不注册地址为 0 的设备."""
        cfg = PlatformConfig.basic_aia_machine()
        cfg.reserved_memory_ranges = []
        cfg.periph.imsic_m_base = 0
        cfg.periph.imsic_s_base = 0
        cfg.periph.aplic_s_base = 0
        with pytest.raises(SystemExit, match="IMSIC"):
            Emulator(cfg)

    def test_aia_mode_creates_imsic_aplic(self, make_aia_emu):
        """AIA 模式: IMSIC 和 APLIC 存在, PLIC 为 None."""
        emu = make_aia_emu(4)
        assert emu.interrupts.imsic is not None, "IMSIC should be created"
        assert emu.interrupts.aplic is not None, "APLIC should be created"
        assert emu.interrupts.plic is None, "PLIC should be absent in AIA mode"

    def test_legacy_mode_creates_plic(self):
        """Legacy 模式: PLIC 存在, IMSIC 和 APLIC 为 None."""
        emu = _make_legacy_emu()
        assert emu.interrupts.plic is not None, "PLIC should be created"
        assert emu.interrupts.imsic is None, (
            "IMSIC should be absent in legacy mode"
        )
        assert emu.interrupts.aplic is None, (
            "APLIC should be absent in legacy mode"
        )

    def test_hart_imsic_wired(self, make_aia_emu):
        """每个 hart 的 _imsic 指向共享 IMSIC 实例."""
        emu = make_aia_emu(4)
        for h in emu.harts:
            assert h._imsic is emu.interrupts.imsic

    def test_imsic_mmio_on_bus(self, make_aia_emu):
        """IMSIC MMIO 区域在总线上."""
        emu = make_aia_emu()
        imsic_base = emu._cfg.periph.imsic_m_base
        dev = emu.bus.devices.get(imsic_base)
        assert dev is emu.interrupts.imsic

    def test_aplic_mmio_on_bus(self, make_aia_emu):
        """APLIC MMIO 区域在总线上."""
        emu = make_aia_emu()
        aplic_s_base = emu._cfg.periph.aplic_s_base
        dev = emu.bus.devices.get(aplic_s_base)
        assert dev is emu.interrupts.aplic


# ============================================================
#  中断投递: UART -> APLIC -> IMSIC -> check_pending_interrupts
# ============================================================


class TestAiaInterruptDelivery:
    """端到端中断投递: 外设 -> APLIC -> IMSIC -> hart mip."""

    def test_uart_irq_raises_seip(self, make_aia_emu):
        """UART 写触发 APLIC set_irq, 中断进入 IMSIC S-file,
        get_pending_mip 返回 SEIP.

        Device interrupts route to S-mode (delegate=True) so the kernel's
        IMSIC driver handles them directly without M-mode forwarding.
        """
        emu = make_aia_emu()
        assert (
            emu.interrupts.imsic is not None
            and emu.interrupts.aplic is not None
        )
        # 使能 IMSIC S-file eie for IID=20 (UART via APLIC)
        emu.interrupts.imsic.csr_write(0, "S", 0x70, 1)  # eidelivery=1
        # eie: enable identity 20
        emu.interrupts.imsic.csr_write(0, "S", 0xC0, 1 << 20)
        # 配置 APLIC source 10 映射到 hart 0 S-file IID 20,
        # 该配置经 MMIO 写入以模拟内核流程
        emu.interrupts.aplic.write(
            0x3004 + (10 - 1) * 4, (20).to_bytes(4, "little")
        )  # target[10]
        emu.interrupts.aplic.write(
            0x0004 + (10 - 1) * 4, (0x6).to_bytes(4, "little")
        )
        emu.interrupts.aplic.write(
            0x1EDC, (10).to_bytes(4, "little")
        )  # setienum source 10

        # 触发 UART 中断: 经 APLIC source 10 -> S-file IID=20
        emu.interrupts.aplic.set_irq(10, True)

        mip = emu.interrupts.imsic.get_pending_mip(0)
        assert mip & (1 << 9), (
            f"SEIP expected (S-mode routing), got mip={mip:#x}"
        )

    def test_check_pending_interrupts_sees_imsic_meip(self, make_aia_emu):
        """check_pending_interrupts 在 IMSIC 有 pending 时检测到 MEI."""
        emu = make_aia_emu()
        hart = emu.harts[0]
        imsic = emu.interrupts.imsic
        assert imsic is not None
        imsic.csr_write(0, "M", 0x70, 1)  # eidelivery=1
        imsic.csr_write(0, "M", 0xC0, 1 << 10)  # eie bit 10
        imsic.set_ip_number(0, "M", 10)  # 注入 MSI
        emu._native_sync_plic_mip()  # IMSIC path: get_pending_mip -> mip
        hart.mie = True  # 全局 MIE=1
        hart.csrs["mie"].val = 1 << 11  # MEIE=1
        result = hart.check_pending_interrupts()
        assert result is not None, "should detect pending MEI"

    def test_interrupt_delivered_to_specific_hart(self, make_aia_emu):
        """中断仅投递到目标 hart (非广播)."""
        emu = make_aia_emu(4)
        imsic = emu.interrupts.imsic
        assert imsic is not None
        for i in range(4):
            imsic.csr_write(i, "M", 0x70, 1)
            imsic.csr_write(i, "M", 0xC0, 1 << 10)
        # 仅向 hart 2 注入
        imsic.set_ip_number(2, "M", 10)
        emu._native_sync_plic_mip()
        assert imsic.get_pending_mip(2) & (1 << 11)
        assert imsic.get_pending_mip(0) == 0
        assert imsic.get_pending_mip(1) == 0
        assert imsic.get_pending_mip(3) == 0


# ============================================================
#  WFI 唤醒
# ============================================================


class TestAiaWfiWakeup:
    """IMSIC 外部中断唤醒 WFI."""

    def test_wfi_wakeup_from_imsic(self, make_aia_emu):
        """WFI 等待中的 hart 在 IMSIC 外部中断到达时唤醒."""
        emu = make_aia_emu()
        hart = emu.harts[0]
        imsic = emu.interrupts.imsic
        assert imsic is not None
        imsic.csr_write(0, "M", 0x70, 1)
        imsic.csr_write(0, "M", 0xC0, 1 << 10)
        hart.mie = True  # 全局 MIE=1
        # MEIE=1 (WFI requires source-level enable)
        hart.csrs["mie"].val = 1 << 11
        # WFI: 无 pending 中断, 进入等待
        hart._waiting = True
        # IMSIC 注入中断
        imsic.set_ip_number(0, "M", 10)
        emu._native_sync_plic_mip()
        # 同步挂起中断后应唤醒 hart
        hart.sync_pending_interrupts()
        result = hart.wake_hart_from_wfi()
        assert result, "WFI should wake up on IMSIC external interrupt"
        assert not hart._waiting, "hart should be awoken"


# ============================================================
#  mtopei claim 语义
# ============================================================


class TestAiaTopei:
    """mtopei / stopei read-and-claim."""

    def test_mtopei_returns_iid_and_priority(self, make_aia_emu):
        """mtopei 返回 (IID << 16) | priority."""
        emu = make_aia_emu()
        imsic = emu.interrupts.imsic
        assert imsic is not None
        imsic.csr_write(0, "M", 0x70, 1)  # eidelivery=1
        imsic.csr_write(0, "M", 0xC0, 1 << 20)  # eie bit 20
        imsic.set_ip_number(0, "M", 20)
        topei = imsic.read_topei(0, "M")
        assert topei != 0, "should return non-zero topei"
        iid = (topei >> 16) & 0xFFFF
        assert iid == 20, f"expected IID=20, got {iid}"

    def test_mtopei_claim_clears_pending(self, make_aia_emu):
        """mtopei 读后 pending 位被清除."""
        emu = make_aia_emu()
        imsic = emu.interrupts.imsic
        assert imsic is not None
        imsic.csr_write(0, "M", 0x70, 1)
        imsic.csr_write(0, "M", 0xC0, 1 << 15)
        imsic.set_ip_number(0, "M", 15)
        assert imsic.get_pending_mip(0) & (1 << 11), "MEIP before claim"
        # read topei -> claim
        imsic.read_topei(0, "M")
        assert imsic.get_pending_mip(0) == 0, "MEIP should be clear after claim"


# ============================================================
#  DTB 验证
# ============================================================


class TestAiaDtb:
    """AIA 模式 DTB 节点."""

    def test_dtb_contains_imsic_node(self, make_aia_emu):
        """AIA DTB 含 imsic 节点."""
        emu = make_aia_emu(2)
        dtb = bytes(emu.build_default_dtb())
        assert b"imsic" in dtb, "DTB should contain imsic node"

    def test_dtb_contains_aplic_node(self, make_aia_emu):
        """AIA DTB 含 aplic 节点."""
        emu = make_aia_emu(2)
        dtb = bytes(emu.build_default_dtb())
        assert b"aplic" in dtb, "DTB should contain aplic node"

    def test_dtb_no_plic_in_aia_mode(self, make_aia_emu):
        """AIA DTB 不含 plic 节点."""
        emu = make_aia_emu(2)
        dtb = bytes(emu.build_default_dtb())
        assert b"riscv,plic0" not in dtb, "AIA DTB should not contain PLIC"

    def test_dtb_has_plic_in_legacy_mode(self):
        """Legacy DTB 含 plic 节点."""
        emu = _make_legacy_emu()
        dtb = bytes(emu.build_default_dtb())
        assert b"riscv,plic0" in dtb, "Legacy DTB should contain PLIC"


# ============================================================
#  eidelivery gate
# ============================================================


class TestEideliveryGate:
    """eidelivery=0 时 IMSIC 不参与中断."""

    def test_eidelivery_zero_no_meip(self, make_aia_emu):
        """eidelivery=0 时 get_pending_mip 返回 0."""
        emu = make_aia_emu()
        imsic = emu.interrupts.imsic
        assert imsic is not None
        imsic.csr_write(0, "M", 0x70, 0)  # eidelivery=0
        imsic.csr_write(0, "M", 0xC0, 1 << 10)
        imsic.set_ip_number(0, "M", 10)
        assert imsic.get_pending_mip(0) == 0, "eidelivery=0 should block MEIP"


# ============================================================
#  配置一致性
# ============================================================


class TestInterruptModeConfig:
    """interrupt_mode 配置控制中断子系统."""

    def test_default_config_is_legacy(self):
        """默认配置为 legacy 模式, 不创建 IMSIC."""
        cfg = PlatformConfig.basic_machine()
        assert cfg.interrupt_mode == InterruptMode.LEGACY
        assert Emulator(cfg).interrupts.imsic is None

    def test_aia_config_has_imsic_base(self, make_aia_config):
        """AIA 平台的 IMSIC 基址与 APLIC 基址非 0."""
        cfg = make_aia_config()
        assert cfg.interrupt_mode == InterruptMode.AIA
        assert cfg.periph.imsic_m_base != 0
        assert cfg.periph.aplic_s_base != 0


# ============================================================
#  net1: APLIC M 域投递到 IMSIC M 文件
# ============================================================

# 两个网卡实例的 MMIO 基址: 与 pyremu/debug/cli.py 的取值一致
_NET0_BASE = 0x1000_7000
_NET1_BASE = 0x1000_8000

_MEIP = 1 << 11
_SEIP = 1 << 9


@pytest.fixture
def make_aia_emu_with_nics(make_aia_config):
    """返回两个网卡实例都启用的 AIA 平台 Emulator 工厂."""

    def _make() -> Emulator:
        cfg = make_aia_config()
        cfg.periph.configure_slot("net0", base=_NET0_BASE)
        cfg.periph.configure_slot("net1", base=_NET1_BASE)
        return Emulator(cfg)

    return _make


class TestEnclaveNetRouting:
    """net1 的中断经 APLIC M 域投进 IMSIC 的 M 文件.

    M 文件的 eidelivery 与 eie 由 M 模式自身写入 (OpenSBI 冷初始化打开
    eidelivery, 登记该设备中断的 M 模式代码打开对应的 eie 位), 故用例按软件
    的写法显式打开二者, 而不依赖模拟器代劳.
    """

    def test_enclave_nic_bound_to_mmode_aplic(self, make_aia_emu_with_nics):
        """net1 的中断源登记在 M 域 APLIC 上."""
        emu = make_aia_emu_with_nics()
        ctrl = emu.interrupts.sink.irq_route.get(VIRTIO_NET1_IRQ)
        assert isinstance(ctrl, APLIC)
        assert ctrl.is_mmode, "net1 应接 M 域 APLIC"

    def test_msi_lands_in_m_file_not_s_file(self, make_aia_emu_with_nics):
        """使能 M 文件后网卡中断只产出 MEIP, S 文件不被置位."""
        emu = make_aia_emu_with_nics()
        imsic = emu.interrupts.imsic
        assert imsic is not None
        imsic.csr_write(0, "M", 0x70, 1)  # eidelivery=1
        imsic.csr_write(0, "M", 0xC0, 1 << IID_EXT_MIN)  # eie: 使能该 identity

        emu.interrupts.sink(VIRTIO_NET1_IRQ, True)

        mip = imsic.get_pending_mip(0)
        assert mip & _MEIP, f"MEIP expected, got mip={mip:#x}"
        assert not mip & _SEIP, "S 文件不得被置位"
        assert imsic.peek_topei(0, "S") == 0

    def test_mtopei_reports_the_eiid(self, make_aia_emu_with_nics):
        """MTOPI 读到的 identity 是外部中断 identity, 认领后 pending 清除."""
        emu = make_aia_emu_with_nics()
        imsic = emu.interrupts.imsic
        assert imsic is not None
        imsic.csr_write(0, "M", 0x70, 1)
        imsic.csr_write(0, "M", 0xC0, 1 << IID_EXT_MIN)
        emu.interrupts.sink(VIRTIO_NET1_IRQ, True)

        assert (imsic.peek_topei(0, "M") >> 16) == IID_EXT_MIN
        assert (imsic.read_topei(0, "M") >> 16) == IID_EXT_MIN
        assert imsic.get_pending_mip(0) == 0, "认领后 pending 应清除"

    def test_absent_nic_leaves_mmode_aplic_source_unbound(
        self,
        make_aia_config,
    ):
        """未注册 net1 时不占用该中断源.

        回归: M 域 APLIC 的中断源预置不判断网卡是否存在, 平台未提供该设备时
        仍把该中断源登记在 M 域 APLIC 上. 改动前本用例失败.
        """
        cfg = make_aia_config()
        cfg.ram_base = 0x4000_0000
        cfg.prog_cnt = 0x4000_0000
        cfg.rom_base = 0
        cfg.periph.configure_slot("net0", base=_NET0_BASE)
        cfg.periph.configure_slot("net1", base=0)
        emu = Emulator(cfg)

        assert "net1" not in emu.peripherals
        assert emu.interrupts.sink.irq_route.get(VIRTIO_NET1_IRQ) is None

    def test_unenabled_nic_irq_produces_no_meip(self, make_aia_emu_with_nics):
        """未打开 eidelivery 与 eie 时网卡中断不产出 MEIP.

        回归: 投递 identity 取中断源编号本身 (3) 时, 该位与 M 文件上的软件中断
        identity 相同, IPI 快路径不经使能位即产生 MEIP:— 网卡中断被当作 IPI
        认领. 改动前本用例失败.
        """
        emu = make_aia_emu_with_nics()
        imsic = emu.interrupts.imsic
        assert imsic is not None

        emu.interrupts.sink(VIRTIO_NET1_IRQ, True)

        assert imsic.get_pending_mip(0) == 0, "未使能时不得产出 MEIP"
        assert imsic.peek_topei(0, "M") == 0, "不得被当作软件中断"

    def test_two_nics_do_not_cross(self, make_aia_emu_with_nics):
        """两张网卡各投各的域: S 侧进 S 文件, M 侧进 M 文件."""
        emu = make_aia_emu_with_nics()
        imsic = emu.interrupts.imsic
        aplic_s = emu.interrupts.aplic
        assert imsic is not None and aplic_s is not None
        imsic.csr_write(0, "S", 0x70, 1)
        imsic.csr_write(0, "S", 0xC0, 1 << 20)
        imsic.csr_write(0, "M", 0x70, 1)
        imsic.csr_write(0, "M", 0xC0, 1 << IID_EXT_MIN)
        # 受调试程序的内核写 S 域 APLIC 的 sourcecfg 与 target 得到同一结果
        aplic_s.bind_source(VIRTIO_NET0_IRQ, 0, 20)

        emu.interrupts.sink(VIRTIO_NET0_IRQ, True)

        mip = imsic.get_pending_mip(0)
        assert mip & _SEIP, "net0 应产出 SEIP"
        assert not mip & _MEIP, "net0 不得产出 MEIP"
        assert imsic.peek_topei(0, "M") == 0

        imsic.read_topei(0, "S")  # 认领 SEIP, 避免与下一次断言混淆
        emu.interrupts.sink(VIRTIO_NET1_IRQ, True)

        mip = imsic.get_pending_mip(0)
        assert mip & _MEIP, "net1 应产出 MEIP"
        assert not mip & _SEIP, "net1 不得产出 SEIP"
