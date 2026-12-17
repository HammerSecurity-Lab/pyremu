#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""virtio-net 设备树节点生成测试.

锁定: 设备树只给出槽位曝光方式为 GUEST 的 virtio-net 实例节点,
曝光方式为 PRIVATE 的实例节点不得出现. 树中出现的中断源会被受调试程序
内核在自己的 S context 上使能, 该中断源一置位即产生 SEIP,
而 SEIP 由宿主 S 模式支配.

注意: 必须通过 Emulator 导入链以规避 decoder ⟷ disasm 循环导入.
"""

import struct

import libfdt
import pytest

from pyremu.configs_gen import VIRTIO_NET0_IRQ, VIRTIO_NET1_IRQ
from pyremu.emulator import Emulator
from pyremu.platform import PlatformConfig
from pyremu.utils.dev_tree.passes.pyremu.peripheral import common
from tests.conftest import make_test_config

# 两个实例的 MMIO 基址: 与 pyremu/debug/cli.py 的取值一致
NET0_BASE = 0x1000_7000
NET1_BASE = 0x1000_8000

_IRQ_TYPE_LEVEL_HIGH = 0x4


def _cfg(has_net0: bool = True, has_net1: bool = True) -> PlatformConfig:
    """构造只启用指定网卡实例的平台配置."""
    cfg = make_test_config()
    cfg.periph.configure_slot("net0", base=NET0_BASE if has_net0 else 0)
    cfg.periph.configure_slot("net1", base=NET1_BASE if has_net1 else 0)
    cfg.validate()
    return cfg


def _fdt(cfg: PlatformConfig) -> libfdt.Fdt:
    return libfdt.Fdt(
        Emulator(cfg, bootargs="console=ttySIF0").build_default_dtb()
    )


def _find(fdt: libfdt.Fdt, path: str) -> int:
    """按路径查找节点, 不存在时返回 -1."""
    return fdt.path_offset(path, libfdt.QUIET_NOTFOUND)


def _all_interrupt_props(fdt: libfdt.Fdt, node: int = 0) -> list[bytes]:
    """递归遍历全树, 收集每个节点 ``interrupts`` 属性的原始内容."""
    out: list[bytes] = []
    child = fdt.first_subnode(node, libfdt.QUIET_NOTFOUND)
    while child >= 0:
        try:
            out.append(bytes(fdt.getprop(child, "interrupts")))
        except libfdt.FdtException:
            pass  # 该节点没有 interrupts 属性
        out.extend(_all_interrupt_props(fdt, child))
        child = fdt.next_subnode(child, libfdt.QUIET_NOTFOUND)
    return out


# ============================================================
#  节点存在性
# ============================================================


class TestNetNodePresence:
    """设备树中只有 net0 的节点."""

    @pytest.fixture(autouse=True)
    def _legacy_cells(self, monkeypatch) -> None:
        """本类按 legacy 的中断单元数校验, 与编译期 AIA 开关无关."""
        monkeypatch.setattr(common, "PYREMU_AIA", False)

    def test_debuggee_side_node_present(self) -> None:
        """net0 的节点存在, 形制与 virtio-blk 节点一致."""
        fdt = _fdt(_cfg())
        node = _find(fdt, f"/soc/virtio@{NET0_BASE:x}")
        assert node >= 0, "net0 应进设备树"

        assert bytes(fdt.getprop(node, "compatible")) == b"virtio,mmio\x00"
        addr_hi, addr_lo, size_hi, size_lo = struct.unpack(
            ">IIII", bytes(fdt.getprop(node, "reg"))
        )
        assert (addr_hi << 32) | addr_lo == NET0_BASE
        assert (size_hi << 32) | size_lo == 0x200
        assert struct.unpack(">I", bytes(fdt.getprop(node, "interrupts"))) == (
            VIRTIO_NET0_IRQ,
        )

    def test_enclave_side_node_absent(self) -> None:
        """net1 的节点不存在."""
        fdt = _fdt(_cfg())
        assert _find(fdt, f"/soc/virtio@{NET1_BASE:x}") < 0, "net1 不得进设备树"

    def test_enclave_side_irq_absent_from_whole_tree(self) -> None:
        """net1 的中断源编号不出现在全树任何 ``interrupts`` 属性中.

        只有节点不存在还不够: 任何一处把该源号写进树里, 内核都会在自己的 S
        context 上使能它.
        """
        fdt = _fdt(_cfg())
        for raw in _all_interrupt_props(fdt):
            cells = struct.unpack(f">{len(raw) // 4}I", raw)
            assert VIRTIO_NET1_IRQ not in cells, (
                f"飞地侧源号出现在 interrupts={cells}"
            )

    @pytest.mark.parametrize(
        "has_net0,has_net1", [(False, True), (False, False)]
    )
    def test_nic_fdt_node(self, has_net0: bool, has_net1: bool) -> None:
        fdt = _fdt(_cfg(has_net0=has_net0, has_net1=has_net1))
        assert _find(fdt, f"/soc/virtio@{NET1_BASE:x}") < 0
        assert _find(fdt, f"/soc/virtio@{NET0_BASE:x}") < 0


class TestNetNodeInterruptEncoding:
    """中断单元数随中断模式变化."""

    def test_legacy_encoding_is_one_cell(self, monkeypatch) -> None:
        """legacy 下 APLIC 不在场, interrupts 取 PLIC 的一格编码."""
        monkeypatch.setattr(common, "PYREMU_AIA", False)
        fdt = _fdt(_cfg())
        node = _find(fdt, f"/soc/virtio@{NET0_BASE:x}")
        raw = bytes(fdt.getprop(node, "interrupts"))
        assert raw == struct.pack(">I", VIRTIO_NET0_IRQ)

    def test_aia_encoding_is_two_cells(self, monkeypatch) -> None:
        """AIA 下 interrupts 取 APLIC 的 ``<中断源编号 flags>`` 两格编码."""
        monkeypatch.setattr(common, "PYREMU_AIA", True)
        fdt = _fdt(_cfg())
        node = _find(fdt, f"/soc/virtio@{NET0_BASE:x}")
        raw = bytes(fdt.getprop(node, "interrupts"))
        assert raw == struct.pack(">II", VIRTIO_NET0_IRQ, _IRQ_TYPE_LEVEL_HIGH)
