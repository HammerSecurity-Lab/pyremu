#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""dump_dtb 的主存大小取值.

设备树描述的主存必须容纳全部保留内存区间, 否则 build_default_dtb 报错退出.
未给出 --ram 时把预设的主存扩大到覆盖保留区间, 取值与 make emu 传给模拟器的
EMU_RAM_MB 相同.
"""

import struct

import libfdt
import pytest

from pyremu import configs_gen
from pyremu.platform import PlatformConfig
from pyremu.utils import dev_tree
from tools.dump_dtb import apply_ram_size, ram_size_covering_reserved


def _memory_reg(blob: bytes) -> tuple[int, int]:
    """读取 /memory 节点 reg 属性, 返回 (地址, 大小)."""
    fdt = libfdt.Fdt(blob)
    node = fdt.path_offset("/memory")
    addr_hi, addr_lo, size_hi, size_lo = struct.unpack(
        ">IIII", bytes(fdt.getprop(node, "reg"))
    )
    return ((addr_hi << 32) | addr_lo, (size_hi << 32) | size_lo)


def test_ram_size_covering_reserved_ranges():
    """保留区间止于 0x1130_0000_00 时, 主存须自 ram_base 起覆盖到该上界."""
    cfg = PlatformConfig()
    assert ram_size_covering_reserved(cfg) == 0x9300_0000


def test_default_ram_covers_reserved_ranges():
    """回归: 默认预设的主存须扩大到覆盖 mk/ 给出的保留区间.

    RAM_SIZE 的默认值只覆盖 128 MiB, 而保留区间止于 0x113000000; 不扩大主存时
    build_default_dtb 以 SystemExit 报错, dump_dtb 无法生成设备树.
    """
    cfg = PlatformConfig()
    assert cfg.ram_size == configs_gen.RAM_SIZE
    apply_ram_size(cfg, None)
    assert cfg.ram_size == 0x9300_0000
    blob = dev_tree.build_default_dtb(
        cfg, reserved_ranges=cfg.reserved_memory_ranges
    )
    assert _memory_reg(blob) == (0x8000_0000, 0x9300_0000)


def test_explicit_ram_below_reserved_ranges_raises():
    """显式给出小于保留区间上界的主存时, 生成设备树报错."""
    cfg = PlatformConfig()
    apply_ram_size(cfg, "128M")
    assert cfg.ram_size == 0x0800_0000
    with pytest.raises(SystemExit):
        dev_tree.build_default_dtb(
            cfg, reserved_ranges=cfg.reserved_memory_ranges
        )


def test_explicit_ram_covering_reserved_ranges_is_kept():
    """显式给出的主存足够容纳保留区间时, 按该取值生成设备树."""
    size = 4 * 1024**3
    cfg = PlatformConfig()
    apply_ram_size(cfg, "4G")
    assert cfg.ram_size == size
    blob = dev_tree.build_default_dtb(
        cfg, reserved_ranges=cfg.reserved_memory_ranges
    )
    assert _memory_reg(blob) == (0x8000_0000, size)


def test_other_ram_base_keeps_preset_ram_size():
    """主存基址与 mk/ 不同时保留区间不属于该平台, 不扩大主存."""
    cfg = PlatformConfig(ram_base=0)
    apply_ram_size(cfg, None)
    assert cfg.ram_size == configs_gen.RAM_SIZE


@pytest.mark.parametrize("preset", ["minimal", "sifive_u54"])
def test_generic_presets_have_no_reserved_memory(preset):
    """通用平台预设不继承 mk/ 的固件区与飞地池, 主存保持默认大小."""
    cfg = getattr(PlatformConfig, preset)()
    apply_ram_size(cfg, None)
    assert cfg.reserved_memory_ranges == []
    assert cfg.ram_size == configs_gen.RAM_SIZE

    blob = dev_tree.build_default_dtb(
        cfg, reserved_ranges=cfg.reserved_memory_ranges
    )
    assert _memory_reg(blob) == (configs_gen.RAM_BASE, configs_gen.RAM_SIZE)
    with pytest.raises(libfdt.FdtException):
        libfdt.Fdt(blob).path_offset("/reserved-memory")
