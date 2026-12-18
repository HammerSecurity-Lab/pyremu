#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""配置常量检查与配置读取辅助的测试.

覆盖配置取值越界检查、设备区间分配、保留区间校验、环境变量与
configs_gen 默认值的优先次序, 以及 force_config 的临时覆盖与恢复.
"""

from __future__ import annotations

from contextlib import suppress
import json

import pytest

from pyremu import configs_gen
from pyremu.check_configs import (
    AddrSpaceKind,
    check_limits,
    check_reserved_ranges,
    DevAddrAttrs,
    DevAddrSpace,
    DevRange,
    MAX_PMP_ENTRIES,
    parse_dev_range,
    RANGE_LIMIT,
    validate_addr_spaces,
)
from pyremu.configs_aux import (
    cfg_bool,
    cfg_float,
    cfg_int,
    cfg_is_set,
    cfg_str,
    force_config,
)
from pyremu.platform import (
    DeviceExposure,
    DeviceKind,
    IrqDomain,
    MmioSlot,
    PeripheralConfig,
    PlatformConfig,
)
from pyremu.utils import dev_tree

ENV_NAME = "PYREMU_TEST_CFG_AUX"
UNSET_NAME = "PYREMU_TEST_CFG_AUX_UNSET"


@pytest.mark.parametrize(
    ("kwargs", "config_kwargs", "raises"),
    [
        # 取值合法
        (
            {
                "ram_size": 0x1000,
                "pmp_entries": 8,
                "harts_num": 1,
                "memory_limit": 0x1_0000,
            },
            None,
            None,
        ),
        # PMP 条目数取上界
        (
            {
                "ram_size": 0x1000,
                "pmp_entries": MAX_PMP_ENTRIES,
                "harts_num": 1,
                "memory_limit": 0x1_0000,
            },
            None,
            None,
        ),
        # RAM 恰好等于可用内存
        (
            {
                "ram_size": 0x1_0000,
                "pmp_entries": 8,
                "harts_num": 1,
                "memory_limit": 0x1_0000,
            },
            None,
            None,
        ),
        # PMP 条目数超过硬件上界
        (
            {
                "ram_size": 0x1000,
                "pmp_entries": MAX_PMP_ENTRIES + 1,
                "harts_num": 1,
                "memory_limit": 0x1_0000,
            },
            None,
            "PMP_ENTRIES",
        ),
        # PMP 条目数为 0 表示不实现 PMP, 属合法配置
        (
            {
                "ram_size": 0x1000,
                "pmp_entries": 0,
                "harts_num": 1,
                "memory_limit": 0x1_0000,
            },
            None,
            None,
        ),
        # hart 数为 0
        (
            {
                "ram_size": 0x1000,
                "pmp_entries": 8,
                "harts_num": 0,
                "memory_limit": 0x1_0000,
            },
            None,
            "NUM_HARTS",
        ),
        # RAM 超过可用内存
        (
            {
                "ram_size": 0x2_0000,
                "pmp_entries": 8,
                "harts_num": 1,
                "memory_limit": 0x1_0000,
            },
            None,
            "RAM_SIZE",
        ),
        # PlatformConfig 构造路径同样受检
        (None, {"pmp_entries": MAX_PMP_ENTRIES + 1}, "PMP_ENTRIES"),
        (None, {"harts_num": 0}, "NUM_HARTS"),
    ],
)
def test_config_limits(kwargs, config_kwargs, raises) -> None:
    """配置取值的检查: 合法值放行, 越界值以 SystemExit 报错.

    ``kwargs`` 非空时直接调用 ``check_limits``; 为空时按 ``config_kwargs``
    构造 ``PlatformConfig``, 核对构造路径同样执行检查.
    """
    if raises is None:
        check_limits(**kwargs)
        return
    with pytest.raises(SystemExit, match=raises):
        if kwargs is not None:
            check_limits(**kwargs)
        else:
            PlatformConfig(**config_kwargs)


@pytest.mark.parametrize(
    ("ranges", "expected_bases", "raises"),
    [
        # 互不冲突, 基址保持
        (
            [
                DevRange("ram", 0x8000_0000, 0x1_0000, is_fixed=True),
                DevRange("uart", 0x1000_0000, 0x1000),
            ],
            (0x8000_0000, 0x1000_0000),
            None,
        ),
        # 与 RAM 重叠, 移到 RAM 之后
        (
            [
                DevRange("ram", 0x8000_0000, 0x1_0000, is_fixed=True),
                DevRange("uart", 0x8000_0000, 0x1000),
            ],
            (0x8000_0000, 0x8001_0000),
            None,
        ),
        # 两设备重叠, 后者顺延一页
        (
            [
                DevRange("uart", 0x1000_0000, 0x1000),
                DevRange("spi", 0x1000_0000, 0x1000),
            ],
            (0x1000_0000, 0x1000_1000),
            None,
        ),
        # 固定区间不参与重新分配
        (
            [
                DevRange("rom", 0x4000_0000, 0x1_0000, is_fixed=True),
                DevRange("uart", 0x4000_0000, 0x1000),
            ],
            (0x4000_0000, 0x4001_0000),
            None,
        ),
        # 基址取 0 的区间跳过, 不占地址
        (
            [
                DevRange("ram", 0x8000_0000, 0x1000, is_fixed=True),
                DevRange("uart", 0, 0x1000),
                DevRange("spi", 0x8000_0000, 0x1000),
            ],
            (0x8000_0000, 0, 0x8000_1000),
            None,
        ),
        # 重新分配时遵守对齐
        (
            [
                DevRange("ram", 0x8000_0000, 0x1_0000, is_fixed=True),
                DevRange("imsic", 0x8000_0001, 0x2000, align=0x2000),
            ],
            (0x8000_0000, 0x8001_0000),
            None,
        ),
        # 地址上界内没有空位, 报错退出
        (
            [
                DevRange("ram", RANGE_LIMIT - 0x1000, 0x1000, is_fixed=True),
                DevRange("uart", RANGE_LIMIT - 0x1000, 0x2000),
            ],
            None,
            "没有可用的地址空间",
        ),
    ],
)
def test_parse_dev_range(ranges, expected_bases, raises) -> None:
    """设备区间的冲突检测: 无冲突保持原基址, 冲突者重新分配, 无空位报错."""
    if raises is not None:
        with pytest.raises(SystemExit, match=raises):
            parse_dev_range(ranges)
        return
    got = parse_dev_range(ranges)
    assert tuple(r.base_addr for r in got) == expected_bases


@pytest.mark.parametrize(
    ("ranges", "raises"),
    [
        ([(0x8000_0000, 0x1000)], None),
        ([(0x8000_0000, 0x0800_0000)], None),
        ([(0x8000_0000, 0x0800_0001)], SystemExit),
        ([(0x7FFF_FFFF, 0x1000)], SystemExit),
        ([(0, 0)], None),
    ],
)
def test_check_reserved_ranges(ranges, raises) -> None:
    """保留区间须落在主存之内, 越界或低于基址时以 SystemExit 报错."""
    if raises is None:
        check_reserved_ranges(0x8000_0000, 0x0800_0000, ranges)
        return
    with pytest.raises(SystemExit):
        check_reserved_ranges(0x8000_0000, 0x0800_0000, ranges)


def test_default_dtb_rejects_reserved_pool_outside_ram() -> None:
    """默认主存 128 MiB 放不下 2.25 GiB 的飞地内存池, 生成设备树必须报错.

    默认配置把内存池列为保留区间, 而 RAM_SIZE 的默认值只覆盖
    [0x8000_0000, 0x8800_0000), 交付出去就是一份区间越界的设备树;
    固件按池的地址清零内存时在主存上界触发存储访问故障.
    """
    cfg = PlatformConfig()
    with pytest.raises(SystemExit):
        dev_tree.build_default_dtb(
            cfg, reserved_ranges=cfg.reserved_memory_ranges
        )


class TestCfgStr:
    """字符串配置."""

    def test_env_value_wins(self, monkeypatch):
        """环境变量非空时返回该取值."""
        monkeypatch.setenv(ENV_NAME, "from_env")
        assert cfg_str(ENV_NAME) == "from_env"

    def test_falls_back_to_configs_gen(self, monkeypatch):
        """环境变量未设置时回退到 configs_gen 中的同名取值."""
        monkeypatch.delenv("TLB_ENTRIES", raising=False)
        assert cfg_str("TLB_ENTRIES") == str(configs_gen.TLB_ENTRIES)

    def test_unknown_name_falls_back_to_empty(self, monkeypatch):
        """configs_gen 中没有该名称时回退为空串."""
        monkeypatch.delenv(UNSET_NAME, raising=False)
        assert cfg_str(UNSET_NAME) == ""


class TestCfgBool:
    """布尔配置."""

    def test_env_value_other_than_zero_is_true(self, monkeypatch):
        """环境变量取值非 "0" 时得到 True."""
        monkeypatch.setenv(ENV_NAME, "1")
        assert cfg_bool(ENV_NAME) is True
        monkeypatch.setenv(ENV_NAME, "yes")
        assert cfg_bool(ENV_NAME) is True

    def test_env_zero_is_false(self, monkeypatch):
        """环境变量取值为 "0" 时得到 False."""
        monkeypatch.setenv(ENV_NAME, "0")
        assert cfg_bool(ENV_NAME) is False

    def test_falls_back_to_configs_gen(self, monkeypatch):
        """环境变量未设置时按 configs_gen 的默认值判定."""
        monkeypatch.delenv("PYREMU_AIA", raising=False)
        assert cfg_bool("PYREMU_AIA") is (configs_gen.PYREMU_AIA != 0)


class TestCfgInt:
    """整数配置."""

    def test_decimal_env_value(self, monkeypatch):
        """环境变量的十进制取值被解析."""
        monkeypatch.setenv(ENV_NAME, "1234")
        assert cfg_int(ENV_NAME) == 1234

    def test_hex_env_value(self, monkeypatch):
        """环境变量的 0x 前缀取值按十六进制解析."""
        monkeypatch.setenv(ENV_NAME, "0x200000")
        assert cfg_int(ENV_NAME) == 0x200000

    def test_falls_back_to_configs_gen(self, monkeypatch):
        """环境变量未设置时回退到 configs_gen 中的同名取值."""
        monkeypatch.delenv("FAST_LOAD_THRESHOLD", raising=False)
        assert cfg_int("FAST_LOAD_THRESHOLD") == configs_gen.FAST_LOAD_THRESHOLD

    def test_unknown_name_falls_back_to_zero(self, monkeypatch):
        """configs_gen 中没有该名称时回退为 0."""
        monkeypatch.delenv(UNSET_NAME, raising=False)
        assert cfg_int(UNSET_NAME) == 0


class TestCfgFloat:
    """浮点配置."""

    def test_env_value(self, monkeypatch):
        """环境变量的取值按浮点解析."""
        monkeypatch.setenv(ENV_NAME, "0.125")
        assert cfg_float(ENV_NAME) == 0.125

    def test_falls_back_to_configs_gen(self, monkeypatch):
        """环境变量未设置时回退到 configs_gen 中的同名取值."""
        monkeypatch.delenv(ENV_NAME, raising=False)
        monkeypatch.setattr(configs_gen, ENV_NAME, 0.25, raising=False)
        assert cfg_float(ENV_NAME) == 0.25

    def test_unknown_name_falls_back_to_zero(self, monkeypatch):
        """configs_gen 中没有该名称时回退为 0.0."""
        monkeypatch.delenv(UNSET_NAME, raising=False)
        assert cfg_float(UNSET_NAME) == 0.0


class TestCfgIsSet:
    """环境变量是否被显式设置."""

    def test_set_after_putenv(self, monkeypatch):
        """设置之后判定为已显式设置."""
        monkeypatch.delenv(UNSET_NAME, raising=False)
        assert not cfg_is_set(UNSET_NAME)
        monkeypatch.setenv(UNSET_NAME, "anything")
        assert cfg_is_set(UNSET_NAME)

    def test_empty_value_still_counts_as_set(self, monkeypatch):
        """取值为空串仍算已显式设置, 与未设置区分开."""
        monkeypatch.setenv(UNSET_NAME, "")
        assert cfg_is_set(UNSET_NAME)


class TestMmioSlots:
    """多实例设备由槽位描述, 设备种类与挂接属性分离."""

    def test_net_instances_share_kind(self):
        """两个网卡实例是同一设备种类, 只在挂接属性上不同."""
        periph = PeripheralConfig()
        net0 = periph.slot_named("net0")
        net1 = periph.slot_named("net1")

        assert net0.kind == net1.kind == "virtio_net"
        assert net0.irq_domain is IrqDomain.SUPERVISOR
        assert net1.irq_domain is IrqDomain.MACHINE
        assert net0.exposure is DeviceExposure.GUEST
        assert net1.exposure is DeviceExposure.PRIVATE

    def test_configure_slot_replaces_one_instance(self):
        """修改一个槽位不影响同一设备种类的其它实例."""
        periph = PeripheralConfig()
        net1_before = periph.slot_named("net1")

        periph.configure_slot("net0", base=0x1000_7000, irq=9)

        assert periph.slot_named("net0").base == 0x1000_7000
        assert periph.slot_named("net0").irq == 9
        assert periph.slot_named("net1") == net1_before

    def test_slot_kind_is_validated_and_typed(self):
        slot = MmioSlot(
            name="net0",
            kind="virtio_net",
            base=0x1000_7000,
            size=0x200,
            options=(
                ("mac", b"\x02\x00\x00\x00\x00\x01"),
                ("eiid", "7"),
            ),
        )
        assert slot.kind is DeviceKind.VIRTIO_NET
        assert slot.to_dict()["kind"] == "virtio_net"
        assert slot.bytes_option("mac", 6) == b"\x02\x00\x00\x00\x00\x01"
        assert slot.int_option("eiid") == 7
        with pytest.raises(ValueError):
            MmioSlot(
                name="bad",
                kind="not_a_device",
                base=0x1000,
                size=0x1000,
            )
        with pytest.raises(ValueError, match="缺少 kind"):
            MmioSlot.from_dict({"name": "bad", "base": 0, "size": 0x1000})

    def test_slot_option_accessors_validate_types(self):
        slot = MmioSlot(
            name="net0",
            kind=DeviceKind.VIRTIO_NET,
            base=0x1000_7000,
            size=0x200,
            options=(("mac", b"\x01\x02"), ("model", 3)),
        )
        with pytest.raises(ValueError, match="6 字节"):
            slot.bytes_option("mac", 6)
        with pytest.raises(ValueError, match="字符串"):
            slot.str_option("model")
        assert slot.bytes_option("missing", 6) is None
        assert slot.int_option("missing", 42) == 42

    def test_slots_deserialize_from_dict(self):
        """配置字典中的槽位表转为 MmioSlot, 枚举与选项一并转换."""
        cfg = PlatformConfig.from_dict(
            {
                "periph": {
                    "slots": [
                        {
                            "name": "net0",
                            "kind": "virtio_net",
                            "base": 0x1000_7000,
                            "size": 0x200,
                            "irq": 2,
                            "attrs": {
                                "is_prefetchable": True,
                                "is_cacheable": False,
                                "is_firmware_only": True,
                                "device_id": 42,
                            },
                            "options": [["mac", [2, 0, 0, 0, 0, 1]]],
                        }
                    ]
                }
            }
        )

        slot = cfg.periph.slot_named("net0")
        assert slot.irq_domain is IrqDomain.SUPERVISOR
        assert slot.exposure is DeviceExposure.GUEST
        assert slot.attrs == DevAddrAttrs(
            is_prefetchable=True,
            is_firmware_only=True,
            device_id=42,
        )
        assert not slot.is_guest_visible
        assert slot.option("mac") == bytes((2, 0, 0, 0, 0, 1))


class TestDevAddrSpace:
    """设备地址空间的属性、对齐与集合校验."""

    def test_default_config_exposes_address_spaces(self) -> None:
        cfg = PlatformConfig()
        spaces = cfg.addr_spaces()
        by_name = {space.name: space for space in spaces}
        assert by_name["ram"].kind is AddrSpaceKind.MAIN_MEMORY
        assert by_name["ram"].attrs.is_cacheable
        assert by_name["rom"].kind is AddrSpaceKind.BOOT_ROM
        assert by_name["uart"].kind is AddrSpaceKind.PLATFORM_MMIO
        assert by_name["uart"].owner == "uart"
        assert all(
            left.end <= right.base_addr
            for left, right in zip(spaces, spaces[1:])
        )

    def test_pcie_slot_uses_ecam_kind_and_slot_attrs(self) -> None:
        cfg = PlatformConfig.from_dict(
            {
                "periph": {
                    "slots": [
                        {
                            "name": "pcie",
                            "kind": "pci_host_bridge",
                            "base": 0x3000_0000,
                            "size": 0x10_0000,
                            "align": 0x10_0000,
                            "attrs": {
                                "is_prefetchable": True,
                                "device_id": 7,
                            },
                        }
                    ]
                }
            }
        )
        space = next(item for item in cfg.addr_spaces() if item.name == "pcie")
        assert space.kind is AddrSpaceKind.PCIE_ECAM
        assert space.owner == "pci_host_bridge"
        assert space.attrs.is_prefetchable
        assert space.attrs.device_id == 7

    def test_validation_rejects_overlap_and_misalignment(self) -> None:
        base = DevAddrSpace(
            "ram",
            AddrSpaceKind.MAIN_MEMORY,
            0x8000_0000,
            0x1000,
        )
        overlap = DevAddrSpace(
            "uart",
            AddrSpaceKind.PLATFORM_MMIO,
            0x8000_0000,
            0x1000,
        )
        with pytest.raises(ValueError, match="重叠"):
            validate_addr_spaces((base, overlap))
        with pytest.raises(ValueError, match="未按"):
            validate_addr_spaces(
                (
                    DevAddrSpace(
                        "misaligned",
                        AddrSpaceKind.PLATFORM_MMIO,
                        0x1000_0001,
                        0x1000,
                    ),
                )
            )
        with pytest.raises(ValueError, match="字节数须为正数"):
            validate_addr_spaces(
                (
                    DevAddrSpace(
                        "empty",
                        AddrSpaceKind.PLATFORM_MMIO,
                        0x1000_0000,
                        0,
                    ),
                )
            )
        with pytest.raises(ValueError, match="重复"):
            validate_addr_spaces(
                (
                    DevAddrSpace(
                        "same",
                        AddrSpaceKind.PLATFORM_MMIO,
                        0x1000_0000,
                        0x1000,
                    ),
                    DevAddrSpace(
                        "same",
                        AddrSpaceKind.PLATFORM_MMIO,
                        0x2000_0000,
                        0x1000,
                    ),
                )
            )

    def test_validation_checks_pmp_pcie_bar_and_msix_rules(self) -> None:
        with pytest.raises(ValueError, match="2 的幂"):
            validate_addr_spaces(
                (
                    DevAddrSpace(
                        "pmp",
                        AddrSpaceKind.PLATFORM_MMIO,
                        0x1000_0000,
                        0x3000,
                        attrs=DevAddrAttrs(is_pmp_coverable=True),
                    ),
                )
            )
        with pytest.raises(ValueError, match="PCIe BAR"):
            validate_addr_spaces(
                (
                    DevAddrSpace(
                        "bar",
                        AddrSpaceKind.PCIE_BAR,
                        0x1000_0000,
                        0x3000,
                    ),
                )
            )
        with pytest.raises(ValueError, match="MSI-X 表"):
            validate_addr_spaces(
                (
                    DevAddrSpace(
                        "msix",
                        AddrSpaceKind.MSIX_TABLE,
                        0x1000_0000,
                        24,
                    ),
                )
            )
        with pytest.raises(ValueError, match="MSI-X 挂起位数组"):
            validate_addr_spaces(
                (
                    DevAddrSpace(
                        "pba",
                        AddrSpaceKind.MSIX_PBA,
                        0x1000_0000,
                        4,
                    ),
                )
            )


class TestForceConfig:
    """force_config 上下文的临时覆盖."""

    def test_value_is_overridden_inside_and_restored_outside(self):
        """上下文内取到覆盖值, 退出后恢复原值."""
        original = configs_gen.PYREMU_AIA
        with force_config("PYREMU_AIA", 7):
            assert configs_gen.PYREMU_AIA == 7
        assert configs_gen.PYREMU_AIA == original

    def test_value_is_restored_when_body_raises(self):
        """上下文体内抛异常时同样恢复原值."""
        original = configs_gen.PYREMU_AIA
        with suppress(RuntimeError):
            with force_config("PYREMU_AIA", 9):
                raise RuntimeError("body failed")
        assert configs_gen.PYREMU_AIA == original


def test_platform_config_to_dict_is_json_serializable() -> None:
    """完整配置可直接序列化为 JSON, 供快照指纹比较使用."""
    cfg = PlatformConfig()
    data = cfg.to_dict()
    json.dumps(data)
    assert data["interrupt_mode"] == cfg.interrupt_mode.value
    assert data["periph"]["slots"][0]["irq_domain"] == "supervisor"
    assert data["periph"]["slots"][0]["options"][0][0] == "mac"
