# SPDX-LICENSE-IDENTIFIER: MIT
"""多个 virtio-blk 设备的配置、装配与设备树用例."""

from __future__ import annotations

from pathlib import Path

import libfdt

from pyremu.emulator import Emulator
from pyremu.peripheral.consts import VIRTIO_BLK_IRQ
from pyremu.platform import PlatformConfig, VirtioBlkConfig
from tests.conftest import make_test_config


def _disks(tmp_path: Path) -> tuple[Path, Path]:
    first = tmp_path / "root.img"
    second = tmp_path / "result.img"
    first.write_bytes(b"\0" * 4096)
    second.write_bytes(b"\0" * 8192)
    return first, second


def test_multiple_virtio_blks_are_registered(tmp_path: Path) -> None:
    first, second = _disks(tmp_path)
    config = make_test_config(
        extra_virtio_blks=(
            VirtioBlkConfig(
                base=0x1000_7000,
                irq=7,
                image=str(second),
                name="virtio_blk1",
            ),
        )
    )
    config.disk_image = str(first)
    emu = Emulator(config)
    try:
        blocks = emu.peripherals.virtio_blks
        assert [name for name, _ in blocks] == ["virtio_blk", "virtio_blk1"]
        primary = emu.peripherals.get("virtio_blk")
        extra = emu.peripherals.get("virtio_blk1")
        assert primary.image_path == str(first)
        assert extra.image_path == str(second)
        assert primary.base_addr == 0x1000_5000
        assert extra.base_addr == 0x1000_7000
        assert (int(primary.irq), extra.irq) == (int(VIRTIO_BLK_IRQ), 7)
        assert emu.bus.is_device_addr(0x1000_5000)
        assert emu.bus.is_device_addr(0x1000_7000)
    finally:
        emu.close()


def test_multiple_virtio_blks_in_dtb(tmp_path: Path) -> None:
    first, second = _disks(tmp_path)
    config = make_test_config(
        extra_virtio_blks=(
            VirtioBlkConfig(
                base=0x1000_7000, irq=7, image=str(second), name="virtio_blk1"
            ),
        )
    )
    config.disk_image = str(first)
    emu = Emulator(config)
    try:
        fdt = libfdt.Fdt(emu.build_default_dtb())
        assert fdt.path_offset("/soc/virtio@10005000") >= 0
        assert fdt.path_offset("/soc/virtio@10007000") >= 0
    finally:
        emu.close()


def test_extra_virtio_blk_config_roundtrip(tmp_path: Path) -> None:
    first, second = _disks(tmp_path)
    config = make_test_config(
        extra_virtio_blks=(
            VirtioBlkConfig(
                base=0x1000_7000, irq=7, image=str(second), name="virtio_blk1"
            ),
        )
    )
    config.disk_image = str(first)
    loaded = PlatformConfig.from_dict(config.to_dict())
    assert loaded.periph.extra_virtio_blks == config.periph.extra_virtio_blks
    assert loaded.disk_image == str(first)
