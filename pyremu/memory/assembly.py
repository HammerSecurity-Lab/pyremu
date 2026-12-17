# SPDX-LICENSE-IDENTIFIER: MIT
"""按平台配置装配内存子系统: 主存、L2 缓存与引导只读存储器."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyremu.memory.bus import Bus
from pyremu.memory.l2cache import L2Cache

if TYPE_CHECKING:
    from pyremu.platform import PlatformConfig


def create_bus(config: PlatformConfig) -> Bus:
    """创建共享总线, 并按配置注册引导只读存储器."""
    bus = Bus(
        ram_size=config.ram_size,
        ram_base=config.ram_base,
        l2_cache=L2Cache(size=config.l2_size),
    )
    if config.rom_base:
        bus.add_boot_rom(config.rom_base, config.rom_size)
    return bus
