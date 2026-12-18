#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""调试器内存与反汇编测试共用的常量与构造辅助."""

from __future__ import annotations

from pyremu.core.hart import RiscvMode
from pyremu.memory.mmu import PTE
from pyremu.utils.parse_bin import FirmwareImage
from tests.conftest import make_test_dbg_buffered

RAM_BASE = 0x8000_0000
RAM_SIZE = 0x0040_0000
CODE_PA = RAM_BASE + 0x1000
DATA_PA = RAM_BASE + 0x8000
L1_BASE = RAM_BASE + 0x0002_0000
L2_BASE = RAM_BASE + 0x0002_1000
L3_BASE = RAM_BASE + 0x0002_2000
SATP_SV39 = 8 << 60
VA_TEXT = 0x1000
VA_DATA = 0x2000
HOLE_PA = 0x9000_0000
NOP = b"\x13\x00\x00\x00"
JAL_ZERO = bytes.fromhex("6f000000")

UNDEFINED_PA_VALUES = (
    0,
    0x1,
    0x12,
    0x123,
    0x1234,
    0x12345,
    0x123456,
    -2,
    3.14159265358979323846264338327950288,
    b"",
    b"\x00",
    b"\x01",
    "",
    "abc",
    0x1234_5678_90AB_CDEF,
    (1 << 64) - 1,
)
DEVICE_SPECS = (
    ("clint", "clint_base", 0x0200_0000),
    ("plic", "plic_base", 0x0C00_0000),
    ("uart", "uart_base", 0x1000_0000),
    ("spi", "spi_base", 0x1000_1000),
    ("i2c", "i2c_base", 0x1000_2000),
    ("gpio", "gpio_base", 0x1000_3000),
    ("crng", "crng_base", 0x1000_6000),
)


def _fw_image(
    symbols: dict | None = None,
    segments: list | None = None,
) -> FirmwareImage:
    return FirmwareImage(
        entry_point=CODE_PA,
        segments=list(segments or []),
        format="elf",
        symbols=dict(symbols or {}),
        symbol_ranges=[],
    )


def _write_pte(bus, pa: int, ppn: int, **flags) -> None:
    pte = PTE()
    pte.ppn = ppn & 0xF_FFFF_FFFF
    for name, value in flags.items():
        setattr(pte, name, value)
    bus.write(pa, pte.to_int().to_bytes(8, "little"))


def _map_page(bus, va: int, pa: int, **flags) -> None:
    """建立 4 KiB 页映射 VA 到 PA, 页表结构为 L1 指向 L2, L2 指向 L3."""
    _write_pte(bus, L1_BASE + ((va >> 30) & 0x1FF) * 8, L2_BASE >> 12, v=True)
    _write_pte(bus, L2_BASE + ((va >> 21) & 0x1FF) * 8, L3_BASE >> 12, v=True)
    _write_pte(
        bus, L3_BASE + ((va >> 12) & 0x1FF) * 8, pa >> 12, v=True, **flags
    )


def _enable_sv39(hart) -> None:
    """使 hart 以 S 模式在 Sv39 下运行, 根页表指向 L1_BASE."""
    hart.mode = RiscvMode.S
    hart.satp_val = SATP_SV39 | (L1_BASE >> 12)


def _code_dbg(image: FirmwareImage | None = None):
    """建立代码区已写入若干条 NOP 的调试器."""
    dbg, emu, buf = make_test_dbg_buffered(
        prog_cnt=CODE_PA, is_code_loaded=False, image=image
    )
    emu.bus.write(CODE_PA, NOP * 6)
    dbg.hart.pc = CODE_PA
    return dbg, emu, buf


def _sym_dbg():
    """建立内核符号表只含 k_main 的调试器."""
    dbg, emu, buf = _code_dbg()
    dbg._sym_symbols = {"k_main": CODE_PA}
    dbg._sym_ranges = []
    dbg._sym_symbols_pa = {"k_main": CODE_PA}
    dbg._sym_ranges_pa = []
    return dbg, emu, buf


def _vdasm_dbg(code: bytes = NOP * 4):
    """建立 Sv39 下 VA_TEXT 可读可执行的调试器."""
    dbg, emu, buf = make_test_dbg_buffered(
        prog_cnt=CODE_PA, is_code_loaded=False
    )
    emu.bus.write(DATA_PA, code)
    _map_page(emu.bus, VA_DATA, DATA_PA, r=True, x=True)
    _enable_sv39(dbg.hart)
    dbg.hart.pc = VA_DATA
    return dbg, emu, buf


def _device_of(emu, name: str):
    """按名称取中断控制器或外设."""
    if name in ("clint", "plic", "imsic", "aplic"):
        return getattr(emu.interrupts, name)
    return emu.peripherals.get(name)
