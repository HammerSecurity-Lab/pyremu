#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""测试 pyremu.debug.sym 的符号解析、内核符号加载、段查找与代码地址校验."""

from __future__ import annotations

from pathlib import Path

import pytest

from pyremu import configs_gen
from pyremu.core.hart import RiscvMode
from pyremu.core.mem_check_aux import MemoryAccessOps
from pyremu.debug import sym
from pyremu.utils.parse_bin import FirmwareSegment
from tests.conftest import make_test_dbg_buffered
from tests.test_dbg.sym.helpers import (
    _deployed_module,
    _fw_image,
    EXISTING_PATH,
    HOLE_ADDR,
    KERNEL_VA,
    MODULE_PA,
    MODULE_VA,
    NON_CANONICAL_VA,
    RAM_BASE,
    RAM_SIZE,
    SATP_SV39,
    USER_VA,
)


class TestReadByName:
    def test_gpr_is_read_by_number_name(self):
        dbg, emu, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        emu.harts[0].write_gpr(12, 0xDEAD)
        assert dbg._read_gpr_by_name("x12") == 0xDEAD

    def test_gpr_is_read_by_alias(self):
        dbg, emu, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        emu.harts[0].write_gpr(10, 0x1234)
        assert dbg._read_gpr_by_name("a0") == 0x1234

    def test_unknown_gpr_name_yields_zero(self):
        dbg, emu, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        emu.harts[0].write_gpr(0, 0xFFFF)
        assert dbg._read_gpr_by_name("x99") == 0

    def test_csr_is_read_by_name(self):
        dbg, emu, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        emu.harts[0].write_csr(0x305, 0x8000_1234)
        assert dbg._read_csr_by_name("mtvec") == 0x8000_1234

    def test_unknown_csr_name_yields_zero(self):
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        assert dbg._read_csr_by_name("nosuchcsr") == 0


class TestResolveSymbol:
    def test_range_containing_address_wins(self):
        ranges = [(0x1000, 0x1100, "probe"), (0x2000, 0x2100, "echo")]
        assert sym.SymLookupOps._resolve_symbol({}, 0x1050, ranges) == "probe"

    def test_second_range_is_selected(self):
        ranges = [(0x1000, 0x1100, "probe"), (0x2000, 0x2100, "echo")]
        assert sym.SymLookupOps._resolve_symbol({}, 0x2000, ranges) == "echo"

    def test_range_end_is_exclusive(self):
        """区间右端不包含: 命中落在 end 的地址须回退到后续判定."""
        ranges = [(0x1000, 0x1100, "probe")]
        assert sym.SymLookupOps._resolve_symbol({}, 0x1100, ranges) is None

    def test_exact_match_is_used_without_ranges(self):
        assert (
            sym.SymLookupOps._resolve_symbol({"main": 0x8000}, 0x8000) == "main"
        )

    def test_exact_match_runs_before_predecessor_fallback(self):
        """无区间信息时精确匹配优先于最近前驱."""
        symbols = {"_start": 0x7000, "main": 0x8000}
        assert sym.SymLookupOps._resolve_symbol(symbols, 0x8000) == "main"

    def test_gap_inside_range_span_yields_none(self):
        """地址落在区间跨度之内但不在任何区间内时放弃匹配."""
        ranges = [(0x1000, 0x1100, "probe"), (0x2000, 0x2100, "echo")]
        assert (
            sym.SymLookupOps._resolve_symbol({"mid": 0x1500}, 0x1800, ranges)
            is None
        )

    def test_address_before_range_span_falls_back_to_predecessor(self):
        ranges = [(0x1000, 0x1100, "probe")]
        assert (
            sym.SymLookupOps._resolve_symbol({"head": 0x0F00}, 0x0F00, ranges)
            == "head"
        )

    def test_address_after_range_span_falls_back_to_predecessor(self):
        ranges = [(0x1000, 0x1100, "probe")]
        assert (
            sym.SymLookupOps._resolve_symbol({"tail": 0x3000}, 0x3000, ranges)
            == "tail"
        )

    @pytest.mark.parametrize("name", ["$x", ".L0"])
    def test_assembler_local_names_are_skipped(self, name):
        symbols = {name: 0x1000}
        assert sym.SymLookupOps._resolve_symbol(symbols, 0x2000) is None

    def test_local_name_does_not_shadow_visible_predecessor(self):
        symbols = {".L0": 0x1800, "func": 0x1000}
        assert sym.SymLookupOps._resolve_symbol(symbols, 0x2000) == "func"

    def test_predecessor_beyond_limit_yields_none(self):
        """最近前驱相距超过 64 KiB 时不视为匹配."""
        assert (
            sym.SymLookupOps._resolve_symbol({"far": 0x1000}, 0x1000 + 0x10001)
            is None
        )

    def test_predecessor_at_limit_is_accepted(self):
        assert (
            sym.SymLookupOps._resolve_symbol({"far": 0x1000}, 0x1000 + 0x10000)
            == "far"
        )

    def test_empty_symbols_yield_none(self):
        assert sym.SymLookupOps._resolve_symbol({}, 0x1000) is None

    def test_successor_only_yields_none(self):
        assert (
            sym.SymLookupOps._resolve_symbol({"later": 0x2000}, 0x1000) is None
        )


class TestLoadKernelSymbols:
    def test_missing_file_reports_error(self, tmp_path):
        dbg, _, buf = make_test_dbg_buffered(ram_size=RAM_SIZE)
        missing = tmp_path / "vmlinux"
        assert dbg.load_kernel_symbols(str(missing)) is False
        assert "符号文件不存在" in buf.getvalue()

    def test_unparsable_file_reports_error(self, tmp_path, monkeypatch):
        src = tmp_path / "vmlinux"
        src.write_bytes(b"\x00")
        monkeypatch.setattr(sym.lookup, "parse_firmware", lambda *a, **k: None)
        dbg, _, buf = make_test_dbg_buffered(ram_size=RAM_SIZE)
        assert dbg.load_kernel_symbols(str(src)) is False
        assert "无法解析符号文件" in buf.getvalue()

    def test_non_elf_file_reports_error(self, tmp_path, monkeypatch):
        src = tmp_path / "kernel.bin"
        src.write_bytes(b"\x00")
        monkeypatch.setattr(
            sym.lookup,
            "parse_firmware",
            lambda *a, **k: _fw_image(fmt="raw"),
        )
        dbg, _, buf = make_test_dbg_buffered(ram_size=RAM_SIZE)
        assert dbg.load_kernel_symbols(str(src)) is False
        assert "需为 ELF" in buf.getvalue()

    def test_missing_symbol_table_reports_warning(self, tmp_path, monkeypatch):
        src = tmp_path / "vmlinux"
        src.write_bytes(b"\x00")
        monkeypatch.setattr(
            sym.lookup, "parse_firmware", lambda *a, **k: _fw_image()
        )
        dbg, _, buf = make_test_dbg_buffered(ram_size=RAM_SIZE)
        assert dbg.load_kernel_symbols(str(src)) is False
        assert "未找到符号表" in buf.getvalue()

    def test_default_base_address_is_reserved_mem_top(self, monkeypatch):
        image = _fw_image(
            entry_point=0x1000,
            symbols={"main": 0x1000},
            symbol_ranges=[(0x1000, 0x1100, "main")],
        )
        monkeypatch.setattr(sym.lookup, "parse_firmware", lambda *a, **k: image)
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        assert dbg.load_kernel_symbols(EXISTING_PATH) is True
        expected_base = RAM_BASE + configs_gen.FW_RESERVED_MEM_SIZE
        assert dbg._sym_load_offset == (
            (expected_base - 0x1000) & ((1 << 64) - 1)
        )
        assert dbg._sym_symbols_pa["main"] == (
            (0x1000 + dbg._sym_load_offset) & ((1 << 64) - 1)
        )

    def test_explicit_base_address_is_used(self, monkeypatch):
        image = _fw_image(entry_point=0x2000, symbols={"main": 0x2000})
        monkeypatch.setattr(sym.lookup, "parse_firmware", lambda *a, **k: image)
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        assert dbg.load_kernel_symbols(EXISTING_PATH, base_pa=0x9000) is True
        assert dbg._sym_load_offset == 0x7000
        assert dbg._sym_symbols_pa["main"] == 0x9000

    def test_loaded_state_is_recorded(self, monkeypatch):
        image = _fw_image(
            entry_point=0x1000,
            symbols={"main": 0x1000, "echo": 0x1200},
            symbol_ranges=[(0x1000, 0x1100, "main"), (0x1200, 0x1300, "echo")],
        )
        monkeypatch.setattr(sym.lookup, "parse_firmware", lambda *a, **k: image)
        dbg, _, buf = make_test_dbg_buffered(ram_size=RAM_SIZE)
        assert dbg.load_kernel_symbols(EXISTING_PATH) is True
        assert dbg._sym_symbols == {"main": 0x1000, "echo": 0x1200}
        assert dbg._sym_path == EXISTING_PATH
        assert dbg._sym_symbols_pa["echo"] == 0x1200 + dbg._sym_load_offset
        assert dbg._pa_to_va[dbg._sym_symbols_pa["echo"]] == 0x1200
        assert dbg._sym_ranges_pa[0] == (
            0x1000 + dbg._sym_load_offset,
            0x1100 + dbg._sym_load_offset,
            "main",
        )
        assert "已加载" in buf.getvalue()

    def test_physical_ranges_are_sorted_by_start(self, monkeypatch):
        """范围表按物理起始地址升序排列, 供二分查找使用."""
        image = _fw_image(
            entry_point=0x1000,
            symbols={"main": 0x1000},
            symbol_ranges=[(0x2000, 0x2100, "echo"), (0x1000, 0x1100, "main")],
        )
        monkeypatch.setattr(sym.lookup, "parse_firmware", lambda *a, **k: image)
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        dbg.load_kernel_symbols(EXISTING_PATH, base_pa=0x4000)
        starts = [r[0] for r in dbg._sym_ranges_pa]
        assert starts == sorted(starts)
        assert [r[2] for r in dbg._sym_ranges_pa] == ["main", "echo"]

    def test_reload_clears_previous_tables(self, monkeypatch):
        first = _fw_image(entry_point=0x1000, symbols={"old": 0x1000})
        second = _fw_image(entry_point=0x1000, symbols={"new": 0x1000})
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        monkeypatch.setattr(sym.lookup, "parse_firmware", lambda *a, **k: first)
        dbg.load_kernel_symbols(EXISTING_PATH)
        monkeypatch.setattr(
            sym.lookup, "parse_firmware", lambda *a, **k: second
        )
        assert dbg.load_kernel_symbols(EXISTING_PATH) is True
        assert dbg._sym_symbols == {"new": 0x1000}
        assert "old" not in dbg._sym_symbols_pa


class TestResolveSymAddr:
    def test_without_symbols_returns_none(self):
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        assert dbg._resolve_sym_addr(0x1000) is None

    def test_bare_mode_adds_load_offset(self):
        dbg, emu, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        dbg._sym_symbols = {"main": 0x1000}
        dbg._sym_load_offset = 0x2000
        assert dbg._resolve_sym_addr(0x1000) == 0x3000

    def test_bare_mode_wraps_around_64_bits(self):
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        dbg._sym_symbols = {"main": 0x1000}
        dbg._sym_load_offset = (1 << 64) - 0x1000
        assert dbg._resolve_sym_addr(0x2000) == 0x1000

    def test_translation_result_is_returned(self, monkeypatch):
        dbg, emu, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        dbg._sym_symbols = {"main": 0x1000}
        dbg._sym_load_offset = 0x2000
        emu.harts[0].satp_val = SATP_SV39
        monkeypatch.setattr(
            MemoryAccessOps,
            "translate_addr",
            lambda *a, **k: (True, 0x4000),
        )
        assert dbg._resolve_sym_addr(KERNEL_VA) == 0x4000

    def test_original_address_is_kept_when_translation_fails(self, monkeypatch):
        dbg, emu, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        dbg._sym_symbols = {"main": 0x1000}
        dbg._sym_load_offset = 0x2000
        emu.harts[0].satp_val = SATP_SV39
        monkeypatch.setattr(
            MemoryAccessOps,
            "translate_addr",
            lambda *a, **k: (False, 0),
        )
        assert dbg._resolve_sym_addr(KERNEL_VA) == KERNEL_VA


class TestSymLookupName:
    def test_without_symbols_returns_none(self):
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        assert dbg._sym_lookup_name(0x1000) is None

    def test_bare_mode_with_physical_table_uses_physical(self):
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        dbg._sym_symbols = {"va_name": 0x1000}
        dbg._sym_symbols_pa = {"pa_name": 0x2000}
        dbg._sym_ranges_pa = [(0x2000, 0x2100, "pa_name")]
        assert dbg._sym_lookup_name(0x2050) == "pa_name"

    def test_bare_mode_without_physical_table_falls_back_to_va(self):
        """未建立物理表时沿用类 VA 表."""
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        dbg._sym_symbols = {"va_name": 0x1000}
        dbg._sym_ranges = [(0x1000, 0x1100, "va_name")]
        assert dbg._sym_lookup_name(0x1050) == "va_name"

    def test_translated_mode_uses_va_table(self):
        dbg, emu, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        dbg._sym_symbols = {"va_name": 0x1000}
        dbg._sym_symbols_pa = {"pa_name": 0x2000}
        emu.harts[0].satp_val = SATP_SV39
        dbg._sym_ranges = [(0x1000, 0x1100, "va_name")]
        assert dbg._sym_lookup_name(0x1050) == "va_name"

    def test_address_far_from_any_symbol_returns_none(self):
        """最近前驱相距超过 64 KiB 时不给出名称."""
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        dbg._sym_symbols = {"va_name": 0x1000}
        dbg._sym_ranges = [(0x1000, 0x1100, "va_name")]
        assert dbg._sym_lookup_name(0x1000 + 0x10001) is None


class TestResolveAnySymbolName:
    def test_without_firmware_image_uses_kernel_symbols(self):
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        dbg._sym_symbols = {"kern": 0x1000}
        dbg._sym_ranges = [(0x1000, 0x1100, "kern")]
        assert dbg._resolve_any_symbol_name(0x1050) == "kern"

    def test_firmware_symbol_wins(self):
        image = _fw_image(
            symbols={"fw_main": 0x1000},
            symbol_ranges=[(0x1000, 0x1100, "fw_main")],
        )
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE, image=image)
        dbg._sym_symbols = {"kern": 0x1000}
        assert dbg._resolve_any_symbol_name(0x1050) == "fw_main"

    def test_kernel_symbols_are_consulted_after_firmware_miss(self):
        image = _fw_image(
            symbols={"fw_main": 0x1000},
            symbol_ranges=[(0x1000, 0x1100, "fw_main")],
        )
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE, image=image)
        dbg._sym_symbols = {"kern": 0x50000}
        dbg._sym_ranges = [(0x50000, 0x50100, "kern")]
        assert dbg._resolve_any_symbol_name(0x50050) == "kern"

    def test_firmware_load_offset_is_subtracted(self):
        image = _fw_image(
            symbols={"fw_main": 0x1000},
            symbol_ranges=[(0x1000, 0x1100, "fw_main")],
        )
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE, image=image)
        dbg._load_offset = 0x8000_0000
        assert dbg._resolve_any_symbol_name(0x8000_1050) == "fw_main"

    def test_image_without_symbols_uses_kernel_symbols(self):
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE, image=_fw_image())
        dbg._sym_symbols = {"kern": 0x1000}
        assert dbg._resolve_any_symbol_name(0x1000) == "kern"


class TestModuleNameAt:
    @staticmethod
    def _make_dbg():
        dbg, emu, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        dbg._sym_mods = [_deployed_module("sittim::fault")]
        hart = emu.harts[0]
        hart.mode = RiscvMode.S
        hart.satp_val = SATP_SV39
        return dbg, hart

    def test_deployed_physical_address_resolves(self):
        dbg, _ = self._make_dbg()
        assert dbg._module_name_at(MODULE_PA) == "sittim::fault"

    def test_translated_address_resolves_module(self, monkeypatch):
        """按物理地址部署的模块经调试翻译的物理地址命中符号.

        该模块没有虚拟区间, S 模式的虚拟地址只能经翻译命中.
        """
        dbg, _ = self._make_dbg()
        seen: dict = {}

        def translate(h, va, **kwargs):
            seen.update(kwargs)
            return True, MODULE_PA

        monkeypatch.setattr(MemoryAccessOps, "translate_addr", translate)
        assert dbg._module_name_at(MODULE_VA) == "sittim::fault"
        assert seen.get("is_hart_access") is False

    def test_untranslatable_address_returns_none(self, monkeypatch):
        dbg, _ = self._make_dbg()
        monkeypatch.setattr(
            MemoryAccessOps,
            "translate_addr",
            lambda *a, **k: (False, 0),
        )
        assert dbg._module_name_at(MODULE_VA) is None


class TestFindSegment:
    def test_without_image_returns_none(self):
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        assert dbg._find_segment(0x1000) is None

    def test_containing_segment_is_returned(self):
        segs = [
            FirmwareSegment(
                vaddr=0x1000, data=b"\x00", memsz=0x100, name=".text"
            ),
            FirmwareSegment(
                vaddr=0x2000, data=b"\x00", memsz=0x100, name=".data"
            ),
        ]
        dbg, _, _ = make_test_dbg_buffered(
            ram_size=RAM_SIZE, image=_fw_image(segments=segs)
        )
        assert dbg._find_segment(0x2050).name == ".data"

    def test_bss_tail_is_inside_segment(self):
        """memsz 大于文件内容时, 零填充部分仍属该段."""
        segs = [
            FirmwareSegment(
                vaddr=0x1000, data=b"\x00", memsz=0x1000, name=".bss"
            )
        ]
        dbg, _, _ = make_test_dbg_buffered(
            ram_size=RAM_SIZE, image=_fw_image(segments=segs)
        )
        assert dbg._find_segment(0x1F00).name == ".bss"

    def test_address_at_segment_end_is_outside(self):
        segs = [
            FirmwareSegment(
                vaddr=0x1000, data=b"\x00", memsz=0x100, name=".text"
            )
        ]
        dbg, _, _ = make_test_dbg_buffered(
            ram_size=RAM_SIZE, image=_fw_image(segments=segs)
        )
        assert dbg._find_segment(0x1100) is None

    def test_address_in_no_segment_returns_none(self):
        segs = [
            FirmwareSegment(
                vaddr=0x1000, data=b"\x00", memsz=0x100, name=".text"
            )
        ]
        dbg, _, _ = make_test_dbg_buffered(
            ram_size=RAM_SIZE, image=_fw_image(segments=segs)
        )
        assert dbg._find_segment(0x9000) is None


class TestIsValidCodeVa:
    def test_bare_mode_accepts_ram_address(self):
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        assert dbg._is_valid_code_va(RAM_BASE) is True

    def test_bare_mode_rejects_hole_address(self):
        dbg, _, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        assert dbg._is_valid_code_va(HOLE_ADDR) is False

    def test_machine_mode_falls_back_to_physical_check(self):
        """M 模式恒用 Bare 语义, 即使 satp 已设定翻译模式."""
        dbg, emu, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        hart = emu.harts[0]
        hart.satp_val = SATP_SV39
        hart.mode = RiscvMode.M
        assert dbg._is_valid_code_va(RAM_BASE) is True
        assert dbg._is_valid_code_va(KERNEL_VA) is False

    @pytest.mark.parametrize("mode", [RiscvMode.S, RiscvMode.D])
    def test_supervisor_mode_accepts_kernel_va(self, mode):
        dbg, emu, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        hart = emu.harts[0]
        hart.satp_val = SATP_SV39
        hart.mode = mode
        assert dbg._is_valid_code_va(KERNEL_VA) is True

    @pytest.mark.parametrize("mode", [RiscvMode.S, RiscvMode.D])
    def test_supervisor_mode_rejects_user_va(self, mode):
        dbg, emu, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        hart = emu.harts[0]
        hart.satp_val = SATP_SV39
        hart.mode = mode
        assert dbg._is_valid_code_va(USER_VA) is False

    def test_user_mode_accepts_user_va(self):
        dbg, emu, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        hart = emu.harts[0]
        hart.satp_val = SATP_SV39
        hart.mode = RiscvMode.U
        assert dbg._is_valid_code_va(USER_VA) is True

    def test_user_mode_rejects_kernel_va(self):
        dbg, emu, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        hart = emu.harts[0]
        hart.satp_val = SATP_SV39
        hart.mode = RiscvMode.U
        assert dbg._is_valid_code_va(KERNEL_VA) is False

    def test_non_canonical_address_is_rejected(self):
        dbg, emu, _ = make_test_dbg_buffered(ram_size=RAM_SIZE)
        hart = emu.harts[0]
        hart.satp_val = SATP_SV39
        hart.mode = RiscvMode.S
        assert dbg._is_valid_code_va(NON_CANONICAL_VA) is False


def test_module_file_exists():
    """测试对象为 pyremu/debug/sym/__init__.py, 避免导入到同名替身."""
    module_path = Path(sym.__file__)
    assert module_path.name == "__init__.py"
    assert module_path.parent.name == "sym"
