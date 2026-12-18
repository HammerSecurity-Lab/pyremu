# SPDX-LICENSE-IDENTIFIER: MIT
"""riscv-tests 工具的测试名解析、ISA 过滤与产物扫描."""

from __future__ import annotations

from pathlib import Path

import pytest

from tools.run.riscv_tests import RiscvTest, RiscvTestsTool


class TestRiscvTestName:
    def test_parses_privilege_extension_and_variant(self) -> None:
        test = RiscvTest.parse_name(
            "rv64uzbb-p-ror",
            Path("rv64uzbb-p-ror"),
        )
        assert test is not None
        assert test.extensions == ("zbb",)
        assert test.variant == "p"

    def test_parses_supervisor_test(self) -> None:
        test = RiscvTest.parse_name(
            "rv64si-v-csr",
            Path("rv64si-v-csr"),
        )
        assert test is not None
        assert test.extensions == ("i",)
        assert test.variant == "v"

    def test_ignores_non_matching_names(self) -> None:
        assert RiscvTest.parse_name("rv32ui-p-add", Path("x")) is None
        assert RiscvTest.parse_name("Makefile", Path("x")) is None
        assert RiscvTest.parse_name("rv64ui-p-add.dump", Path("x")) is None


class TestRiscvTestsTool:
    def _vendor(self, tmp_path: Path) -> Path:
        root = tmp_path / "vendor"
        root.mkdir()
        for name in (
            "rv64ui-p-add",
            "rv64ui-v-add",
            "rv64uzbb-p-ror",
            "rv64uzbc-p-clmul",
            "rv64uzicond-p-czero_eqz",
            "rv64ui-p-add.dump",
        ):
            (root / name).write_text("")
        return root

    def test_discover_filters_by_supported_isa(self, tmp_path: Path) -> None:
        vendor = self._vendor(tmp_path)
        tool = RiscvTestsTool(
            vendor_dir=vendor,
            output_dir=tmp_path / "out",
            isa="rv64imac_zbb",
        )
        names = [test.name for test in tool.selected_vendor_tests()]
        assert names == ["rv64ui-p-add", "rv64ui-v-add", "rv64uzbb-p-ror"]
        assert "rv64uzbc-p-clmul" not in names
        assert "rv64ui-p-add.dump" not in names

    def test_filter_expression_selects_subset(self, tmp_path: Path) -> None:
        tool = RiscvTestsTool(
            vendor_dir=self._vendor(tmp_path),
            output_dir=tmp_path / "out",
            isa="rv64imac_zbb",
        )
        tests = tool.selected_vendor_tests()
        selected = tool._filter_tests(tests, r"v-add$")
        assert [test.name for test in selected] == ["rv64ui-v-add"]

    def test_build_without_vendor_raises(self, tmp_path: Path) -> None:
        tool = RiscvTestsTool(
            vendor_dir=tmp_path / "missing",
            output_dir=tmp_path / "out",
        )
        assert not tool.has_vendor()
        with pytest.raises(FileNotFoundError):
            tool.build()

    def test_default_output_is_under_tests_build(self) -> None:
        tool = RiscvTestsTool()
        assert tool.output_dir.parts[-3:] == (
            "tests",
            "build",
            "riscv-tests",
        )
