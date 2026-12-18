# SPDX-LICENSE-IDENTIFIER: MIT
"""Cargo 特性 pair-wise 组合生成用例."""

from __future__ import annotations

from itertools import combinations
from pathlib import Path

from tools.gen.feature_matrix import cargo_feature_names, feature_matrix


def _write_manifest(tmp_path: Path, names: tuple[str, ...]) -> Path:
    path = tmp_path / "Cargo.toml"
    lines = ["[package]", 'name = "probe"', 'version = "0.1.0"']
    lines.append("[features]")
    lines.append("default = []")
    lines.extend(f"{name} = []" for name in names)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_feature_matrix_covers_every_feature_pair(tmp_path: Path) -> None:
    names = ("alpha", "beta", "gamma", "delta", "epsilon")
    manifest = _write_manifest(tmp_path, names)
    matrix = feature_matrix(manifest)
    enabled_sets = {frozenset(row) for row in matrix}
    assert len(enabled_sets) < 2 ** len(names)
    for left, right in combinations(names, 2):
        for left_on in (False, True):
            for right_on in (False, True):
                assert any(
                    (left in row) is left_on and (right in row) is right_on
                    for row in enabled_sets
                ), (left, left_on, right, right_on)


def test_cargo_feature_names_excludes_default(tmp_path: Path) -> None:
    manifest = _write_manifest(tmp_path, ("trace",))
    assert cargo_feature_names(manifest) == ("trace",)
    assert set(feature_matrix(manifest)) == {(), ("trace",)}
