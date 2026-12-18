#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""按 pair-wise 覆盖生成 Cargo 特性测试组合.

读取 Cargo.toml 中 [features] 的非 default 特性, 为每个特性取关闭与开启两种
取值, 生成覆盖任意两个特性全部取值对的组合子集.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import tomllib

from pyremu.utils.math.algo.covering import pairwise_combinations

DEFAULT_MANIFEST = (
    Path(__file__).resolve().parents[2]
    / "pyremu"
    / "lib"
    / "cpu"
    / "Cargo.toml"
)


def cargo_feature_names(manifest: Path) -> tuple[str, ...]:
    """读取 Cargo 清单中除 default 外的特性名."""
    data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    features = data.get("features", {})
    if not isinstance(features, dict):
        raise ValueError("Cargo.toml 的 features 必须是表")
    return tuple(name for name in features if name != "default")


def feature_matrix(manifest: Path) -> tuple[tuple[str, ...], ...]:
    """返回覆盖全部两两特性取值对的已启用特性集合."""
    names = cargo_feature_names(manifest)
    factors = {name: (False, True) for name in names}
    rows = pairwise_combinations(factors)
    return tuple(
        tuple(name for name, enabled in row.items() if enabled) for row in rows
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="生成 Cargo 特性的 pair-wise 测试组合"
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help="Cargo.toml 路径",
    )
    parser.add_argument(
        "--format",
        choices=("lines", "json"),
        default="lines",
    )
    args = parser.parse_args(argv)
    matrix = feature_matrix(args.manifest)
    if args.format == "json":
        print(
            json.dumps(
                [list(row) for row in matrix],
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    for row in matrix:
        print(",".join(row) if row else "-")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
