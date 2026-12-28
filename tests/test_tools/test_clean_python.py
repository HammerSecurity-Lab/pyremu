#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""Python 缓存清理脚本的覆盖范围与排除目录."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "tools" / "clean" / "clean_python.sh"


def test_clean_python_removes_repository_caches(tmp_path: Path) -> None:
    tools = tmp_path / "tools" / "clean"
    tools.mkdir(parents=True)
    shutil.copy2(SCRIPT, tools / "clean_python.sh")
    removed = (
        tmp_path / "pyremu" / "__pycache__",
        tmp_path / "tests" / "__pycache__",
        tmp_path / "tools" / "run" / "__pycache__",
        tmp_path / "bsp" / "trig_proto" / "args" / "__pycache__",
        tmp_path / "pyremu" / ".pytest_cache",
        tmp_path / "tests" / ".mypy_cache",
    )
    preserved = (
        tmp_path / "bsp" / "os" / "linux" / "scripts" / "__pycache__",
        tmp_path / "vendor" / "lib" / "__pycache__",
    )
    for path in (*removed, *preserved):
        path.mkdir(parents=True)
    generated = tmp_path / "pyremu" / "configs_gen.py"
    generated.write_text("x")

    subprocess.run(
        [str(tools / "clean_python.sh")],
        check=True,
    )

    assert all(not path.exists() for path in removed)
    assert all(path.exists() for path in preserved)
    assert not generated.exists()
