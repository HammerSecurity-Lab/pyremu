#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""
循环依赖检查。
预期上理应只有下列包导入nexus定义
且不得提供导出定义到nexus。
    emu
    debug
    memory
    termio
"""

from __future__ import annotations

import ast
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_nexus_dir = _PROJECT_ROOT / "pyremu" / "nexus"
_CRYPTO_DIR = _PROJECT_ROOT / "pyremu" / "crypto"
_SOCK_DIR = _PROJECT_ROOT / "pyremu" / "sock"
_DEBUG_DIR = _PROJECT_ROOT / "pyremu" / "debug"
_DEBUG_LOCAL_DIR = _DEBUG_DIR / "local"
_DEBUG_ENTRY = _DEBUG_DIR / "cli" / "__init__.py"
_LOWER_LAYER_DIRS = (
    _PROJECT_ROOT / "pyremu" / "lib",
    _PROJECT_ROOT / "pyremu" / "core",
    _PROJECT_ROOT / "pyremu" / "decoder",
    _PROJECT_ROOT / "pyremu" / "utils",
)
_ALLOWED_PREFIXES = (
    "pyremu.basic_types",
    "pyremu.lib",
    "pyremu.core.priv_defs",
    "pyremu.decoder",
    "pyremu.nexus",
    "pyremu.utils",
)


def _imports(path: Path) -> list[tuple[int, str]]:
    """返回文件内全部 pyremu 导入的 (行号, 模块全名)."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend(
                (node.lineno, alias.name)
                for alias in node.names
                if alias.name == "pyremu" or alias.name.startswith("pyremu.")
            )
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module == "pyremu":
                found.extend(
                    (node.lineno, f"pyremu.{alias.name}")
                    for alias in node.names
                )
            elif module.startswith("pyremu."):
                found.append((node.lineno, module))
    return found


def _violations(path: Path, is_allowed) -> list[str]:
    return [
        f"{path.relative_to(_PROJECT_ROOT)}:{lineno}: {module}"
        for lineno, module in _imports(path)
        if not is_allowed(module)
    ]


def test_nexus_imports_only_backends_and_helpers():
    """nexus 只导入实现后端与公共工具."""
    bad: list[str] = []
    for path in sorted(_nexus_dir.rglob("*.py")):
        bad += _violations(path, lambda m: m.startswith(_ALLOWED_PREFIXES))
    assert not bad, "\n".join(bad)


def test_crypto_imports_no_project_modules():
    """crypto 不依赖项目内其它子系统."""
    bad: list[str] = []
    for path in sorted(_CRYPTO_DIR.rglob("*.py")):
        bad += _violations(
            path,
            lambda m: m.startswith(("pyremu.crypto", "pyremu.utils")),
        )
    assert not bad, "\n".join(bad)


def test_sock_imports_only_crypto_and_helpers():
    """sock 不依赖调试命令层、执行引擎与协议实现."""
    bad: list[str] = []
    for path in sorted(_SOCK_DIR.rglob("*.py")):
        bad += _violations(
            path,
            lambda m: m.startswith(
                ("pyremu.crypto", "pyremu.sock", "pyremu.utils"),
            ),
        )
    assert not bad, "\n".join(bad)


def test_debug_backend_does_not_depend_on_local_mode():
    """后端接口不依赖本地实现与执行引擎."""
    path = _DEBUG_DIR / "backend.py"
    bad = _violations(
        path,
        lambda m: not m.startswith(("pyremu.emulator", "pyremu.debug.local")),
    )
    assert not bad, "\n".join(bad)


def test_debug_command_layer_does_not_import_local_mode():
    """命令层不导入本地模式; 只有入口与本地包自身可以导入."""
    bad: list[str] = []
    for path in sorted(_DEBUG_DIR.rglob("*.py")):
        if _DEBUG_LOCAL_DIR in path.parents or path == _DEBUG_ENTRY:
            continue
        bad += _violations(
            path, lambda m: not m.startswith("pyremu.debug.local")
        )
    assert not bad, "\n".join(bad)


def test_lower_layers_do_not_import_nexus():
    """不应出现循环依赖."""
    bad: list[str] = []
    for root in _LOWER_LAYER_DIRS:
        for path in sorted(root.rglob("*.py")):
            bad += _violations(
                path,
                lambda m: not m.startswith("pyremu.nexus"),
            )
    assert not bad, "nexus导入了自身的导出:\n" + "\n".join(bad)
