#!/usr/bin/env python3
# SPDX-LICENSE-IDENTIFIER: MIT
"""解析 mk/*-defs.mk 声明的配置定义与对应环境变量取值."""

from __future__ import annotations

from pathlib import Path
import re

from pyremu.utils.type_aux.string import parse_reserved_memory_item

REPO_ROOT = Path(__file__).resolve().parents[2]
MK_DIR = REPO_ROOT / "mk"

_ASSIGN_RE = re.compile(
    r"^\s*(?P<name>[A-Z][A-Z0-9_]*)\s*(?::=|\?=|=)",
    re.MULTILINE,
)
INT_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")


def defined_names() -> set[str]:
    """返回 mk/*-defs.mk 中大写变量定义的名字集合."""
    names: set[str] = set()
    for path in sorted(MK_DIR.glob("*-defs.mk")):
        text = path.read_text(encoding="utf-8")
        names.update(match.group("name") for match in _ASSIGN_RE.finditer(text))
    return names


def select_env(env: dict[str, str]) -> dict[str, str]:
    """从环境变量中筛选 mk/*-defs.mk 声明过的配置项."""
    names = defined_names()
    return {name: value for name, value in env.items() if name in names}


def parse_reserved_mem(raw: str) -> list[tuple[int, int, str, str]]:
    """按共享保留内存文法解析空白分隔的列表."""
    return [parse_reserved_memory_item(item) for item in raw.split()]
