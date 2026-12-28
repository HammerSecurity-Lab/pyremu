#!/usr/bin/env python3
# SPDX-LICENSE-IDENTIFIER: MIT
"""从 mk/*-defs.mk 的配置定义生成 pyremu/lib/cpu/src/configs_gen.rs."""

from __future__ import annotations

import os

from pyremu.utils.file_ops import write_generated
from pyremu.utils.type_aux.string import format_int_literal, parse_int
from tools.gen.config_env import INT_RE, REPO_ROOT, select_env

_OUTPUT_PATH = REPO_ROOT / "pyremu" / "lib" / "cpu" / "src" / "configs_gen.rs"

_BOOL_FIELDS: tuple[tuple[str, str], ...] = (
    ("CFG_NO_TLB", "PYREMU_NO_TLB"),
    ("CFG_NO_L2", "PYREMU_NO_L2"),
    ("CFG_AIA", "PYREMU_AIA"),
    ("CFG_H_EXT", "PYREMU_H_EXT"),
    ("CFG_HAS_SEMIHOSTING", "PYREMU_HAS_SEMIHOSTING"),
)

_INT_FIELDS: tuple[tuple[str, str, str], ...] = (
    ("TLB_ENTRIES", "usize", "TLB_ENTRIES"),
    ("IMSIC_M_BASE", "u64", "IMSIC_M_BASE"),
    ("IMSIC_S_BASE", "u64", "IMSIC_S_BASE"),
    ("CPU_FREQ_HZ", "u64", "CPU_FREQ_HZ"),
)


def _int_value(name: str, raw: str) -> int:
    if not INT_RE.fullmatch(raw):
        raise ValueError(f"{name} 不是合法整数: {raw!r}")
    return parse_int(raw)


def render(env: dict[str, str]) -> str:
    """把环境变量中的配置定义渲染为 Rust 常量定义源码."""
    selected = select_env(env)
    lines = [
        "// generated from mk/*-defs.mk by render_rust_configs.py — do not edit"
    ]
    for const_name, env_name in _BOOL_FIELDS:
        value = _int_value(env_name, selected[env_name])
        lines.append(
            f"pub const {const_name}: bool = "
            f"{'true' if value == 1 else 'false'};"
        )
    for const_name, rust_type, env_name in _INT_FIELDS:
        raw = selected[env_name]
        value = _int_value(env_name, raw)
        lines.append(
            f"pub const {const_name}: {rust_type} = "
            f"{format_int_literal(value, raw)};"
        )
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    write_generated(_OUTPUT_PATH, render(dict(os.environ)))
