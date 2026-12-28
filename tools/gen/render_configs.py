#!/usr/bin/env python3
# SPDX-LICENSE-IDENTIFIER: MIT
"""从 mk/*-defs.mk 的配置定义生成 pyremu/configs_gen.py."""

from __future__ import annotations

import json
import os

from pyremu.utils.file_ops import (
    is_path_text,
    resolve_against,
    write_generated,
)
from pyremu.utils.type_aux.string import format_int_literal, parse_int
from tools.gen.config_env import (
    INT_RE,
    parse_reserved_mem,
    REPO_ROOT,
    select_env,
)

_OUTPUT_PATH = REPO_ROOT / "pyremu" / "configs_gen.py"


def _int_literal(name: str, raw: str) -> str:
    if not INT_RE.fullmatch(raw):
        raise ValueError(f"{name} 不是合法整数: {raw!r}")
    return format_int_literal(parse_int(raw), raw)


def render(env: dict[str, str]) -> str:
    """把环境变量中的配置定义渲染为 configs_gen.py 源码."""
    selected = {name: value.strip() for name, value in select_env(env).items()}
    if "RESERVED_MEM" not in selected:
        raise ValueError("缺少 RESERVED_MEM")
    lines = [
        "# generated from mk/*-defs.mk by render_configs.py: do not edit",
        "RESERVED_MEM = [",
    ]
    for base, size, name, purpose in parse_reserved_mem(
        selected["RESERVED_MEM"]
    ):
        lines.append(
            f"    ({base:#x}, {size:#x}, "
            f"{json.dumps(name)}, {json.dumps(purpose)}),"
        )
    lines.extend(["]", ""])
    for name in sorted(selected):
        if name == "RESERVED_MEM":
            continue
        raw = selected[name]
        if INT_RE.fullmatch(raw):
            lines.append(f"{name} = {_int_literal(name, raw)}")
        elif name.startswith("PROTO_") and is_path_text(raw):
            lines.append(
                f"{name} = {json.dumps(resolve_against(raw, REPO_ROOT))}"
            )
        else:
            lines.append(f"{name} = {json.dumps(raw)}")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    write_generated(_OUTPUT_PATH, render(dict(os.environ)))
