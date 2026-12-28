# SPDX-LICENSE-IDENTIFIER: MIT
"""普通对象的文本格式呈现: JSON、YAML、INI 与纯文本.

本模块只负责把值转换为文本, 不包含反向解析.
"""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from enum import Enum
import json
from typing import Any

import yaml

from pyremu.utils.wrapper import silent_on_err

FORMATS = ("json", "yaml", "ini", "txt")


def to_plain(value: Any) -> Any:
    """转换 dataclass、Enum、bytes、列表与字典; 标量原样返回."""
    if isinstance(value, Enum):
        return value.name
    if isinstance(value, bytes):
        return value.hex()
    if is_dataclass(value) and not isinstance(value, type):
        return to_plain(asdict(value))
    if isinstance(value, dict):
        return {key: to_plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [to_plain(item) for item in value]
    return value


TxtRow = tuple[str, Any]


def _flatten(value: Any, prefix: str = "") -> list[TxtRow]:
    if isinstance(value, dict):
        rows: list[TxtRow] = []
        for key, item in value.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            rows.extend(_flatten(item, name))
        return rows
    if isinstance(value, list):
        rows = []
        for index, item in enumerate(value):
            rows.extend(_flatten(item, f"{prefix}[{index}]"))
        return rows
    return [(prefix, value)]


def encode_json(
    value: Any,
    *,
    indent: int | None = None,
    is_sorted: bool = False,
    is_compact: bool = False,
) -> str:
    """把普通对象编码为 JSON 文本; 布局选项按关键字传入."""
    options: dict[str, Any] = {
        "ensure_ascii": False,
        "indent": indent,
        "sort_keys": is_sorted,
    }
    if is_compact:
        options["separators"] = (",", ":")
    return json.dumps(value, **options)


@silent_on_err
def decode_json(text: str) -> Any | None:
    """解析 JSON 文本; 解析失败时返回 None."""
    return json.loads(text)


def encode(value: Any, fmt: str = "json") -> str:
    """按调用方选择的文本格式编码普通对象."""
    if fmt == "json":
        return encode_json(value, indent=2) + "\n"
    if fmt == "yaml":
        return yaml.safe_dump(value, allow_unicode=True, sort_keys=False)
    if fmt == "ini":
        return "".join(f"{key}={item}\n" for key, item in _flatten(value))
    if fmt == "txt":
        return "".join(f"{key}: {item}\n" for key, item in _flatten(value))
    raise ValueError(f"未知编码格式: {fmt}")


__all__ = ["decode_json", "FORMATS", "encode", "encode_json", "to_plain"]
