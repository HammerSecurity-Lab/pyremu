# SPDX-LICENSE-IDENTIFIER: MIT
"""查询结果编解码用例."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

import pytest

from pyremu.utils.txt_fmt import encode, encode_json, to_plain


class Kind(Enum):
    READY = "ready"


@dataclass(frozen=True)
class Item:
    name: str
    kind: Kind
    frames: tuple[int, ...]


def test_to_plain_converts_dataclass_and_enum() -> None:
    value = Item("tx", Kind.READY, (1, 2))
    assert to_plain(value) == {
        "name": "tx",
        "kind": "READY",
        "frames": [1, 2],
    }


@pytest.mark.parametrize(
    ("fmt", "needle"),
    [
        ("json", '"name": "tx"'),
        ("yaml", "name: tx"),
        ("ini", "name=tx"),
        ("txt", "name: tx"),
    ],
)
def test_formats_share_the_same_plain_value(fmt: str, needle: str) -> None:
    value = {"name": "tx", "frames": [1, 2]}
    assert needle in encode(value, fmt)


def test_encode_json_controls_layout() -> None:
    value = {"b": 1, "a": 2}
    assert encode_json(value) == '{"b": 1, "a": 2}'
    assert encode_json(value, is_sorted=True) == '{"a": 2, "b": 1}'
    assert (
        encode_json(value, is_sorted=True, is_compact=True) == '{"a":2,"b":1}'
    )
    assert encode_json(value, indent=2, is_sorted=True) == (
        '{\n  "a": 2,\n  "b": 1\n}'
    )
