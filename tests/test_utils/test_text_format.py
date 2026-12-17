# SPDX-LICENSE-IDENTIFIER: MIT
"""查询结果编解码用例."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

import pytest

from pyremu.utils.txt_fmt import encode, to_plain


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
