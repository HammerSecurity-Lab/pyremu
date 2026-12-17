# SPDX-LICENSE-IDENTIFIER: MIT

"""通用前缀树的计数与下一级分组."""

import pytest

from pyremu.basic_types import Trie


@pytest.mark.parametrize(
    ("items", "prefix", "expected"),
    [
        (["alpha", "alpine", "beta"], "al", 2),
        (["alpha", "alpine", "beta"], "alp", 2),
        (["alpha", "alpine", "beta"], "alpha", 1),
        (["alpha", "alpine", "beta"], "b", 1),
        (["alpha", "alpine", "beta"], "zz", 0),
        (["a", "b"], "", 2),
        (["a", "a"], "a", 2),
        ([[1, 2, 3], [1, 2, 4], [1, 3]], [1, 2], 2),
        ([[1, 2, 3], [1, 2, 4], [1, 3]], [1], 3),
    ],
)
def test_count(items, prefix, expected):
    assert Trie(items).count(prefix) == expected


@pytest.mark.parametrize(
    ("items", "prefix", "expected"),
    [
        (["alpha", "ax", "beta"], "a", [("l", 1), ("x", 1)]),
        (["alpha", "ax", "beta"], "", [("a", 2), ("b", 1)]),
        ([[1, 2, 3], [1, 2, 4], [1, 3]], [1], [(2, 2), (3, 1)]),
    ],
)
def test_child_counts(items, prefix, expected):
    assert Trie(items).child_counts(prefix) == expected
