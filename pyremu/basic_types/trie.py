# SPDX-LICENSE-IDENTIFIER: MIT
"""前缀树: 按键序列统计经过某前缀的条目数."""

from __future__ import annotations

from collections.abc import Hashable, Iterable
from typing import Generic, TypeVar

KeyT = TypeVar("KeyT", bound=Hashable)


class _TrieNode(Generic[KeyT]):
    """前缀树节点; count 为经过该节点的条目数."""

    __slots__ = ("children", "count")

    def __init__(self) -> None:
        self.children: dict[KeyT, _TrieNode[KeyT]] = {}
        self.count = 0


class Trie(Generic[KeyT]):
    """通用前缀树.

    条目与查询前缀都是键序列; 每个节点记录经过该前缀的条目数,
    空前缀的计数即全部条目数.
    """

    __slots__ = ("_root",)

    def __init__(self, items: Iterable[Iterable[KeyT]] = ()) -> None:
        self._root: _TrieNode[KeyT] = _TrieNode()
        for item in items:
            self.add(item)

    def add(self, item: Iterable[KeyT]) -> None:
        """加入一个条目."""
        node = self._root
        node.count += 1
        for key in item:
            child = node.children.get(key)
            if child is None:
                child = _TrieNode()
                node.children[key] = child
            node = child
            node.count += 1

    def count(self, prefix: Iterable[KeyT] = ()) -> int:
        """返回以 *prefix* 开头的条目数."""
        node = self._walk(prefix)
        return 0 if node is None else node.count

    def child_counts(
        self,
        prefix: Iterable[KeyT] = (),
    ) -> list[tuple[KeyT, int]]:
        """返回 *prefix* 下一级键与经过该键的条目数."""
        node = self._walk(prefix)
        if node is None:
            return []
        return [(key, child.count) for key, child in node.children.items()]

    def _walk(self, prefix: Iterable[KeyT]) -> _TrieNode[KeyT] | None:
        node = self._root
        for key in prefix:
            node = node.children.get(key)
            if node is None:
                return None
        return node
