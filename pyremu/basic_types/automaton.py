# SPDX-LICENSE-IDENTIFIER: MIT
"""通用状态自动机基类: 只维护状态与迁移边的定义."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Generic, TypeVar

LabelT = TypeVar("LabelT")
START_STATE = "start"


@dataclass
class AutomatonEdge(Generic[LabelT]):
    """自动机中的一条迁移边."""

    source: str
    destination: str
    label: LabelT


@dataclass(frozen=True)
class TransitionResult(Generic[LabelT]):
    """一次按标签推进自动机的结果."""

    edge: AutomatonEdge[LabelT]
    destination: str
    is_new: bool


class Automaton(Generic[LabelT]):
    """自动机的状态与迁移边容器; 具体迁移规则由子类实现."""

    def __init__(self, start_state: str = START_STATE) -> None:
        self._start_state = start_state
        self._states: set[str] = {start_state}
        self._outgoing: dict[str, list[AutomatonEdge[LabelT]]] = {}
        self._edge_order: list[AutomatonEdge[LabelT]] = []

    @property
    def start_state(self) -> str:
        return self._start_state

    @property
    def states(self) -> frozenset[str]:
        return frozenset(self._states)

    @property
    def edges(self) -> tuple[AutomatonEdge[LabelT], ...]:
        return tuple(self._edge_order)

    def add_state(self, state: str) -> str:
        """登记一个状态并返回其名称."""
        self._states.add(state)
        return state

    def add_edge(
        self,
        source: str,
        destination: str,
        label: LabelT,
    ) -> AutomatonEdge[LabelT]:
        """登记一条迁移边并返回该边."""
        if source not in self._states:
            raise ValueError(f"未知状态: {source}")
        if destination not in self._states:
            raise ValueError(f"未知状态: {destination}")
        edge = AutomatonEdge(
            source=source,
            destination=destination,
            label=label,
        )
        self._outgoing.setdefault(source, []).append(edge)
        self._edge_order.append(edge)
        return edge

    def outgoing(
        self,
        state: str,
    ) -> tuple[AutomatonEdge[LabelT], ...]:
        return tuple(self._outgoing.get(state, ()))


class NFA(Automaton[LabelT], ABC):
    """非确定状态自动机基类; 迁移构造与推进由子类实现."""

    @abstractmethod
    def extend(
        self,
        state: str,
        label: LabelT,
    ) -> TransitionResult[LabelT]:
        """按标签扩展或复用一条迁移."""

    @abstractmethod
    def step(
        self,
        states: Iterable[str],
        label: LabelT,
    ) -> frozenset[str]:
        """按状态集合推进并返回目标状态集合."""


class DFA(Automaton[LabelT], ABC):
    """确定有限状态自动机基类; 迁移构造与推进由子类实现."""

    @abstractmethod
    def extend(
        self,
        state: str,
        label: LabelT,
    ) -> TransitionResult[LabelT]:
        """按标签扩展或复用一条迁移."""

    @abstractmethod
    def step(
        self,
        states: Iterable[str],
        label: LabelT,
    ) -> frozenset[str]:
        """按状态集合推进并返回目标状态集合."""


__all__ = [
    "Automaton",
    "AutomatonEdge",
    "DFA",
    "NFA",
    "START_STATE",
    "TransitionResult",
]
