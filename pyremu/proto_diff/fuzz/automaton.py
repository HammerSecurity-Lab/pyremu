# SPDX-LICENSE-IDENTIFIER: MIT
"""协议轨迹自动机: 合并轨迹并维护迁移边的遍历优先级."""

from __future__ import annotations

from collections.abc import Callable, Iterable
import random

from pyremu.basic_types.automaton import (
    AutomatonEdge,
    DFA,
    START_STATE,
    TransitionResult,
)
from pyremu.proto_diff.types import EventLabel, TraceEvent

EdgeKey = tuple[str, EventLabel]
TraceEdges = tuple[AutomatonEdge[EventLabel], ...]


class TraceAutomaton(DFA[EventLabel]):
    """由轨迹路径合并得到的协议流程状态自动机.

    同一状态同一标签复用已有边, 否则创建新边并登记新状态. 新边初始
    访问次数为 0, 优先级为 1; 再次经过该边时访问次数增加, 优先级按
    ``1 / (1 + visits)`` 衰减.
    """

    def __init__(
        self,
        label_fn: Callable[[TraceEvent], EventLabel] = TraceEvent.to_label,
    ) -> None:
        super().__init__(START_STATE)
        self._label_fn = label_fn
        self._index: dict[EdgeKey, AutomatonEdge[EventLabel]] = {}
        self._next_state = 0
        self._edge_visits: dict[int, int] = {}
        self.state = self.start_state

    @property
    def is_deterministic(self) -> bool:
        return True

    def label_for(self, event: TraceEvent) -> EventLabel:
        return self._label_fn(event)

    def visits(self, edge: AutomatonEdge[EventLabel]) -> int:
        """返回一条迁移边已重复经过的次数."""
        return self._edge_visits.get(id(edge), 0)

    def priority(self, edge: AutomatonEdge[EventLabel]) -> float:
        """新发现的边优先级最高, 随后随访问次数衰减."""
        return 1.0 / (1.0 + float(self.visits(edge)))

    @property
    def unvisited_edges(self) -> TraceEdges:
        """返回尚未经过的迁移边."""
        return tuple(edge for edge in self.edges if self.visits(edge) == 0)

    def extend(
        self,
        state: str,
        event: TraceEvent,
    ) -> TransitionResult[EventLabel]:
        if state not in self.states:
            raise ValueError(f"未知状态: {state}")
        label = self.label_for(event)
        edge = self._index.get((state, label))
        if edge is not None:
            self._record_visit(edge)
            return TransitionResult(edge, edge.destination, False)
        destination = self._new_state()
        edge = self.add_edge(state, destination, label)
        self._index[(state, label)] = edge
        return TransitionResult(edge, destination, True)

    def reset_state(self) -> None:
        self.state = self.start_state

    def advance(self, event: TraceEvent) -> TransitionResult[EventLabel]:
        """按当前状态接收一个事件并推进到目标状态."""
        result = self.extend(self.state, event)
        self.state = result.destination
        return result

    def merge_trace(
        self,
        events: Iterable[TraceEvent],
        start_state: str = START_STATE,
    ) -> TraceEdges:
        """把一条事件轨迹合并进自动机, 返回本次新发现的边."""
        state = start_state
        new_edges: list[AutomatonEdge[EventLabel]] = []
        for event in events:
            result = self.extend(state, event)
            if result.is_new:
                new_edges.append(result.edge)
            state = result.destination
        return tuple(new_edges)

    def step(
        self,
        states: Iterable[str],
        event: TraceEvent,
    ) -> frozenset[str]:
        label = self.label_for(event)
        destinations: set[str] = set()
        for state in states:
            if state not in self.states:
                raise ValueError(f"未知状态: {state}")
            for edge in self.outgoing(state):
                if edge.label != label:
                    continue
                self._record_visit(edge)
                destinations.add(edge.destination)
        return frozenset(destinations)

    def choose_edge(
        self,
        state: str,
        rng: random.Random | None = None,
    ) -> AutomatonEdge[EventLabel] | None:
        """按优先级加权选择一条出边; 新边优先, 旧边随访问次数降低."""
        edges = self.outgoing(state)
        if not edges:
            return None
        weights = [self.priority(edge) for edge in edges]
        total = sum(weights)
        generator = rng if rng is not None else random
        unit = generator.random() * total
        cumulative = 0.0
        for edge, weight in zip(edges, weights):
            cumulative += weight
            if unit < cumulative:
                return edge
        return edges[-1]

    def to_json(self) -> dict:
        return {
            "start_state": self.start_state,
            "states": sorted(self.states),
            "edges": [
                {
                    "source": edge.source,
                    "destination": edge.destination,
                    "label": edge.label.to_json(),
                    "visits": self.visits(edge),
                    "priority": self.priority(edge),
                }
                for edge in self.edges
            ],
        }

    @classmethod
    def from_json(cls, data: dict) -> TraceAutomaton:
        """从 to_json 的结果恢复状态、迁移与访问次数."""
        if not isinstance(data, dict):
            raise ValueError("自动机 JSON 必须是对象")
        automaton = cls()
        states = data.get("states", ())
        if not isinstance(states, (list, tuple)):
            raise ValueError("自动机 states 必须是数组")
        highest_state = -1
        for name in states:
            state = str(name)
            automaton.add_state(state)
            if state.startswith("state-") and state[6:].isdigit():
                highest_state = max(highest_state, int(state[6:]))
        automaton._next_state = highest_state + 1
        edges = data.get("edges", ())
        if not isinstance(edges, (list, tuple)):
            raise ValueError("自动机 edges 必须是数组")
        for item in edges:
            if not isinstance(item, dict):
                raise ValueError("自动机迁移边必须是对象")
            source = str(item["source"])
            destination = str(item["destination"])
            label = EventLabel.from_json(item["label"])
            if source not in automaton.states:
                automaton.add_state(source)
            if destination not in automaton.states:
                automaton.add_state(destination)
            edge = automaton.add_edge(source, destination, label)
            automaton._index[(source, label)] = edge
            visits = int(item.get("visits", 0))
            if visits > 0:
                automaton._edge_visits[id(edge)] = visits
        return automaton

    def _new_state(self) -> str:
        state = f"state-{self._next_state}"
        self._next_state += 1
        return self.add_state(state)

    def _record_visit(self, edge: AutomatonEdge[EventLabel]) -> None:
        key = id(edge)
        self._edge_visits[key] = self._edge_visits.get(key, 0) + 1


__all__ = [
    "AutomatonEdge",
    "EventLabel",
    "START_STATE",
    "TraceAutomaton",
    "TransitionResult",
]
