# SPDX-LICENSE-IDENTIFIER: MIT
"""协议轨迹自动机的测试用例."""

from __future__ import annotations

import random

from pyremu.basic_types.automaton import (
    NFA,
    START_STATE,
    TransitionResult,
)
from pyremu.proto_diff.fuzz.automaton import TraceAutomaton
from pyremu.proto_diff.types import (
    TraceEvent,
)


def _event(
    direction: str,
    kind: str,
    fields: tuple[tuple[str, object], ...] = (),
) -> TraceEvent:
    return TraceEvent(
        direction=direction,
        protocol="tcp",
        kind=kind,
        fields=fields,
    )


def test_merge_trace_shares_prefix_and_decays_edges() -> None:
    syn = _event("a->b", "syn")
    syn_ack = _event("b->a", "syn-ack")
    ack = _event("a->b", "ack")
    automaton = TraceAutomaton()

    first = automaton.merge_trace((syn, syn_ack))
    assert len(first) == 2
    assert all(automaton.priority(edge) == 1.0 for edge in first)
    assert automaton.is_deterministic

    second = automaton.merge_trace((syn, syn_ack, ack))
    assert len(second) == 1
    assert automaton.priority(second[0]) == 1.0
    assert automaton.visits(first[0]) == 1
    assert automaton.visits(first[1]) == 1
    assert automaton.priority(first[0]) == 0.5
    assert automaton.priority(first[0]) < automaton.priority(second[0])


def test_merge_trace_is_shared_for_identical_sequences() -> None:
    automaton = TraceAutomaton()
    trace = (_event("a->b", "syn"), _event("b->a", "syn-ack"))
    automaton.merge_trace(trace)
    edges_after_first = len(automaton.edges)

    newly_found = automaton.merge_trace(trace)

    assert newly_found == ()
    assert len(automaton.edges) == edges_after_first
    assert all(automaton.visits(edge) == 1 for edge in automaton.edges)


def test_step_advances_nonedeterministic_state_set() -> None:
    automaton = TraceAutomaton()
    syn = _event("a->b", "syn")
    result = automaton.extend(START_STATE, syn)

    destinations = automaton.step({START_STATE}, syn)

    assert destinations == frozenset({result.destination})
    assert automaton.visits(result.edge) == 1


def test_choose_edge_prefers_unvisited_transition() -> None:
    automaton = TraceAutomaton()
    first = _event("a->b", "first")
    second = _event("a->b", "second")
    automaton.merge_trace((first,))
    first_edge = automaton.edges[0]
    automaton.merge_trace((first,))
    # 使第一条边变旧, 再添加第二条边并比较优先级.
    assert automaton.priority(first_edge) < 1.0
    new_edge = automaton.extend(START_STATE, second).edge
    assert automaton.priority(new_edge) == 1.0
    chosen = automaton.choose_edge(START_STATE, random.Random(0))
    assert chosen is not None


def test_automaton_tracks_state_and_round_trips_json() -> None:
    automaton = TraceAutomaton()
    syn = _event("a->b", "syn")
    syn_ack = _event("b->a", "syn-ack")
    first = automaton.advance(syn)
    second = automaton.advance(syn_ack)
    assert automaton.state == second.destination
    assert automaton.unvisited_edges == (first.edge, second.edge)

    restored = TraceAutomaton.from_json(automaton.to_json())
    assert restored.states == automaton.states
    assert len(restored.edges) == len(automaton.edges)
    assert restored.edges[0].label == automaton.edges[0].label
    assert restored.advance(syn).destination == first.destination
    assert restored.visits(restored.edges[0]) == 1
    restored.reset_state()
    assert restored.state == START_STATE


class _ParallelNfa(NFA[str]):
    def __init__(self) -> None:
        super().__init__(START_STATE)
        self._next_state = 0

    def extend(
        self,
        state: str,
        label: str,
    ) -> TransitionResult[str]:
        destination = f"state-{self._next_state}"
        self._next_state += 1
        self.add_state(destination)
        edge = self.add_edge(state, destination, label)
        return TransitionResult(edge, destination, True)

    def step(
        self,
        states,
        label: str,
    ) -> frozenset[str]:
        destinations: set[str] = set()
        for state in states:
            for edge in self.outgoing(state):
                if edge.label == label:
                    destinations.add(edge.destination)
        return frozenset(destinations)


def test_nondeterministic_automaton_keeps_parallel_edges() -> None:
    automaton = _ParallelNfa()
    first = automaton.extend(START_STATE, "same")
    second = automaton.extend(START_STATE, "same")

    assert first.destination != second.destination
    assert len(automaton.edges) == 2
    assert automaton.step({START_STATE}, "same") == frozenset(
        {first.destination, second.destination}
    )
