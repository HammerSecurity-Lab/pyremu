"""轨迹归一化的用例."""

from __future__ import annotations

from pathlib import Path

from pyremu.proto_diff.differential.trace import normalize
from pyremu.proto_diff.protocols.eth import default_normalizers
from tests.test_proto_diff.helpers import VariantSpec, write_variant


def test_tcp_relative_sequence_and_ack(tmp_path: Path) -> None:
    log = write_variant(
        VariantSpec(
            path=tmp_path / "variant.jsonl.gz",
            variant="variant",
            isn=1000,
            peer_isn=2000,
            segments=(10,),
        )
    )
    trace = normalize(log, default_normalizers())
    forward = [
        event for event in trace.directions["a->b"] if event.protocol == "tcp"
    ]
    assert forward[0].field("seq") == 0
    data = [event for event in forward if event.length is not None]
    assert [(event.offset, event.length) for event in data] == [(1, 10)]
    backward = [
        event for event in trace.directions["b->a"] if event.protocol == "tcp"
    ]
    assert backward[-1].field("ack") == 11
