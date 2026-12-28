"""测试用的帧级执行器与 TCP 变体日志生成辅助."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pyremu.proto_diff.event_log import EventLog, EventLogWriter, read_log
from pyremu.proto_diff.link import (
    FrameLink,
    FrameLinkConfig,
    FrameSchedule,
)
from pyremu.proto_diff.protocols.eth import default_frame_parser
from pyremu.proto_diff.protocols.tcp.consts import TCP_FLAG_ACK, TCP_FLAG_SYN
from pyremu.proto_diff.protocols.tcp.frames import tcp_frame

TCP_SYN = TCP_FLAG_SYN
TCP_ACK = TCP_FLAG_ACK
TCP_PSH_ACK = 0x08 | TCP_FLAG_ACK


def make_link(
    schedule: FrameSchedule,
    *,
    capture: str | None = None,
) -> FrameLink:
    """用默认 Ethernet 解析器构造帧级执行器."""
    return FrameLink(
        FrameLinkConfig(
            schedule=schedule,
            frame_parser=default_frame_parser(),
            capture=capture,
        )
    )


@dataclass(frozen=True)
class VariantSpec:
    """一个差分变体的握手、分段与窗口参数."""

    path: Path
    variant: str
    isn: int
    peer_isn: int
    segments: tuple[int, ...]
    window: int = 65535
    fill: bytes = b"x"
    capture: str = "meta"


def write_variant(spec: VariantSpec) -> EventLog:
    """运行一个 TCP 变体并写出事件日志."""
    link = make_link(FrameSchedule(events={}), capture=spec.capture)
    writer = EventLogWriter(
        spec.path,
        run_id=spec.variant,
        variant=spec.variant,
        capture=spec.capture,
    )
    now = 0
    exchanges = (
        ("a", tcp_frame(spec.isn, 0, TCP_SYN)),
        (
            "b",
            tcp_frame(
                spec.peer_isn,
                spec.isn + 1,
                TCP_SYN | TCP_ACK,
            ),
        ),
        (
            "a",
            tcp_frame(
                spec.isn + 1,
                spec.peer_isn + 1,
                TCP_ACK,
            ),
        ),
    )
    for source, frame in exchanges:
        for record in link.receive(source, frame, now):
            writer.write(record)
        now += 1
    offset = 0
    for size in spec.segments:
        frame = tcp_frame(
            spec.isn + 1 + offset,
            spec.peer_isn + 1,
            TCP_PSH_ACK,
            spec.fill * size,
            window=spec.window,
        )
        for record in link.receive("a", frame, now):
            writer.write(record)
        offset += size
        now += 1
    final = tcp_frame(
        spec.peer_isn + 1 + offset,
        spec.isn + 1 + offset,
        TCP_ACK,
    )
    for record in link.receive("b", final, now):
        writer.write(record)
    writer.close()
    return read_log(spec.path)
