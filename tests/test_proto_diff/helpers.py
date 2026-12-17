"""测试用的以太帧构造与变体日志生成."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import socket
import struct

from pyremu.proto_diff.event_log import EventLog, EventLogWriter, read_log
from pyremu.proto_diff.frame_link import (
    FrameLink,
    FrameLinkConfig,
    FrameSchedule,
)
from pyremu.proto_diff.protocols.eth import default_frame_parser

TCP_SYN = 0x02
TCP_ACK = 0x10
TCP_PSH_ACK = 0x18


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


def eth_ipv4(protocol: int, body: bytes) -> bytes:
    eth = (
        bytes.fromhex("020000000002")
        + bytes.fromhex("020000000001")
        + b"\x08\x00"
    )
    total = 20 + len(body)
    ip = struct.pack(
        "!BBHHHBBHII",
        0x45,
        0,
        total,
        1,
        0x4000,
        64,
        protocol,
        0,
        0x0A000001,
        0x0A000002,
    )
    return eth + ip + body


def arp_frame(
    oper: int,
    sha: bytes,
    spa: str,
    tha: bytes,
    tpa: str,
) -> bytes:
    eth = (
        bytes.fromhex("020000000002")
        + bytes.fromhex("020000000001")
        + b"\x08\x06"
    )
    arp = struct.pack(
        "!HHBBH",
        1,
        0x0800,
        6,
        4,
        oper,
    )
    arp += sha
    arp += socket.inet_aton(spa)
    arp += tha
    arp += socket.inet_aton(tpa)
    return eth + arp


def icmp_frame(
    icmp_type: int,
    code: int,
    ident: int,
    seq: int,
    payload: bytes = b"",
) -> bytes:
    icmp = struct.pack("!BBHHH", icmp_type, code, 0, ident, seq) + payload
    return eth_ipv4(1, icmp)


def tcp_frame(
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
    *,
    window: int = 65535,
) -> bytes:
    tcp = struct.pack(
        "!HHIIBBHHH",
        1234,
        5678,
        seq,
        ack,
        5 << 4,
        flags,
        window,
        0,
        0,
    )
    return eth_ipv4(6, tcp + payload)


def udp_frame(
    payload: bytes = b"abc",
    *,
    src_port: int = 1111,
    dst_port: int = 2222,
) -> bytes:
    udp = struct.pack(
        "!HHHH",
        src_port,
        dst_port,
        8 + len(payload),
        0,
    )
    return eth_ipv4(17, udp + payload)


def ipv6_frame(
    next_header: int,
    body: bytes,
    *,
    hop_limit: int = 64,
    src: bytes | None = None,
    dst: bytes | None = None,
) -> bytes:
    """构造 Ethernet + IPv6 基础头 + 传输层负载的帧."""
    eth = (
        bytes.fromhex("020000000002")
        + bytes.fromhex("020000000001")
        + b"\x86\xdd"
    )
    header = bytes([0x60, 0, 0, 0])
    header += struct.pack("!H", len(body))
    header += bytes([next_header, hop_limit])
    header += (
        bytes.fromhex("00000000000000000000000000000001")
        if src is None
        else bytes(src)
    )
    header += (
        bytes.fromhex("00000000000000000000000000000002")
        if dst is None
        else bytes(dst)
    )
    return eth + header + body


def udp6_frame(payload: bytes = b"abc") -> bytes:
    body = struct.pack("!HHHH", 1111, 2222, 8 + len(payload), 0) + payload
    return ipv6_frame(17, body)


def empty_schedule() -> FrameSchedule:
    return FrameSchedule(events={})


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
    link = make_link(empty_schedule(), capture=spec.capture)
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


def icmpv6_echo_frame(
    icmp_type: int,
    code: int,
    ident: int,
    seq: int,
    payload: bytes = b"",
) -> bytes:
    """构造 IPv6 上的 ICMPv6 回显请求或应答帧."""
    body = struct.pack("!BBHHH", icmp_type, code, 0, ident, seq) + payload
    return ipv6_frame(58, body)


def icmpv6_neighbor_frame(
    icmp_type: int,
    target: bytes,
    *,
    flags: int = 0,
    src: bytes | None = None,
) -> bytes:
    """构造 ICMPv6 邻居请求或邻居通告帧."""
    if len(target) != 16:
        raise ValueError("邻居目标地址必须是 16 字节")
    if icmp_type == 136:
        header = bytes([icmp_type, 0, 0, 0, flags, 0, 0, 0])
    else:
        header = bytes([icmp_type, 0, 0, 0]) + bytes(4)
    return ipv6_frame(58, header + bytes(target), src=src)
