"""TCP 事件的归一化."""

from __future__ import annotations

from pyremu.crypto import sha256_hex
from pyremu.proto_diff.actions import reverse_direction
from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.protocols.common import (
    payload_bytes,
    payload_digest,
)
from pyremu.proto_diff.protocols.tcp.consts import (
    TCP_FLAG_ACK,
    TCP_FLAG_SYN,
)
from pyremu.proto_diff.protocols.tcp.parser import tcp_from_meta
from pyremu.proto_diff.reasm_pack import FragmentReassembler
from pyremu.proto_diff.trace import TraceEvent, TraceNormalizer
from pyremu.utils.mask import MASK32

PROTOCOL = "tcp"


class TcpNormalizer(TraceNormalizer):
    """TCP: 序号按方向内首个 SYN 折算, 无 SYN 时按首个报文折算."""

    protocol = PROTOCOL

    def normalize(
        self,
        records: tuple[FrameRecord, ...],
    ) -> list[TraceEvent]:
        base_seq = self._base_sequences(records)
        stream_digest = self._stream_digest(records, base_seq)
        return [
            self._event(record, tcp, base_seq, stream_digest)
            for record in records
            if (tcp := tcp_from_meta(record.output)) is not None
        ]

    @staticmethod
    def _base_sequences(
        records: tuple[FrameRecord, ...],
    ) -> dict[str, int]:
        base: dict[str, int] = {}
        has_syn: set[str] = set()
        for record in records:
            tcp = tcp_from_meta(record.output)
            if tcp is None:
                continue
            direction = record.direction
            flags = tcp.get("flags", 0)
            if direction not in base:
                base[direction] = tcp["seq"]
            if flags & TCP_FLAG_SYN and direction not in has_syn:
                base[direction] = tcp["seq"]
                has_syn.add(direction)
        return base

    @staticmethod
    def _stream_digest(
        records: tuple[FrameRecord, ...],
        base_seq: dict[str, int],
    ) -> str | None:
        """按相对序号拼接已捕获的负载字节, 返回整条流的摘要."""
        streams: dict[str, FragmentReassembler] = {}
        for record in records:
            tcp = tcp_from_meta(record.output)
            if tcp is None:
                continue
            base = base_seq.get(record.direction)
            payload = payload_bytes(record, tcp)
            if base is None or not payload:
                continue
            rel = (tcp["seq"] - base) & MASK32
            reassembler = streams.setdefault(
                record.direction,
                FragmentReassembler(overlap="overwrite"),
            )
            reassembler.add(rel, payload)
        if not streams:
            return None
        ordered = b"".join(
            reassembler.assemble_available()
            for _direction, reassembler in sorted(streams.items())
        )
        return sha256_hex(ordered)

    @staticmethod
    def _event(
        record: FrameRecord,
        tcp: dict,
        base_seq: dict[str, int],
        stream_digest: str | None,
    ) -> TraceEvent:
        flags = tcp.get("flags", 0)
        is_ack = bool(flags & TCP_FLAG_ACK)
        peer = reverse_direction(record.direction)
        base = base_seq.get(record.direction)
        peer_base = base_seq.get(peer) if peer is not None else None
        seq = None
        if base is not None:
            seq = (tcp["seq"] - base) & MASK32
        ack = None
        if is_ack and peer_base is not None:
            ack = (tcp["ack"] - peer_base) & MASK32
        payload = tcp.get("payload_length", 0)
        return TraceEvent(
            direction=record.direction,
            protocol=PROTOCOL,
            kind="tcp",
            fields=(
                ("ack", ack),
                ("dst_port", tcp["dst_port"]),
                ("flags", flags),
                ("payload_sha256", payload_digest(record, tcp)),
                ("seq", seq),
                ("src_port", tcp["src_port"]),
                ("stream_sha256", stream_digest),
                ("window", tcp.get("window")),
            ),
            offset=seq if payload > 0 else None,
            length=payload if payload > 0 else None,
            record_seq=record.seq,
        )
