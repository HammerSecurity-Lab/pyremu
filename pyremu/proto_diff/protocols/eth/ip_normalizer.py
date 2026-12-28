# SPDX-LICENSE-IDENTIFIER: MIT
"""IPv4 与 IPv6 网络层事件的归一化."""

from __future__ import annotations

from pyremu.proto_diff.event_log import FrameRecord, FrameRecords
from pyremu.proto_diff.types import (
    TraceEvent,
    TraceNormalizer,
)


class IpNormalizer(TraceNormalizer):
    """记录 IP 层语义与健壮性相关字段, 排除标识、校验和与负载长度."""

    protocol = "ip"

    def normalize(
        self,
        records: FrameRecords,
    ) -> list[TraceEvent]:
        events: dict[tuple, TraceEvent] = {}
        for record in records:
            ip = self._ip(record.output)
            if ip is None:
                continue
            v4 = ip.get("v4")
            if isinstance(v4, dict):
                event = self._ipv4_event(record, v4)
                events.setdefault(
                    (event.direction, event.protocol, event.fields),
                    event,
                )
            v6 = ip.get("v6")
            if isinstance(v6, dict):
                event = self._ipv6_event(record, v6, ip)
                events.setdefault(
                    (event.direction, event.protocol, event.fields),
                    event,
                )
        return sorted(events.values(), key=lambda item: item.record_seq)

    @staticmethod
    def _ipv4_event(record: FrameRecord, v4: dict) -> TraceEvent:
        fields = (
            ("dscp_ecn", v4.get("dscp_ecn")),
            ("dst", v4.get("dst")),
            ("flags", v4.get("flags")),
            ("frag_offset", v4.get("frag_offset")),
            ("options_length", v4.get("options_length")),
            ("protocol", v4.get("protocol")),
            ("src", v4.get("src")),
            ("ttl", v4.get("ttl")),
        )
        return TraceEvent(
            direction=record.direction,
            protocol="ipv4",
            kind="ipv4",
            fields=fields,
            record_seq=record.seq,
        )

    @staticmethod
    def _ipv6_event(
        record: FrameRecord,
        v6: dict,
        ip: dict,
    ) -> TraceEvent:
        fragment = ip.get("v6_fragment")
        fragment = fragment if isinstance(fragment, dict) else {}
        extension = ip.get("v6_ext")
        extension = extension if isinstance(extension, dict) else {}
        fields = (
            ("dst", v6.get("dst")),
            ("ext_next_header", extension.get("next_header")),
            ("flow_label", v6.get("flow_label")),
            ("fragment_offset", fragment.get("frag_offset")),
            ("hop_limit", v6.get("hop_limit")),
            ("more_fragments", fragment.get("more")),
            ("next_header", v6.get("next_header")),
            ("src", v6.get("src")),
            ("traffic_class", v6.get("traffic_class")),
        )
        return TraceEvent(
            direction=record.direction,
            protocol="ipv6",
            kind="ipv6",
            fields=fields,
            record_seq=record.seq,
        )

    @staticmethod
    def _ip(meta: dict | None) -> dict | None:
        if meta is None:
            return None
        ip = meta.get("ip")
        return ip if isinstance(ip, dict) else None


__all__ = ["IpNormalizer"]
