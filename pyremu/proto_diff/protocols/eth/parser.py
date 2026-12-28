"""以太网及其上层协议栈的解析入口; 字段定义位于 assets/yaml/protocols."""

from __future__ import annotations

from pyremu.proto_diff.consts import (
    ETH_IPV4,
    ETH_IPV6,
    IPPROTO_ICMP,
    IPPROTO_ICMPV6,
    IPPROTO_TCP,
    IPPROTO_UDP,
    TCP_HEADER_LEN,
)
from pyremu.proto_diff.protocols.eth.fields import (
    ethertype,
    ip_payload_end,
    ipv4_offset,
    ipv6_layout,
)
from pyremu.proto_diff.protocols.icmp.consts import (
    ICMP_ERROR_TYPES,
    ICMPV6_ERROR_TYPES,
    ICMPV6_NEIGHBOR_ADVERT,
    ICMPV6_NEIGHBOR_SOLICIT,
)
from pyremu.proto_diff.protocols.icmp.parser import (
    ICMPV6_NEIGHBOR_TYPES,
    parse_nd_options,
)
from pyremu.proto_diff.protocols.icmp.quoted import (
    ICMPV4_QUOTED_SPEC,
    ICMPV6_QUOTED_SPEC,
    QuotedIcmpSpec,
)
from pyremu.proto_diff.protocols.schema import SchemaFrameParser
from pyremu.proto_diff.protocols.schema.checksum import ChecksumVerifier
from pyremu.proto_diff.protocols.schema.runtime import (
    LayerParser,
    parse_layer,
)

ExtensionStep = tuple[int, int, str | None]


class EthParser(SchemaFrameParser):
    """按 YAML 协议定义解析 Ethernet, IPv4/IPv6 与传输层头."""

    def __init__(self) -> None:
        super().__init__(root="ethernet", name="eth")

    def parse(
        self,
        frame: bytes,
        is_include_payload: bool = False,
    ) -> dict:
        meta = super().parse(frame, is_include_payload)
        self._attach_nd_options(frame, meta)
        self._attach_icmp_quoted(frame, meta)
        errors = self._integrity_errors(frame, meta)
        if errors:
            meta["integrity_errors"] = errors
        return meta

    @classmethod
    def _integrity_errors(cls, frame: bytes, meta: dict) -> list[str]:
        if meta.get("status") not in ("ok", "fragmented"):
            return []
        kind = ethertype(frame)
        if kind == ETH_IPV4:
            return cls._ipv4_integrity_errors(frame, meta)
        if kind == ETH_IPV6:
            return cls._ipv6_integrity_errors(frame, meta)
        return []

    @classmethod
    def _ipv4_integrity_errors(
        cls,
        frame: bytes,
        meta: dict,
    ) -> list[str]:
        base = ipv4_offset(frame)
        if base is None:
            return []
        ip = meta.get("ip")
        v4 = ip.get("v4") if isinstance(ip, dict) else None
        if not isinstance(v4, dict):
            return []
        ihl = 20 + int(v4.get("options_length", 0))
        errors: list[str] = []
        issue = ChecksumVerifier("ipv4").verify(frame, base, base + ihl)
        if issue is not None:
            errors.append(issue)
        if ihl > 20 and not cls._ipv4_options_valid(
            frame, base + 20, base + ihl
        ):
            errors.append("ipv4.options")
        if int(v4.get("flags", 0)) & 0x1 or int(v4.get("frag_offset", 0)):
            return errors
        start = base + ihl
        end = ip_payload_end(frame)
        if end is None or end <= start:
            return errors
        issue = cls._transport_integrity(
            frame,
            base,
            start,
            end,
            int(v4.get("protocol", 0)),
        )
        if issue is not None:
            errors.append(issue)
        return errors

    @classmethod
    def _ipv6_integrity_errors(
        cls,
        frame: bytes,
        meta: dict,
    ) -> list[str]:
        if len(frame) < 14 + 40:
            return []
        base = 14
        errors = cls._ipv6_extension_errors(frame, base)
        layout = ipv6_layout(frame)
        if layout is None or layout.fragment_span is not None:
            return errors
        start = layout.transport_start
        end = ip_payload_end(frame)
        if end is None or end <= start:
            return errors
        issue = cls._transport_integrity(
            frame,
            base,
            start,
            end,
            layout.protocol,
        )
        if issue is not None:
            errors.append(issue)
        if layout.protocol == IPPROTO_ICMPV6:
            transport = meta.get("transport")
            icmpv6 = (
                transport.get("icmpv6") if isinstance(transport, dict) else None
            )
            if isinstance(icmpv6, dict) and int(icmpv6.get("type", 0)) in (
                ICMPV6_NEIGHBOR_SOLICIT,
                ICMPV6_NEIGHBOR_ADVERT,
            ):
                options_offset = int(icmpv6.get("options_offset", 0))
                options_length = int(icmpv6.get("options_length", 0))
                if not cls._nd_options_valid(
                    frame,
                    options_offset,
                    options_offset + options_length,
                ):
                    errors.append("icmpv6.options")
        return errors

    @classmethod
    def _ipv6_extension_errors(
        cls,
        frame: bytes,
        base: int,
    ) -> list[str]:
        result, env = LayerParser("ipv6", frame, base, len(frame)).parse()
        if result.values is None:
            return []
        end = ip_payload_end(frame)
        if end is None:
            return []
        errors: list[str] = []
        next_header = int(env["next_header"])
        start = result.next_start
        position = 0
        while position < 8 and start < end:
            if next_header == 0 and position != 0:
                errors.append("ipv6.hop_by_hop")
            step = cls._ipv6_extension_step(
                frame,
                next_header,
                start,
                end,
            )
            if step is None:
                break
            next_header, start, error = step
            if error is not None:
                errors.append(error)
            position += 1
        return errors

    @classmethod
    def _ipv6_extension_step(
        cls,
        frame: bytes,
        next_header: int,
        start: int,
        end: int,
    ) -> ExtensionStep | None:
        if next_header == 44:
            layer = "ipv6_fragment"
        elif next_header in (0, 43, 60):
            layer = "ipv6_ext"
        else:
            return None
        result, env = LayerParser(layer, frame, start, end).parse()
        if result.values is None:
            return None
        error = None
        if layer == "ipv6_ext" and next_header in (0, 60):
            if not cls._ipv6_options_valid(
                frame,
                start + 2,
                result.next_start,
            ):
                error = "ipv6.options"
        return int(env["next_header"]), result.next_start, error

    @staticmethod
    def _ipv6_options_valid(frame: bytes, start: int, end: int) -> bool:
        offset = start
        while offset < end:
            option_type = frame[offset]
            if option_type == 0:
                offset += 1
                continue
            if offset + 2 > end:
                return False
            length = frame[offset + 1]
            if offset + 2 + length > end:
                return False
            offset += 2 + length
        return True

    @classmethod
    def _transport_integrity(
        cls,
        frame: bytes,
        ip_start: int,
        start: int,
        end: int,
        protocol: int,
    ) -> str | None:
        is_ipv6 = ethertype(frame) == ETH_IPV6
        if protocol == IPPROTO_TCP:
            return cls._tcp_integrity(
                frame,
                ip_start,
                start,
                end,
                is_ipv6,
            )
        if protocol == IPPROTO_UDP:
            return cls._udp_integrity(
                frame,
                ip_start,
                start,
                end,
                is_ipv6,
            )
        if protocol == IPPROTO_ICMP and not is_ipv6:
            return cls._icmp_integrity(frame, start, end)
        if protocol == IPPROTO_ICMPV6 and is_ipv6:
            return cls._icmpv6_integrity(frame, ip_start, start, end)
        return None

    @classmethod
    def _tcp_integrity(
        cls,
        frame: bytes,
        ip_start: int,
        start: int,
        end: int,
        is_ipv6: bool,
    ) -> str | None:
        length = end - start
        if length < TCP_HEADER_LEN:
            return None
        if not cls._tcp_options_valid(frame, start, end):
            return "tcp.options"
        pseudo = cls._pseudo_header(
            frame,
            ip_start,
            is_ipv6,
            IPPROTO_TCP,
            length,
        )
        return ChecksumVerifier("tcp").verify(
            frame,
            start,
            end,
            pseudo,
        )

    @classmethod
    def _udp_integrity(
        cls,
        frame: bytes,
        ip_start: int,
        start: int,
        end: int,
        is_ipv6: bool,
    ) -> str | None:
        result = parse_layer("udp", frame, start, end)
        if result.values is None:
            return None
        udp_length = int(result.values["length"])
        pseudo = cls._pseudo_header(
            frame,
            ip_start,
            is_ipv6,
            IPPROTO_UDP,
            udp_length,
        )
        return ChecksumVerifier("udp").verify(
            frame,
            start,
            start + udp_length,
            pseudo,
            allow_zero=not is_ipv6,
        )

    @classmethod
    def _icmp_integrity(
        cls,
        frame: bytes,
        start: int,
        end: int,
    ) -> str | None:
        return ChecksumVerifier("icmpv4").verify(frame, start, end)

    @classmethod
    def _icmpv6_integrity(
        cls,
        frame: bytes,
        ip_start: int,
        start: int,
        end: int,
    ) -> str | None:
        length = end - start
        pseudo = cls._pseudo_header(
            frame,
            ip_start,
            True,
            IPPROTO_ICMPV6,
            length,
        )
        return ChecksumVerifier("icmpv6").verify(
            frame,
            start,
            end,
            pseudo,
        )

    @staticmethod
    def _pseudo_header(
        frame: bytes,
        ip_start: int,
        is_ipv6: bool,
        protocol: int,
        length: int,
    ) -> bytes:
        schema_name = "ipv6" if is_ipv6 else "ipv4"
        result = parse_layer(schema_name, frame, ip_start, len(frame))
        src = result.field_spans.get("src")
        dst = result.field_spans.get("dst")
        if src is None or dst is None:
            return b""
        source = frame[src[0] : src[1]]
        destination = frame[dst[0] : dst[1]]
        if is_ipv6:
            return (
                source
                + destination
                + length.to_bytes(4, "big")
                + b"\x00\x00\x00"
                + bytes((protocol,))
            )
        return (
            source
            + destination
            + b"\x00"
            + bytes((protocol,))
            + length.to_bytes(2, "big")
        )

    @staticmethod
    def _ipv4_options_valid(frame: bytes, start: int, end: int) -> bool:
        offset = start
        while offset < end:
            kind = frame[offset]
            if kind == 0:
                return True
            if kind == 1:
                offset += 1
                continue
            if offset + 1 >= end:
                return False
            length = frame[offset + 1]
            if length < 2 or offset + length > end:
                return False
            offset += length
        return True

    @staticmethod
    def _tcp_options_valid(frame: bytes, start: int, end: int) -> bool:
        options_end = start + ((frame[start + 12] >> 4) & 0x0F) * 4
        if options_end > end or options_end < start + TCP_HEADER_LEN:
            return False
        offset = start + TCP_HEADER_LEN
        while offset < options_end:
            kind = frame[offset]
            if kind == 0:
                return True
            if kind == 1:
                offset += 1
                continue
            if offset + 1 >= options_end:
                return False
            length = frame[offset + 1]
            if length < 2 or offset + length > options_end:
                return False
            offset += length
        return True

    @staticmethod
    def _nd_options_valid(frame: bytes, start: int, end: int) -> bool:
        offset = start
        while offset < end:
            if offset + 2 > end:
                return False
            units = frame[offset + 1]
            length = units * 8
            if length == 0 or offset + length > end:
                return False
            offset += length
        return True

    @classmethod
    def _attach_icmp_quoted(cls, frame: bytes, meta: dict) -> None:
        transport = meta.get("transport")
        ip = meta.get("ip")
        if not isinstance(transport, dict) or not isinstance(ip, dict):
            return
        if isinstance(ip.get("v4"), dict):
            icmp = transport.get("icmp")
            if (
                isinstance(icmp, dict)
                and int(icmp.get("type", 0)) in ICMP_ERROR_TYPES
            ):
                quoted = cls._quoted_icmp(frame, icmp, ICMPV4_QUOTED_SPEC)
                if quoted is not None:
                    icmp["quoted"] = quoted
        elif isinstance(ip.get("v6"), dict):
            icmpv6 = transport.get("icmpv6")
            if (
                isinstance(icmpv6, dict)
                and int(icmpv6.get("type", 0)) in ICMPV6_ERROR_TYPES
            ):
                quoted = cls._quoted_icmp(frame, icmpv6, ICMPV6_QUOTED_SPEC)
                if quoted is not None:
                    icmpv6["quoted"] = quoted

    @staticmethod
    def _quoted_icmp(
        frame: bytes,
        layer: dict,
        spec: QuotedIcmpSpec,
    ) -> dict | None:
        offset = int(layer.get("payload_offset", 0))
        end = min(len(frame), offset + int(layer.get("payload_length", 0)))
        if offset >= end:
            return None
        result, env = LayerParser(spec.ip_schema, frame, offset, end).parse()
        if result.values is None:
            return None
        if int(env.get(spec.protocol_field, -1)) != spec.transport_protocol:
            return None
        inner, inner_env = LayerParser(
            spec.transport_schema,
            frame,
            result.next_start,
            result.layer_end,
        ).parse()
        if inner.values is None:
            return None
        return {
            name: int(inner_env[name])
            for name in ("type", "code", "ident", "seq")
            if name in inner_env
        }

    @staticmethod
    def _attach_nd_options(frame: bytes, meta: dict) -> None:
        transport = meta.get("transport")
        if not isinstance(transport, dict):
            return
        icmpv6 = transport.get("icmpv6")
        if (
            not isinstance(icmpv6, dict)
            or int(icmpv6.get("type", 0)) not in ICMPV6_NEIGHBOR_TYPES
        ):
            return
        options_offset = int(icmpv6.get("options_offset", 0))
        options_length = int(icmpv6.get("options_length", 0))
        icmpv6["options"] = parse_nd_options(
            frame,
            options_offset,
            options_length,
        )
