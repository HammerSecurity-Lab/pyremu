"""IPv4 与 IPv6 分片首部解析与重组."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.proto_diff.ops import FragmentReassembler
from pyremu.proto_diff.protocols.schema.runtime import LayerParser
from pyremu.proto_diff.types import Span

_EXTENSION_LAYERS = ("ipv6_ext", "ipv6_fragment")
_MAX_EXTENSION_HEADERS = 8
_MAX_FRAGMENT_BYTES = 1 << 20


@dataclass(frozen=True, slots=True)
class Ipv4Fragment:
    """一次重组完成的 IPv4 分片负载."""

    protocol: int
    payload: bytes


@dataclass(frozen=True, slots=True)
class FragmentState:
    """帧首部中的分片状态."""

    is_fragment: bool
    is_first: bool
    is_last: bool


def fragment_state(frame: bytes) -> FragmentState | None:
    """按协议定义读取 IPv4 或 IPv6 分片状态."""
    result, _env = LayerParser("ethernet", frame, 0, len(frame)).parse()
    if result.values is None:
        return None
    if result.next_protocol == "ipv4":
        return _ipv4_fragment_state(frame, result.next_start, result.layer_end)
    if result.next_protocol == "ipv6":
        return _ipv6_fragment_state(frame, result.next_start, result.layer_end)
    return None


def _ipv4_fragment_state(
    frame: bytes,
    start: int,
    limit: int,
) -> FragmentState | None:
    result, env = LayerParser("ipv4", frame, start, limit).parse()
    if result.values is None:
        return None
    flags = int(env["flags"])
    offset = int(env["frag_offset"])
    is_more = bool(flags & 0x1)
    return FragmentState(
        is_fragment=offset != 0 or is_more,
        is_first=offset == 0,
        is_last=not is_more,
    )


def _ipv6_fragment_state(
    frame: bytes,
    start: int,
    limit: int,
) -> FragmentState | None:
    result, env = LayerParser("ipv6", frame, start, limit).parse()
    if result.values is None:
        return None
    protocol = result.next_protocol
    start = result.next_start
    limit = result.layer_end
    position = 0
    while protocol in _EXTENSION_LAYERS:
        if position >= _MAX_EXTENSION_HEADERS:
            return None
        layer = protocol
        result, env = LayerParser(layer, frame, start, limit).parse()
        if result.values is None:
            return None
        if layer == "ipv6_fragment":
            offset = int(env["frag_offset"])
            is_more = bool(env["more"])
            return FragmentState(
                is_fragment=offset != 0 or is_more,
                is_first=offset == 0,
                is_last=not is_more,
            )
        protocol = result.next_protocol
        start = result.next_start
        limit = result.layer_end
        position += 1
    return FragmentState(False, True, True)


@dataclass(frozen=True, slots=True)
class Ipv6Fragment:
    """一次重组完成的 IPv6 分片负载."""

    next_header: int
    payload: bytes


@dataclass(frozen=True, slots=True)
class FragmentKey:
    """分片重组使用的流标识."""

    src: bytes
    dst: bytes
    identification: int
    protocol: int


@dataclass(frozen=True, slots=True)
class ParsedFragment:
    """解析得到的分片首部字段与负载."""

    src: bytes
    dst: bytes
    identification: int
    protocol: int
    offset: int
    is_more: bool
    data: bytes

    @property
    def key(self) -> FragmentKey:
        return FragmentKey(
            self.src,
            self.dst,
            self.identification,
            self.protocol,
        )


@dataclass(frozen=True, slots=True)
class _Ipv6Header:
    src: bytes
    dst: bytes
    protocol: str | None
    start: int
    limit: int


@dataclass
class _FragmentState:
    reassembler: FragmentReassembler
    total_length: int | None = None


class _FragmentReassemblerBase:
    def __init__(self) -> None:
        self._states: dict[FragmentKey, _FragmentState] = {}

    def _assemble(self, parsed: ParsedFragment) -> bytes | None:
        state = self._states.setdefault(
            parsed.key,
            _FragmentState(FragmentReassembler(max_size=_MAX_FRAGMENT_BYTES)),
        )
        state.reassembler.add(parsed.offset, parsed.data)
        if not parsed.is_more:
            state.total_length = parsed.offset + len(parsed.data)
        if state.total_length is None:
            return None
        assembled = state.reassembler.assemble(state.total_length)
        if assembled is None:
            return None
        del self._states[parsed.key]
        return assembled


class Ipv4FragmentReassembler(_FragmentReassemblerBase):
    """按源地址、目的地址、标识与上层协议重组 IPv4 分片."""

    def add(self, frame: bytes) -> Ipv4Fragment | None:
        """输入一个以太帧; 完整时返回重组后的负载, 否则返回 None."""
        parsed = _parse_ipv4_fragment(frame)
        if parsed is None:
            return None
        assembled = self._assemble(parsed)
        if assembled is None:
            return None
        return Ipv4Fragment(parsed.protocol, assembled)


def _parse_ipv4_fragment(frame: bytes) -> ParsedFragment | None:
    result, _env = LayerParser("ethernet", frame, 0, len(frame)).parse()
    if result.values is None or result.next_protocol != "ipv4":
        return None
    start = result.next_start
    result, env = LayerParser("ipv4", frame, start, result.layer_end).parse()
    if result.values is None:
        return None
    flags = int(env["flags"])
    offset_units = int(env["frag_offset"])
    if not flags & 0x1 and offset_units == 0:
        return None
    src = _field_bytes(frame, result.field_spans, "src")
    dst = _field_bytes(frame, result.field_spans, "dst")
    end = min(len(frame), start + int(env["total_length"]))
    data_start = result.next_start
    if src is None or dst is None or data_start > end:
        return None
    return ParsedFragment(
        src=src,
        dst=dst,
        identification=int(env["id"]),
        protocol=int(env["protocol"]),
        offset=offset_units * 8,
        is_more=bool(flags & 0x1),
        data=frame[data_start:end],
    )


class Ipv6FragmentReassembler(_FragmentReassemblerBase):
    """按源地址、目的地址、标识与上层协议重组 IPv6 分片."""

    def add(self, frame: bytes) -> Ipv6Fragment | None:
        """输入一个以太帧; 完整时返回重组后的负载, 否则返回 None."""
        parsed = _parse_fragment(frame)
        if parsed is None:
            return None
        assembled = self._assemble(parsed)
        if assembled is None:
            return None
        return Ipv6Fragment(parsed.protocol, assembled)


def _parse_fragment(frame: bytes) -> ParsedFragment | None:
    header = _parse_ipv6_header(frame)
    if header is None:
        return None
    protocol = header.protocol
    start = header.start
    limit = header.limit
    position = 0
    while protocol in _EXTENSION_LAYERS:
        if position >= _MAX_EXTENSION_HEADERS:
            return None
        layer = protocol
        result, env = LayerParser(layer, frame, start, limit).parse()
        if result.values is None:
            return None
        if layer == "ipv6_fragment":
            return _fragment_result(header, frame, env, result, limit)
        protocol = result.next_protocol
        start = result.next_start
        limit = result.layer_end
        position += 1
    return None


def _parse_ipv6_header(frame: bytes) -> _Ipv6Header | None:
    result, _env = LayerParser("ethernet", frame, 0, len(frame)).parse()
    if result.values is None or result.next_protocol != "ipv6":
        return None
    result, _env = LayerParser(
        "ipv6",
        frame,
        result.next_start,
        result.layer_end,
    ).parse()
    if result.values is None:
        return None
    src = _field_bytes(frame, result.field_spans, "src")
    dst = _field_bytes(frame, result.field_spans, "dst")
    if src is None or dst is None:
        return None
    return _Ipv6Header(
        src=src,
        dst=dst,
        protocol=result.next_protocol,
        start=result.next_start,
        limit=result.layer_end,
    )


def _field_bytes(
    frame: bytes,
    spans: dict[str, Span],
    field: str,
) -> bytes | None:
    span = spans.get(field)
    if span is None:
        return None
    return frame[span[0] : span[1]]


def _fragment_result(
    header: _Ipv6Header,
    frame: bytes,
    env: dict,
    result,
    end: int,
) -> ParsedFragment | None:
    data_start = result.next_start
    if data_start > end:
        return None
    next_header = int(env["next_header"])
    return ParsedFragment(
        src=header.src,
        dst=header.dst,
        identification=int(env["identification"]),
        protocol=next_header,
        offset=int(env["frag_offset"]) * 8,
        is_more=bool(env["more"]),
        data=frame[data_start:end],
    )
