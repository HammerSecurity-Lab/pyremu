"""IPv6 分片首部解析与重组."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.proto_diff.reasm_pack import FragmentReassembler
from pyremu.utils.type_aux.byte_seq import read_be16, read_be32

ETH_HEADER_LEN = 14
IPV6_HEADER_LEN = 40
FRAGMENT_HEADER_LEN = 8
FRAGMENT_NEXT_HEADER = 44
_EXTENSION_NEXT_HEADERS = (0, 43, 60)
_MAX_EXTENSION_HEADERS = 8
_MAX_FRAGMENT_BYTES = 1 << 20


@dataclass(frozen=True)
class Ipv6Fragment:
    """一次重组完成的 IPv6 分片负载."""

    next_header: int
    payload: bytes


@dataclass
class _FragmentState:
    reassembler: FragmentReassembler
    total_length: int | None = None


class Ipv6FragmentReassembler:
    """按源地址、目的地址、标识与上层协议重组 IPv6 分片."""

    def __init__(self) -> None:
        self._states: dict[tuple[bytes, bytes, int, int], _FragmentState] = {}

    def add(self, frame: bytes) -> Ipv6Fragment | None:
        """输入一个以太帧; 完整时返回重组后的负载, 否则返回 None."""
        parsed = _parse_fragment(frame)
        if parsed is None:
            return None
        key, next_header, offset, is_more, data = parsed
        state = self._states.setdefault(
            key,
            _FragmentState(FragmentReassembler(max_size=_MAX_FRAGMENT_BYTES)),
        )
        state.reassembler.add(offset, data)
        if not is_more:
            state.total_length = offset + len(data)
        if state.total_length is None:
            return None
        assembled = state.reassembler.assemble(state.total_length)
        if assembled is None:
            return None
        del self._states[key]
        return Ipv6Fragment(next_header, assembled)


def _parse_fragment(
    frame: bytes,
) -> (
    tuple[
        tuple[bytes, bytes, int, int],
        int,
        int,
        bool,
        bytes,
    ]
    | None
):
    if (
        len(frame) < ETH_HEADER_LEN + IPV6_HEADER_LEN
        or read_be16(frame, 12) != 0x86DD
    ):
        return None
    start = ETH_HEADER_LEN
    payload_length = read_be16(frame, start + 4)
    next_header = frame[start + 6]
    src = frame[start + 8 : start + 24]
    dst = frame[start + 24 : start + 40]
    cursor = start + IPV6_HEADER_LEN
    end = min(len(frame), cursor + payload_length)
    for _ in range(_MAX_EXTENSION_HEADERS):
        if next_header == FRAGMENT_NEXT_HEADER:
            return _read_fragment(frame, cursor, end, src, dst)
        if next_header not in _EXTENSION_NEXT_HEADERS:
            return None
        header_length = _extension_length(frame, cursor, end)
        if header_length is None:
            return None
        next_header = frame[cursor]
        cursor += header_length
    return None


def _extension_length(frame: bytes, cursor: int, end: int) -> int | None:
    if cursor + 2 > end:
        return None
    header_length = (frame[cursor + 1] + 1) * 8
    if cursor + header_length > end:
        return None
    return header_length


def _read_fragment(
    frame: bytes,
    cursor: int,
    end: int,
    src: bytes,
    dst: bytes,
) -> (
    tuple[
        tuple[bytes, bytes, int, int],
        int,
        int,
        bool,
        bytes,
    ]
    | None
):
    if cursor + FRAGMENT_HEADER_LEN > end:
        return None
    next_header = frame[cursor]
    fragment_field = read_be16(frame, cursor + 2)
    offset = (fragment_field >> 3) * 8
    is_more = bool(fragment_field & 0x1)
    identification = read_be32(frame, cursor + 4)
    data = frame[cursor + FRAGMENT_HEADER_LEN : end]
    key = (src, dst, identification, next_header)
    return key, next_header, offset, is_more, data
