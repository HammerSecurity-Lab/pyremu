"""跨 HCI ACL 分片的 L2CAP 报文重组."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.proto_diff.protocols.ble.constants import (
    HCI_ACL_HEADER_LEN,
    HCI_ACL_PACKET,
    L2CAP_HEADER_LEN,
)
from pyremu.proto_diff.reasm_pack import FragmentReassembler
from pyremu.utils.type_aux.byte_seq import read_le16

_MAX_L2CAP_LENGTH = 1 << 20


@dataclass(frozen=True)
class L2capMessage:
    """重组完成的一条 L2CAP 报文."""

    handle: int
    cid: int
    payload: bytes
    raw: bytes


@dataclass
class _Assembly:
    reassembler: FragmentReassembler
    offset: int = 0


class L2capReassembler:
    """按连接句柄重组跨 ACL 分片的 L2CAP 报文."""

    def __init__(self) -> None:
        self._assemblies: dict[int, _Assembly] = {}

    def add_acl(self, frame: bytes) -> L2capMessage | None:
        """输入一条 HCI ACL 报文; 完整 L2CAP 报文形成时返回结果."""
        chunk = _parse_acl(frame)
        if chunk is None:
            return None
        handle, packet_boundary, data = chunk
        is_start = packet_boundary in (0, 2)
        if is_start:
            assembly = _Assembly(
                FragmentReassembler(
                    max_size=_MAX_L2CAP_LENGTH,
                    overlap="overwrite",
                )
            )
            self._assemblies[handle] = assembly
        else:
            assembly = self._assemblies.get(handle)
            if assembly is None:
                return None
        assembly.reassembler.add(assembly.offset, data)
        assembly.offset += len(data)
        prefix, _next = assembly.reassembler.assemble_prefix()
        if len(prefix) < L2CAP_HEADER_LEN:
            return None
        payload_length = read_le16(prefix, 0)
        total_length = L2CAP_HEADER_LEN + payload_length
        if total_length > _MAX_L2CAP_LENGTH:
            self._assemblies.pop(handle, None)
            return None
        if len(prefix) < total_length:
            return None
        raw = prefix[:total_length]
        del self._assemblies[handle]
        return L2capMessage(
            handle=handle,
            cid=read_le16(raw, 2),
            payload=raw[L2CAP_HEADER_LEN:],
            raw=raw,
        )


def _parse_acl(frame: bytes) -> tuple[int, int, bytes] | None:
    if len(frame) < 1 + HCI_ACL_HEADER_LEN:
        return None
    if frame[0] != HCI_ACL_PACKET:
        return None
    handle_flags = read_le16(frame, 1)
    data_length = read_le16(frame, 3)
    start = 1 + HCI_ACL_HEADER_LEN
    if len(frame) < start + data_length:
        return None
    return (
        handle_flags & 0x0FFF,
        (handle_flags >> 12) & 0x3,
        frame[start : start + data_length],
    )
