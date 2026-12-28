"""跨 HCI ACL 分片的 L2CAP 报文重组."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.proto_diff.ops import FragmentReassembler
from pyremu.proto_diff.protocols.ble.consts import (
    HCI_ACL_PACKET,
    L2CAP_HEADER_LEN,
)
from pyremu.proto_diff.protocols.schema import parse_named_layer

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
        assembly = self._assembly(handle, packet_boundary)
        if assembly is None:
            return None
        assembly.reassembler.add(assembly.offset, data)
        assembly.offset += len(data)
        prefix, _next = assembly.reassembler.assemble_prefix()
        return self._complete(handle, prefix)

    def _assembly(
        self,
        handle: int,
        packet_boundary: int,
    ) -> _Assembly | None:
        if packet_boundary not in (0, 2):
            return self._assemblies.get(handle)
        assembly = _Assembly(
            FragmentReassembler(
                max_size=_MAX_L2CAP_LENGTH,
                overlap="overwrite",
            )
        )
        self._assemblies[handle] = assembly
        return assembly

    def _complete(
        self,
        handle: int,
        prefix: bytes,
    ) -> L2capMessage | None:
        if len(prefix) < L2CAP_HEADER_LEN:
            return None
        values, _status = parse_named_layer("l2cap", prefix, 0, len(prefix))
        if values is None:
            return None
        offset = values["payload_offset"]
        total_length = offset + int(values["length"])
        if total_length > _MAX_L2CAP_LENGTH:
            self._assemblies.pop(handle, None)
            return None
        if len(prefix) < total_length:
            return None
        raw = prefix[:total_length]
        del self._assemblies[handle]
        return L2capMessage(
            handle=handle,
            cid=values["cid"],
            payload=raw[offset:],
            raw=raw,
        )


AclParts = tuple[int, int, bytes]


def _parse_acl(frame: bytes) -> AclParts | None:
    values, _status = parse_named_layer("hci", frame, 0, len(frame))
    if values is None or values.get("packet_type") != HCI_ACL_PACKET:
        return None
    length = values["data_length"]
    if values["payload_length"] != length:
        return None
    offset = values["payload_offset"]
    return (
        values["handle"],
        values["pb"],
        frame[offset : offset + length],
    )
