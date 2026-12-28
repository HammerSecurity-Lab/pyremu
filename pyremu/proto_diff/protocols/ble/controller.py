"""最小 HCI 控制器: 只处理初始化、连接与 ACL 转发.

控制器位于客户机一侧, 通过 ``/dev/vhci`` 或 HCI-over-Ethernet 隧道与
宿主栈交互. 本实现用于主机侧测试与客户机 C 载荷的行为参考:
只实现建立一条 BR/EDR ACL 链路所需的最小命令集, 不实现发现、
配对、加密与 SCO.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from pyremu.proto_diff.protocols.schema import (
    LayerEncoder,
    parse_named_layer,
)
from pyremu.utils.type_aux.byte_seq import read_le16

HCI_COMMAND = 0x01
HCI_ACL = 0x02
HCI_EVENT = 0x04

EVT_CONNECTION_COMPLETE = 0x03
EVT_CONNECTION_REQUEST = 0x04
EVT_DISCONNECTION_COMPLETE = 0x05
EVT_COMMAND_COMPLETE = 0x0E
EVT_COMMAND_STATUS = 0x0F
EVT_REMOTE_FEATURES = 0x0B
EVT_NUM_COMP_PKTS = 0x13

OP_SET_EVENT_MASK = 0x0C01
OP_RESET = 0x0C03
OP_SET_EVENT_FILTER = 0x0C05
OP_WRITE_LOCAL_NAME = 0x0C13
OP_READ_LOCAL_NAME = 0x0C14
OP_WRITE_CA_TIMEOUT = 0x0C16
OP_WRITE_PAGE_SCAN_ACTIVITY = 0x0C1C
OP_WRITE_AUTH_ENABLE = 0x0C20
OP_WRITE_ENCRYPT_MODE = 0x0C22
OP_READ_CLASS_OF_DEV = 0x0C23
OP_WRITE_CLASS_OF_DEV = 0x0C24
OP_READ_VOICE_SETTING = 0x0C25
OP_WRITE_VOICE_SETTING = 0x0C26
OP_WRITE_SYNC_FLOWCTL = 0x0C2F
OP_READ_NUM_SUPPORTED_IAC = 0x0C38
OP_READ_CURRENT_IAC_LAP = 0x0C39
OP_WRITE_CURRENT_IAC_LAP = 0x0C3A
OP_WRITE_INQUIRY_MODE = 0x0C45
OP_WRITE_EIR = 0x0C52
OP_WRITE_SSP_MODE = 0x0C56
OP_READ_LOCAL_VERSION = 0x1001
OP_READ_LOCAL_COMMANDS = 0x1002
OP_READ_LOCAL_FEATURES = 0x1003
OP_READ_BUFFER_SIZE = 0x1005
OP_READ_BD_ADDR = 0x1009
OP_REMOTE_NAME_REQ = 0x0419
OP_READ_REMOTE_FEATURES = 0x041B
OP_READ_REMOTE_EXT_FEATURES = 0x041C
OP_READ_REMOTE_VERSION = 0x041D
OP_CREATE_CONNECTION = 0x0405
OP_DISCONNECT = 0x0406
OP_ACCEPT_CONNECTION_REQUEST = 0x0409
OP_CREATE_CONNECTION_CANCEL = 0x0408

DEFAULT_HANDLE = 0x0040


def command(opcode: int, parameters: bytes = b"") -> bytes:
    """构造 HCI 命令报文."""
    return LayerEncoder("hci").encode(
        {"packet_type": HCI_COMMAND, "opcode": opcode},
        parameters,
    )


def acl_packet(
    handle: int,
    payload: bytes,
    pb: int = 2,
    bc: int = 0,
) -> bytes:
    """构造 HCI ACL 报文."""
    return LayerEncoder("hci").encode(
        {
            "packet_type": HCI_ACL,
            "handle": handle & 0x0FFF,
            "pb": pb & 0x3,
            "bc": bc & 0x3,
        },
        payload,
    )


def _event(code: int, parameters: bytes) -> bytes:
    return LayerEncoder("hci").encode(
        {"packet_type": HCI_EVENT, "event_code": code},
        parameters,
    )


def command_complete(opcode: int, parameters: bytes) -> bytes:
    """构造 Command Complete 事件."""
    return _event(
        EVT_COMMAND_COMPLETE,
        b"\x01" + opcode.to_bytes(2, "little") + parameters,
    )


def command_status(opcode: int, status: int = 0) -> bytes:
    """构造 Command Status 事件."""
    return _event(
        EVT_COMMAND_STATUS,
        bytes([status, 1]) + opcode.to_bytes(2, "little"),
    )


def connection_complete(
    handle: int,
    address: bytes,
    status: int = 0,
) -> bytes:
    """构造 Connection Complete 事件."""
    return _event(
        EVT_CONNECTION_COMPLETE,
        bytes([status]) + handle.to_bytes(2, "little") + address + b"\x01\x00",
    )


def connection_request(address: bytes) -> bytes:
    """构造连接请求事件: 对端地址、设备类与 ACL 链路类型."""
    return _event(
        EVT_CONNECTION_REQUEST,
        address + b"\x00\x00\x00\x01",
    )


def disconnection_complete(
    handle: int,
    reason: int = 0x13,
) -> bytes:
    """构造 Disconnection Complete 事件."""
    return _event(
        EVT_DISCONNECTION_COMPLETE,
        b"\x00" + handle.to_bytes(2, "little") + bytes([reason]),
    )


def remote_features_complete(
    handle: int,
    features: bytes = b"\x00" * 8,
) -> bytes:
    return _event(
        EVT_REMOTE_FEATURES,
        b"\x00" + handle.to_bytes(2, "little") + features,
    )


def num_completed_packets(
    handle: int,
    count: int = 1,
) -> bytes:
    return _event(
        EVT_NUM_COMP_PKTS,
        b"\x01" + handle.to_bytes(2, "little") + count.to_bytes(2, "little"),
    )


@dataclass
class MinimalController:
    """最小 HCI 控制器.

    ``defer_unconnected_acl`` 为真时, 未建立连接前到达的 ACL 数据暂存,
    在宿主机建立连接后的连接完成事件之后再交给客机.
    """

    address: bytes
    peer_address: bytes | None = None
    acl_mtu: int = 1024
    handle: int = DEFAULT_HANDLE
    defer_unconnected_acl: bool = False
    _to_host: deque[bytes] = field(default_factory=deque)
    _to_link: deque[bytes] = field(default_factory=deque)
    _pending_link_acl: deque[bytes] = field(default_factory=deque)
    _is_connected: bool = False
    _connection_requested: bool = False

    def __post_init__(self) -> None:
        if len(self.address) != 6:
            raise ValueError("控制器地址必须是 6 字节")
        if self.peer_address is None:
            self.peer_address = self.address

    def from_host(self, packet: bytes) -> None:
        """处理来自宿主栈的 HCI 命令或 ACL 数据."""
        values = _hci_values(packet)
        if values is None:
            return
        if values.get("packet_type") == HCI_COMMAND:
            self._handle_command(packet, values)
        elif _is_valid_acl(packet, values):
            self._to_link.append(bytes(packet))
            self._to_host.append(num_completed_packets(values["handle"]))

    def from_link(self, packet: bytes) -> None:
        """处理来自隧道对端的 HCI ACL 数据."""
        values = _hci_values(packet)
        if not _is_valid_acl(packet, values):
            return
        if self.defer_unconnected_acl and not self._is_connected:
            self._pending_link_acl.append(bytes(packet))
            if not self._connection_requested and self.peer_address is not None:
                self._to_host.append(connection_request(self.peer_address))
                self._connection_requested = True
            return
        self._deliver_link_acl(packet)

    def _deliver_link_acl(self, packet: bytes) -> None:
        values = _hci_values(packet)
        if not _is_valid_acl(packet, values):
            return
        offset = values["payload_offset"]
        length = values["payload_length"]
        rewritten = LayerEncoder("hci").encode(
            {
                "packet_type": HCI_ACL,
                "handle": self.handle & 0x0FFF,
                "pb": values["pb"],
                "bc": values["bc"],
            },
            packet[offset : offset + length],
        )
        self._to_host.append(rewritten)

    def _flush_pending_link_acl(self) -> None:
        while self._pending_link_acl:
            self._deliver_link_acl(self._pending_link_acl.popleft())

    def poll_host(self) -> list[bytes]:
        """取出待交给宿主栈的事件与 ACL 数据."""
        return _drain(self._to_host)

    def poll_link(self) -> list[bytes]:
        """取出待发往隧道的 ACL 数据."""
        return _drain(self._to_link)

    def _handle_command(self, packet: bytes, values: dict) -> None:
        if values.get("packet_type") != HCI_COMMAND:
            return
        length = values["parameter_length"]
        offset = values["body_offset"]
        if values["body_length"] < length:
            return
        parameters = packet[offset : offset + length]
        opcode = values["opcode"]
        handler = _COMMANDS.get(opcode)
        if handler is None:
            response: bytes | list[bytes] = command_complete(
                opcode, b"\x00" + bytes(251)
            )
        else:
            response = handler(self, opcode, parameters)
        if isinstance(response, list):
            self._to_host.extend(response)
        else:
            self._to_host.append(response)
        if self._is_connected:
            self._flush_pending_link_acl()

    def _reset(self, opcode: int, _parameters: bytes) -> bytes:
        self._is_connected = False
        self._connection_requested = False
        self._pending_link_acl.clear()
        return command_complete(opcode, b"\x00")

    def _read_local_version(self, opcode: int, _parameters: bytes) -> bytes:
        return command_complete(
            opcode,
            b"\x00"
            + b"\x09"
            + (0).to_bytes(2, "little")
            + b"\x09"
            + (0).to_bytes(2, "little")
            + (0).to_bytes(2, "little"),
        )

    def _read_local_commands(
        self,
        opcode: int,
        _parameters: bytes,
    ) -> bytes:
        return command_complete(opcode, b"\x00" + bytes(64))

    def _read_local_features(
        self,
        opcode: int,
        _parameters: bytes,
    ) -> bytes:
        return command_complete(opcode, b"\x00" + bytes(8))

    def _read_buffer_size(self, opcode: int, _parameters: bytes) -> bytes:
        return command_complete(
            opcode,
            b"\x00"
            + self.acl_mtu.to_bytes(2, "little")
            + b"\x00"
            + (8).to_bytes(2, "little")
            + (0).to_bytes(2, "little"),
        )

    def _read_bd_addr(self, opcode: int, _parameters: bytes) -> bytes:
        return command_complete(opcode, b"\x00" + self.address)

    def _set_event_mask(self, opcode: int, _parameters: bytes) -> bytes:
        return command_complete(opcode, b"\x00")

    def _status_only(self, opcode: int, _parameters: bytes) -> bytes:
        return command_complete(opcode, b"\x00")

    def _read_local_name(self, opcode: int, _parameters: bytes) -> bytes:
        return command_complete(opcode, b"\x00" + bytes(248))

    def _read_class_of_dev(self, opcode: int, _parameters: bytes) -> bytes:
        return command_complete(opcode, b"\x00" + bytes(3))

    def _read_voice_setting(self, opcode: int, _parameters: bytes) -> bytes:
        return command_complete(opcode, b"\x00" + bytes(2))

    def _read_num_supported_iac(
        self,
        opcode: int,
        _parameters: bytes,
    ) -> bytes:
        return command_complete(opcode, b"\x00\x00")

    def _read_current_iac_lap(
        self,
        opcode: int,
        _parameters: bytes,
    ) -> bytes:
        return command_complete(opcode, b"\x00\x00")

    def _create_connection(
        self,
        opcode: int,
        parameters: bytes,
    ) -> bytes:
        if len(parameters) < 6:
            return command_complete(opcode, b"\x01")
        self._is_connected = True
        self._connection_requested = False
        return [
            command_status(opcode),
            connection_complete(self.handle, parameters[0:6]),
        ]

    def _accept_connection(
        self,
        opcode: int,
        parameters: bytes,
    ) -> bytes:
        if len(parameters) < 6:
            return command_complete(opcode, b"\x01")
        self._is_connected = True
        self._connection_requested = False
        return [
            command_status(opcode),
            connection_complete(self.handle, parameters[0:6]),
        ]

    def _create_connection_cancel(
        self,
        opcode: int,
        _parameters: bytes,
    ) -> bytes:
        return command_complete(opcode, b"\x00")

    def _disconnect(self, opcode: int, parameters: bytes) -> bytes:
        if len(parameters) < 2:
            return command_complete(opcode, b"\x01")
        handle = read_le16(parameters, 0)
        self._is_connected = False
        self._connection_requested = False
        return [
            command_status(opcode),
            disconnection_complete(handle),
        ]

    def _read_remote_features(
        self,
        opcode: int,
        parameters: bytes,
    ) -> list[bytes]:
        if len(parameters) < 2:
            return [command_complete(opcode, b"\x01")]
        handle = read_le16(parameters, 0)
        return [
            command_status(opcode),
            remote_features_complete(handle),
        ]

    def _remote_name_request(
        self,
        opcode: int,
        _parameters: bytes,
    ) -> bytes:
        return command_status(opcode)


_COMMANDS = {
    OP_RESET: MinimalController._reset,
    OP_READ_LOCAL_VERSION: MinimalController._read_local_version,
    OP_READ_LOCAL_COMMANDS: MinimalController._read_local_commands,
    OP_READ_LOCAL_FEATURES: MinimalController._read_local_features,
    OP_READ_BUFFER_SIZE: MinimalController._read_buffer_size,
    OP_READ_BD_ADDR: MinimalController._read_bd_addr,
    OP_SET_EVENT_MASK: MinimalController._set_event_mask,
    OP_SET_EVENT_FILTER: MinimalController._status_only,
    OP_WRITE_LOCAL_NAME: MinimalController._status_only,
    OP_READ_LOCAL_NAME: MinimalController._read_local_name,
    OP_WRITE_CA_TIMEOUT: MinimalController._status_only,
    OP_WRITE_PAGE_SCAN_ACTIVITY: MinimalController._status_only,
    OP_WRITE_AUTH_ENABLE: MinimalController._status_only,
    OP_WRITE_ENCRYPT_MODE: MinimalController._status_only,
    OP_READ_CLASS_OF_DEV: MinimalController._read_class_of_dev,
    OP_WRITE_CLASS_OF_DEV: MinimalController._status_only,
    OP_READ_VOICE_SETTING: MinimalController._read_voice_setting,
    OP_WRITE_VOICE_SETTING: MinimalController._status_only,
    OP_WRITE_SYNC_FLOWCTL: MinimalController._status_only,
    OP_READ_NUM_SUPPORTED_IAC: MinimalController._read_num_supported_iac,
    OP_READ_CURRENT_IAC_LAP: MinimalController._read_current_iac_lap,
    OP_WRITE_CURRENT_IAC_LAP: MinimalController._status_only,
    OP_WRITE_INQUIRY_MODE: MinimalController._status_only,
    OP_WRITE_EIR: MinimalController._status_only,
    OP_WRITE_SSP_MODE: MinimalController._status_only,
    OP_CREATE_CONNECTION: MinimalController._create_connection,
    OP_ACCEPT_CONNECTION_REQUEST: MinimalController._accept_connection,
    OP_CREATE_CONNECTION_CANCEL: MinimalController._create_connection_cancel,
    OP_DISCONNECT: MinimalController._disconnect,
    OP_READ_REMOTE_FEATURES: MinimalController._read_remote_features,
    OP_REMOTE_NAME_REQ: MinimalController._remote_name_request,
}


def _hci_values(packet: bytes) -> dict | None:
    values, _status = parse_named_layer("hci", packet, 0, len(packet))
    return values


def _is_valid_acl(packet: bytes, values: dict | None) -> bool:
    if values is None or values.get("packet_type") != HCI_ACL:
        return False
    if values["payload_length"] != values["data_length"]:
        return False
    return len(packet) == values["payload_offset"] + values["data_length"]


def _drain(queue: deque[bytes]) -> list[bytes]:
    items = list(queue)
    queue.clear()
    return items
