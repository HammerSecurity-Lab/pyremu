# SPDX-LICENSE-IDENTIFIER: MIT
"""帧的编码与解码.

解码只处理完整的帧: 数据不足时返回 None, 由协议操作对象保留缓冲区并在
下一次读取后继续. 本模块不持有连接状态.
"""

from __future__ import annotations

from pyremu.sock.errors import (
    FRAME_BAD_CHECKSUM,
    FRAME_BAD_MAGIC,
    FRAME_BAD_VERSION,
    FRAME_TOO_LARGE,
    SockError,
)
from pyremu.sock.frame.layout import (
    checksum,
    CHECKSUM_BYTES,
    CHECKSUM_STRUCT,
    DEFAULT_MAX_PAYLOAD_BYTES,
    Frame,
    HEADER_BYTES,
    HEADER_STRUCT,
    MAGIC,
    MAGIC_BYTES,
    VERSION,
)

DecodedFrame = tuple[Frame, int]


class FrameError(SockError):
    """帧头非法、校验失败或载荷超出上限."""


def encode_frame(
    frame: Frame,
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
) -> bytes:
    """把帧编码为字节.

    长度字段取载荷的字节数, 校验码覆盖头部与载荷.

    Raises:
        FrameError: 版本不受支持或载荷超出上限.
    """
    if frame.version != VERSION:
        raise FrameError(FRAME_BAD_VERSION, "unsupported frame version")
    if len(frame.payload) > max_payload_bytes:
        raise FrameError(FRAME_TOO_LARGE, "frame payload exceeds the limit")
    header = HEADER_STRUCT.pack(
        MAGIC,
        frame.version,
        len(frame.payload),
    )
    crc = checksum(header, frame.payload)
    return header + frame.payload + CHECKSUM_STRUCT.pack(crc)


def decode_frame(
    data: bytes | bytearray | memoryview,
    max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
) -> DecodedFrame | None:
    """解码缓冲区开头的第一个帧.

    返回帧与它占用的字节数; 数据不足一帧时返回 None, 不修改调用方的
    缓冲区. 长度字段在等待载荷之前校验, 声明长度超限不会继续占用内存.

    Raises:
        FrameError: 魔数、版本、载荷长度或校验码不合法.
    """
    if len(data) < MAGIC_BYTES:
        return None
    if bytes(data[:MAGIC_BYTES]) != MAGIC:
        raise FrameError(FRAME_BAD_MAGIC, "bad frame magic")
    if len(data) < HEADER_BYTES:
        return None
    _, version, length = HEADER_STRUCT.unpack_from(data, 0)
    if version != VERSION:
        raise FrameError(FRAME_BAD_VERSION, "unsupported frame version")
    if length > max_payload_bytes:
        raise FrameError(FRAME_TOO_LARGE, "frame payload exceeds the limit")
    end = HEADER_BYTES + length
    if len(data) < end + CHECKSUM_BYTES:
        return None
    payload = bytes(data[HEADER_BYTES:end])
    expected = CHECKSUM_STRUCT.unpack_from(data, end)[0]
    if expected != checksum(bytes(data[:HEADER_BYTES]), payload):
        raise FrameError(FRAME_BAD_CHECKSUM, "frame checksum mismatch")
    return Frame(payload=payload, version=version), end + CHECKSUM_BYTES


__all__ = ["FrameError", "decode_frame", "encode_frame"]
