# SPDX-LICENSE-IDENTIFIER: MIT
"""长度前缀帧的结构与编解码.

帧的结构与版本定义在 layout, 编码与解码定义在 codec. 本包不持有连接
状态, 缓冲区由使用方维护.
"""

from __future__ import annotations

from pyremu.sock.frame.codec import decode_frame, encode_frame, FrameError
from pyremu.sock.frame.layout import (
    CHECKSUM_BYTES,
    DEFAULT_MAX_PAYLOAD_BYTES,
    Frame,
    FRAME_OVERHEAD,
    HEADER_BYTES,
    MAGIC,
    VERSION,
)

__all__ = [
    "CHECKSUM_BYTES",
    "DEFAULT_MAX_PAYLOAD_BYTES",
    "FRAME_OVERHEAD",
    "HEADER_BYTES",
    "MAGIC",
    "VERSION",
    "Frame",
    "FrameError",
    "decode_frame",
    "encode_frame",
]
