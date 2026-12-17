# SPDX-LICENSE-IDENTIFIER: MIT
"""私有调试协议编解码: 长度前缀帧内承载 JSON 对象."""

from __future__ import annotations

import json

from pyremu.sock.frame import decode_frame, encode_frame, Frame
from pyremu.sock.rdp.msg import ProtocolError, Request, Response
from pyremu.sock.rdp.private.consts import (
    KIND_REQUEST,
    KIND_RESPONSE,
    VERSION,
)
from pyremu.utils.txt_fmt import to_plain
from pyremu.utils.wrapper import raise_as


def _encode(kind: str, fields: dict) -> bytes:
    payload = json.dumps(
        {"v": VERSION, "kind": kind, **fields},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode()
    return encode_frame(Frame(payload))


def _decode(payload: bytes) -> dict:
    with raise_as(
        (UnicodeDecodeError, json.JSONDecodeError),
        ProtocolError("payload is not valid JSON"),
    ):
        data = json.loads(payload)
    if not isinstance(data, dict) or data.get("v") != VERSION:
        raise ProtocolError("unsupported protocol version")
    return data


def encode_request(request: Request) -> bytes:
    """编码一次请求."""
    return _encode(
        KIND_REQUEST,
        {"op": request.op, "args": request.args},
    )


def decode_request(payload: bytes) -> Request:
    """解码一次请求."""
    data = _decode(payload)
    if data.get("kind") != KIND_REQUEST or not isinstance(data.get("op"), str):
        raise ProtocolError("not a request")
    args = data.get("args", {})
    if not isinstance(args, dict):
        raise ProtocolError("request args must be an object")
    return Request(op=data["op"], args=args)


def encode_response(response: Response) -> bytes:
    """编码一次响应."""
    return _encode(
        KIND_RESPONSE,
        {
            "ok": response.is_ok,
            "result": to_plain(response.result),
            "error": response.error,
        },
    )


def decode_response(payload: bytes) -> Response:
    """解码一次响应."""
    data = _decode(payload)
    if data.get("kind") != KIND_RESPONSE or not isinstance(
        data.get("ok"), bool
    ):
        raise ProtocolError("not a response")
    return Response(
        is_ok=data["ok"],
        result=data.get("result"),
        error=data.get("error"),
    )


def decode_next(buffer: bytearray):
    """从累积缓冲区取出一个完整帧; 数据不足时返回 None."""
    decoded = decode_frame(buffer)
    if decoded is None:
        return None
    frame, consumed = decoded
    del buffer[:consumed]
    return frame.payload


__all__ = [
    "decode_next",
    "decode_request",
    "decode_response",
    "encode_request",
    "encode_response",
]
