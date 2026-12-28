# SPDX-LICENSE-IDENTIFIER: MIT
"""按协议定义逐层解析并定位目标协议的字段区间."""

from __future__ import annotations

from pyremu.proto_diff.protocols.schema.runtime import LayerParser
from pyremu.proto_diff.types import Span

SchemaBuild = tuple[dict[str, Span], int | None]


class SchemaFieldLocator:
    """定位目标协议字段的字节区间, 缓存最后一帧的解析结果."""

    def __init__(self, start_protocol: str, target_protocol: str) -> None:
        self._start_protocol = start_protocol
        self._target_protocol = target_protocol
        self._last_frame: bytes | None = None
        self._spans: dict[str, Span] = {}
        self._header_end: int | None = None

    def span(self, frame: bytes, field: str) -> Span | None:
        self._ensure(frame)
        span = self._spans.get(field)
        if span is None:
            return None
        return span[0], span[1] - span[0]

    def header_end(self, frame: bytes) -> int | None:
        self._ensure(frame)
        return self._header_end

    def _ensure(self, frame: bytes) -> None:
        if frame is self._last_frame:
            return
        self._last_frame = frame
        self._spans, self._header_end = self._build(frame)

    def _build(self, frame: bytes) -> SchemaBuild:
        protocol: str | None = self._start_protocol
        start = 0
        limit = len(frame)
        while protocol is not None:
            result, env = LayerParser(protocol, frame, start, limit).parse()
            if protocol == self._target_protocol:
                spans = self._target_spans(result, env, start)
                return spans, int(env.get("cursor", start))
            if result.values is None or result.next_protocol is None:
                break
            protocol = result.next_protocol
            start = result.next_start
            limit = result.layer_end
        return {}, None

    @staticmethod
    def _target_spans(
        result,
        env: dict,
        start: int,
    ) -> dict[str, Span]:
        spans = dict(result.field_spans)
        for key, value in env.items():
            if not key.endswith("_offset"):
                continue
            prefix = key[: -len("_offset")]
            length = env.get(f"{prefix}_length")
            if length is not None:
                spans[prefix] = (int(value), int(value) + int(length))
        if "payload" not in spans and "payload_length" in env:
            offset = int(env.get("payload_offset", env.get("cursor", start)))
            spans["payload"] = (
                offset,
                offset + int(env["payload_length"]),
            )
        return spans


__all__ = ["SchemaFieldLocator"]
