# SPDX-LICENSE-IDENTIFIER: MIT
"""按协议定义校验传输层校验和."""

from __future__ import annotations

from pyremu.proto_diff.protocols.schema.formula import eval_formula
from pyremu.proto_diff.protocols.schema.loader import load_protocol_schema
from pyremu.proto_diff.protocols.schema.runtime import parse_layer
from pyremu.utils.checksum import checksum16


class ChecksumVerifier:
    """按 schema.checksum 验证指定协议层的校验和."""

    def __init__(self, protocol: str) -> None:
        self._protocol = protocol
        self._schema = load_protocol_schema(protocol)
        self._label = self._schema.container[-1]

    def verify(
        self,
        frame: bytes,
        start: int,
        end: int,
        pseudo_header: bytes = b"",
        allow_zero: bool = False,
    ) -> str | None:
        """校验通过时返回 None, 失败时返回 ``<protocol>.checksum``."""
        checksum = self._schema.checksum
        if checksum is None:
            return None
        result = parse_layer(self._protocol, frame, start, end)
        if result.values is None or not self._is_active(
            checksum.when,
            result.values,
        ):
            return None
        span = result.field_spans.get(checksum.field)
        if span is None:
            return None
        if allow_zero and bytes(frame[span[0] : span[1]]) == b"\x00\x00":
            return None
        data = frame[start:end]
        if checksum16(pseudo_header + data) == 0:
            return None
        return checksum.error or f"{self._label}.checksum"

    @staticmethod
    def _is_active(expression: str | None, values: dict) -> bool:
        return expression is None or bool(
            eval_formula(expression, dict(values))
        )


__all__ = ["ChecksumVerifier"]
