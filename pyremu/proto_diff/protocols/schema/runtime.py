# SPDX-LICENSE-IDENTIFIER: MIT
"""按协议定义逐层解析与修复报文头."""

from __future__ import annotations

import base64
from typing import Any

from pyremu.basic_types import IntTriple, StrValues
from pyremu.basic_types.exceptions import SchemaError
from pyremu.proto_diff.protocols.schema.formula import eval_formula
from pyremu.proto_diff.protocols.schema.loader import load_protocol_schema
from pyremu.proto_diff.protocols.schema.specs import (
    BitFieldSpec,
    FieldSpec,
    LayerResult,
    ProtocolSchema,
    SpanMap,
)
from pyremu.proto_diff.types import (
    FrameParser,
    TransportParser,
    TransportParseResult,
)
from pyremu.utils.type_aux.string import (
    fmt_hex,
    fmt_ipv4,
    fmt_ipv6,
    fmt_mac,
)

_BYTEORDER = {"be": "big", "le": "little"}
_NAME_FORMATS = {
    "mac": fmt_mac,
    "ipv4": fmt_ipv4,
    "ipv6": fmt_ipv6,
}

LayerParseResult = tuple[LayerResult, dict[str, Any]]
RuleResult = tuple[str, bool, bool]
NextResolution = tuple[str | None, str | None]


class LayerParser:
    """解析单个协议层, 处理字段、位域、计算量、规则与下一层选择."""

    def __init__(
        self,
        protocol: str,
        frame: bytes,
        start: int,
        limit: int,
    ) -> None:
        self._frame = frame
        self._start = start
        self._limit = limit
        self._schema = load_protocol_schema(protocol)
        self._cursor = start
        self._spans: SpanMap = {}
        self._output: dict[str, Any] = {}
        self._env: dict[str, Any] = {
            "start": start,
            "cursor": start,
            "frame_length": limit,
            "actual_length": len(frame),
        }

    def parse(self) -> LayerParseResult:
        """返回本层解析结果与表达式求值环境."""
        if self._start + self._schema.min_size > self._limit:
            return self._truncated_result(), self._env
        self._apply_defaults()
        for spec in self._schema.fields:
            next_cursor = self._parse_field(spec)
            if next_cursor is None:
                return self._truncated_result(), self._env
            self._cursor = next_cursor
            self._env["cursor"] = next_cursor
        self._apply_computed()
        status, is_stopped, is_discarded = self._apply_rules()
        if is_discarded:
            return self._result(None, status), self._env
        layer_end = self._resolve_layer_end(is_stopped)
        next_protocol, unmatched_status = self._resolve_next(is_stopped)
        result = LayerResult(
            values=self._output,
            status=status,
            next_protocol=next_protocol,
            next_start=self._cursor,
            layer_end=layer_end,
            unmatched_status=unmatched_status,
            field_spans=self._spans,
        )
        return result, self._env

    def _apply_defaults(self) -> None:
        internal = {spec.name for spec in self._schema.fields if spec.internal}
        for spec in self._schema.fields:
            internal.update(
                bitfield.name
                for bitfield in spec.bitfields
                if bitfield.internal
            )
        for key, value in self._schema.defaults.items():
            self._env[key] = value
            if key not in internal:
                self._output[key] = value

    def _truncated_result(self) -> LayerResult:
        return LayerResult(
            None,
            "truncated",
            layer_end=self._limit,
            field_spans=self._spans,
        )

    def _result(
        self,
        values: dict[str, Any] | None,
        status: str,
    ) -> LayerResult:
        return LayerResult(
            values,
            status,
            layer_end=self._limit,
            field_spans=self._spans,
        )

    def _parse_field(
        self,
        spec: FieldSpec,
    ) -> int | None:
        if spec.when is not None and not eval_formula(spec.when, self._env):
            return self._cursor
        size = self._field_size(spec)
        bounds = self._field_bounds(spec, size)
        if bounds is None:
            return None
        start, end, next_cursor = bounds
        raw = self._frame[start:end]
        self._spans[spec.name] = (start, end)
        endian = spec.endian or self._schema.endian
        target = self._output_target(spec)
        if spec.bitfields:
            self._apply_bitfields(spec, raw, endian, target)
            return next_cursor
        value = int.from_bytes(raw, _BYTEORDER[endian], signed=False)
        value *= spec.scale
        formatted = self._format_value(spec.format, raw, value)
        self._env[spec.name] = formatted
        if not spec.internal:
            target[spec.key] = formatted
        return next_cursor

    def _field_size(self, spec: FieldSpec) -> int:
        size = (
            int(eval_formula(spec.size, self._env))
            if isinstance(spec.size, str)
            else int(spec.size)
        )
        return max(size, 0)

    def _field_bounds(
        self,
        spec: FieldSpec,
        size: int,
    ) -> IntTriple | None:
        if spec.tail:
            start = self._limit - size
            if start < self._cursor:
                return None
            return start, self._limit, self._cursor
        end = self._cursor + size
        if end > self._limit:
            return None
        return self._cursor, end, end

    def _output_target(
        self,
        spec: FieldSpec,
    ) -> dict[str, Any]:
        if spec.group is None:
            return self._output
        target = self._output.get(spec.group)
        if not isinstance(target, dict):
            target = {}
            self._output[spec.group] = target
        return target

    def _apply_bitfields(
        self,
        spec: FieldSpec,
        raw: bytes,
        endian: str,
        target: dict[str, Any],
    ) -> None:
        raw_value = int.from_bytes(raw, _BYTEORDER[endian], signed=False)
        total_bits = len(raw) * 8
        is_big_endian = endian == "be"
        position = total_bits if is_big_endian else 0
        for bitfield in spec.bitfields:
            if is_big_endian:
                position -= bitfield.bits
            if position < 0 or position + bitfield.bits > total_bits:
                raise SchemaError(f"字段 {spec.name} 的位域超出长度")
            value = (raw_value >> position) & ((1 << bitfield.bits) - 1)
            self._emit_bitfield(bitfield, value, target)
            if not is_big_endian:
                position += bitfield.bits

    def _emit_bitfield(
        self,
        bitfield: BitFieldSpec,
        value: int,
        target: dict[str, Any],
    ) -> None:
        value *= bitfield.scale
        self._env[bitfield.name] = value
        if not bitfield.internal:
            target[bitfield.key] = value

    def _format_value(
        self,
        fmt: str,
        raw: bytes,
        value: int,
    ) -> Any:
        if fmt == "int":
            return value
        if fmt == "hex":
            return fmt_hex(value)
        if fmt == "hex_bytes":
            return raw.hex()
        formatter = _NAME_FORMATS.get(fmt)
        if formatter is not None:
            return formatter(raw)
        raise SchemaError(f"未知字段格式: {fmt}")

    def _apply_computed(self) -> None:
        for computed in self._schema.computed:
            if computed.when is not None and not eval_formula(
                computed.when, self._env
            ):
                continue
            value = eval_formula(computed.value, self._env)
            self._env[computed.name] = value
            self._output[computed.name] = value

    def _apply_rules(self) -> RuleResult:
        status = "ok"
        is_stopped = False
        for rule in self._schema.rules:
            if not eval_formula(rule.when, self._env):
                continue
            status = rule.status
            if rule.discard:
                return status, is_stopped, True
            if rule.stop:
                is_stopped = True
                break
        return status, is_stopped, False

    def _resolve_layer_end(self, is_stopped: bool) -> int:
        if self._schema.layer_end is None or is_stopped:
            return self._limit
        bound = int(eval_formula(self._schema.layer_end, self._env))
        return min(self._limit, max(self._cursor, bound))

    def _resolve_next(
        self,
        is_stopped: bool,
    ) -> NextResolution:
        next_spec = self._schema.next
        if next_spec is None or is_stopped:
            return None, None
        key = self._env.get(next_spec.field)
        next_protocol = next_spec.mapping.get(key)
        if next_protocol is not None:
            return next_protocol, None
        return None, next_spec.unmatched_status


class DerivedFieldRepairer:
    """按 derived 公式把重算后的字段值写回帧."""

    def __init__(
        self,
        schema: ProtocolSchema,
        spans: SpanMap,
        data: bytearray,
        env: dict[str, Any],
    ) -> None:
        self._schema = schema
        self._spans = spans
        self._data = data
        self._env = env
        self._fields = {spec.name: spec for spec in schema.fields}

    def repair(self) -> None:
        for derived in self._schema.derived:
            if derived.when is not None and not eval_formula(
                derived.when, self._env
            ):
                continue
            value = int(eval_formula(derived.value, self._env))
            self._env[derived.field] = value
            self._write_field(derived.field, value)

    def _write_field(
        self,
        name: str,
        value: int,
    ) -> None:
        span = self._spans.get(name)
        spec = self._fields.get(name)
        if span is None or spec is None or spec.bitfields:
            return
        size = span[1] - span[0]
        if value < 0 or value >= 1 << (size * 8):
            return
        endian = spec.endian or self._schema.endian
        raw = value.to_bytes(size, _BYTEORDER[endian], signed=False)
        if bytes(self._data[span[0] : span[1]]) != raw:
            self._data[span[0] : span[1]] = raw


class ChainParser:
    """从根协议开始逐层解析, 组装与既有解析器一致的结构."""

    def __init__(
        self,
        root: str,
        frame: bytes,
    ) -> None:
        self._root = root
        self._frame = frame

    def parse(self) -> dict:
        meta: dict = {"length": len(self._frame)}
        status = "ok"
        protocol: str | None = self._root
        start = 0
        limit = len(self._frame)
        while protocol is not None:
            schema = load_protocol_schema(protocol)
            result = parse_layer(protocol, self._frame, start, limit)
            if result.status != "ok":
                status = result.status
            if result.values is None:
                break
            self._attach(meta, schema.container, result.values)
            if result.next_protocol is None:
                if result.unmatched_status is not None and status == "ok":
                    status = result.unmatched_status
                break
            protocol = result.next_protocol
            start = result.next_start
            limit = result.layer_end
        meta["status"] = status
        return meta

    def _attach(
        self,
        meta: dict,
        container: StrValues,
        values: dict,
    ) -> None:
        target = meta
        for key in container[:-1]:
            child = target.get(key)
            if not isinstance(child, dict):
                child = {}
                target[key] = child
            target = child
        target[container[-1]] = values


class ChainRepairer:
    """沿协议链重算 derived 字段并写回字节帧."""

    def __init__(
        self,
        root: str,
        frame: bytes,
    ) -> None:
        self._root = root
        self._data = bytearray(frame)

    def repair(self) -> bytes:
        protocol: str | None = self._root
        start = 0
        limit = len(self._data)
        while protocol is not None:
            schema = load_protocol_schema(protocol)
            result, env = LayerParser(
                protocol, bytes(self._data), start, limit
            ).parse()
            if result.values is not None:
                DerivedFieldRepairer(
                    schema, result.field_spans, self._data, env
                ).repair()
            if result.next_protocol is None:
                break
            protocol = result.next_protocol
            start = result.next_start
            limit = result.layer_end
        return bytes(self._data)


def parse_layer(
    protocol: str,
    frame: bytes,
    start: int,
    limit: int,
) -> LayerResult:
    """解析一帧中位于 start 的单个协议头, 不递归下一层."""
    result, _env = LayerParser(protocol, frame, start, limit).parse()
    return result


def repair_protocol_chain(root: str, frame: bytes) -> bytes:
    """按协议定义的 derived 公式重算长度字段, 保持字段与帧结构一致."""
    return ChainRepairer(root, frame).repair()


def parse_protocol_chain(root: str, frame: bytes) -> dict:
    """从根协议开始逐层解析, 返回与既有解析器一致的结构."""
    return ChainParser(root, frame).parse()


class SchemaFrameParser(FrameParser):
    """按 YAML 协议定义解析完整帧的通用解析器."""

    def __init__(self, root: str, name: str) -> None:
        self._root = root
        self.name = name

    def parse(
        self,
        frame: bytes,
        is_include_payload: bool = False,
    ) -> dict:
        meta = parse_protocol_chain(self._root, frame)
        if is_include_payload:
            meta["payload_b64"] = base64.b64encode(frame).decode("ascii")
        return meta


class SchemaTransportParser(TransportParser):
    """按 YAML 协议定义解析单个传输层头的通用解析器."""

    def __init__(
        self,
        schema_name: str,
        protocol: int,
        name: str,
        key: str,
    ) -> None:
        self._schema_name = schema_name
        self.protocol = protocol
        self.name = name
        self._key = key

    def parse(
        self,
        frame: bytes,
        start: int,
    ) -> TransportParseResult:
        result = parse_layer(self._schema_name, frame, start, len(frame))
        if result.values is None:
            return None, result.status
        return {self._key: result.values}, result.status


def parse_named_layer(
    schema_name: str,
    frame: bytes,
    start: int,
    limit: int,
) -> TransportParseResult:
    """解析指定协议层并返回该层字段与状态."""
    result = parse_layer(schema_name, frame, start, limit)
    return result.values, result.status
