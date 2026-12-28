# SPDX-LICENSE-IDENTIFIER: MIT
"""按协议定义把结构化报文编码为字节流."""

from __future__ import annotations

import ipaddress

from pyremu.basic_types import IntPair
from pyremu.proto_diff.protocols.schema.formula import eval_formula
from pyremu.proto_diff.protocols.schema.loader import load_protocol_schema
from pyremu.proto_diff.protocols.schema.specs import (
    BitFieldSpec,
    FieldSpec,
)
from pyremu.utils.checksum import checksum16

_BYTEORDER = {"be": "big", "le": "little"}


class LayerEncoder:
    """按 YAML 字段定义编码单个协议层, 计算派生字段与校验和."""

    def __init__(self, protocol: str) -> None:
        self._schema = load_protocol_schema(protocol)

    def encode(
        self,
        message: dict,
        payload: bytes = b"",
        pseudo_header: bytes = b"",
    ) -> bytes:
        """返回该协议层头与 payload 拼接后的字节串."""
        schema = self._schema
        env: dict = {
            "start": 0,
            "cursor": 0,
            "payload_length": len(payload),
            "frame_length": int(schema.min_size) + len(payload),
        }
        env.update(schema.defaults)
        buf = bytearray()
        spans: dict[str, IntPair] = {}
        for spec in schema.fields:
            if spec.when is not None and not eval_formula(spec.when, env):
                continue
            start = len(buf)
            raw = self._encode_field(spec, message, env)
            buf.extend(raw)
            end = len(buf)
            spans[spec.name] = (start, end)
            env["cursor"] = end
        env["frame_length"] = len(buf) + len(payload)
        initial_names = {
            "start",
            "cursor",
            "payload_length",
            "frame_length",
        }
        for computed in schema.computed:
            if computed.name in initial_names or (
                computed.when is not None
                and not eval_formula(computed.when, env)
            ):
                continue

            env[computed.name] = eval_formula(computed.value, env)
        for derived in schema.derived:
            if derived.when is not None and not eval_formula(derived.when, env):
                continue
            value = int(eval_formula(derived.value, env))
            env[derived.field] = value
            self._write_derived(buf, spans, derived.field, value)
        self._write_checksum(buf, payload, pseudo_header, spans, env)
        return bytes(buf) + payload

    def _encode_field(
        self,
        spec: FieldSpec,
        message: dict,
        env: dict,
    ) -> bytes:
        name = spec.endian or self._schema.endian
        endian = _BYTEORDER[name]
        size = (
            int(eval_formula(spec.size, env))
            if isinstance(spec.size, str)
            else int(spec.size)
        )
        if size < 0:
            raise ValueError(f"字段 {spec.name} 的长度非法: {size}")
        if spec.bitfields:
            raw = self._encode_bitfields(spec, message, endian, env)
            if len(raw) != size:
                raise ValueError(f"字段 {spec.name} 位域长度不一致")
            return raw
        value = message.get(
            spec.key,
            message.get(spec.name, env.get(spec.name, 0)),
        )
        env[spec.name] = value
        return self._encode_value(spec, value, size, endian)

    def _encode_bitfields(
        self,
        spec: FieldSpec,
        message: dict,
        endian: str,
        env: dict,
    ) -> bytes:
        total = 0
        bits = 0
        if endian == "big":
            for bitfield in spec.bitfields:
                value = self._bitfield_value(bitfield, message, env)
                total = (total << bitfield.bits) | value
                bits += bitfield.bits
        else:
            for bitfield in spec.bitfields:
                value = self._bitfield_value(bitfield, message, env)
                total |= value << bits
                bits += bitfield.bits
        size = (
            int(eval_formula(spec.size, env))
            if isinstance(spec.size, str)
            else int(spec.size)
        )
        if bits > size * 8:
            raise ValueError(f"字段 {spec.name} 位域超出宽度")
        return total.to_bytes(size, endian)

    @staticmethod
    def _bitfield_value(
        bitfield: BitFieldSpec,
        message: dict,
        env: dict,
    ) -> int:
        value = message.get(
            bitfield.key,
            message.get(bitfield.name, env.get(bitfield.name, 0)),
        )
        integer = int(value)
        if bitfield.scale > 1:
            if integer % bitfield.scale != 0:
                raise ValueError(f"位域 {bitfield.name} 取值不是 scale 的倍数")
            integer //= bitfield.scale
        if integer < 0 or integer >= 1 << bitfield.bits:
            raise ValueError(f"位域 {bitfield.name} 取值超出位宽")
        env[bitfield.name] = value
        return integer

    @staticmethod
    def _encode_value(
        spec: FieldSpec,
        value: object,
        size: int,
        endian: str,
    ) -> bytes:
        if isinstance(value, bytes):
            raw = value
        elif spec.format == "mac":
            raw = bytes.fromhex(str(value).replace(":", ""))
        elif spec.format == "ipv4":
            raw = ipaddress.IPv4Address(str(value)).packed
        elif spec.format == "ipv6":
            raw = ipaddress.IPv6Address(str(value)).packed
        elif spec.format == "hex":
            raw = int(str(value), 0).to_bytes(size, endian)
        elif spec.format == "hex_bytes":
            raw = bytes.fromhex(str(value))
        else:
            integer = int(value) // spec.scale
            if integer < 0 or integer >= 1 << (size * 8):
                raise ValueError(f"字段 {spec.name} 取值超出长度")
            raw = integer.to_bytes(size, endian)
        if len(raw) != size:
            raise ValueError(f"字段 {spec.name} 字节长度不一致")
        return raw

    def _write_derived(
        self,
        buf: bytearray,
        spans: dict[str, IntPair],
        field_name: str,
        value: int,
    ) -> None:
        span = spans.get(field_name)
        if span is None:
            return
        spec = next(
            (item for item in self._schema.fields if item.name == field_name),
            None,
        )
        if spec is None or spec.bitfields:
            return
        size = span[1] - span[0]
        if value < 0 or value >= 1 << (size * 8):
            raise ValueError(f"字段 {field_name} 派生值超出长度")
        endian = _BYTEORDER[spec.endian or self._schema.endian]
        buf[span[0] : span[1]] = value.to_bytes(size, endian)

    def _write_checksum(
        self,
        buf: bytearray,
        payload: bytes,
        pseudo_header: bytes,
        spans: dict[str, IntPair],
        env: dict,
    ) -> None:
        checksum = self._schema.checksum
        if checksum is None or (
            checksum.when is not None and not eval_formula(checksum.when, env)
        ):
            return
        if checksum.has_pseudo and not pseudo_header:
            raise ValueError(f"协议 {self._schema.name} 缺少伪首部")
        span = spans.get(checksum.field)
        if span is None:
            raise ValueError(f"协议 {self._schema.name} 缺少校验和字段")
        start, end = span
        buf[start:end] = b"\x00" * (end - start)
        body = payload if checksum.has_payload else b""
        value = checksum16(pseudo_header + bytes(buf) + body)
        if value == 0 and checksum.replace_zero:
            value = checksum.replace_zero
        buf[start:end] = value.to_bytes(end - start, "big")


__all__ = ["LayerEncoder"]
