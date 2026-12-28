"""YAML 协议定义与通用解析器定义的用例."""

from __future__ import annotations

from dataclasses import replace

import pytest

from pyremu.proto_diff.protocols.schema import (
    BitFieldSpec,
    DerivedSpec,
    FieldSpec,
    load_protocol_schema,
    NextSpec,
    PROTOCOL_ASSET_DIR,
    ProtocolSchema,
    repair_protocol_chain,
    SchemaError,
)

PROTOCOLS = (
    "ethernet",
    "arp",
    "ipv4",
    "ipv6",
    "ipv6_ext",
    "ipv6_fragment",
    "tcp",
    "udp",
    "icmpv4",
    "icmpv6",
    "hci",
    "l2cap",
    "ble_tunnel",
    "ieee802154",
    "lorawan",
    "rfid",
)


@pytest.mark.parametrize("name", PROTOCOLS)
def test_protocol_definition_is_loaded_from_assets(name: str) -> None:
    """每个协议头均由 assets 中的定义按需加载."""
    assert (PROTOCOL_ASSET_DIR / "index.yml").is_file()
    schema = load_protocol_schema(name)
    assert schema.name == name
    assert schema.fields


def test_unknown_protocol_definition_is_rejected() -> None:
    with pytest.raises(ValueError, match="未登记"):
        load_protocol_schema("not-a-protocol")


def test_repair_hci_chain_updates_length_fields() -> None:
    """HCI 与 L2CAP 的长度字段按 YAML derived 公式重算."""
    frame = bytes.fromhex("0240200a00060001000a0102000200") + b"\x03\x00"
    repaired = repair_protocol_chain("hci", frame)
    assert repaired[3:5] == b"\x0c\x00"
    assert repaired[5:7] == b"\x08\x00"
    assert repaired[11:13] == b"\x04\x00"


def test_repair_truncated_udp_layer_is_noop() -> None:
    """截断的协议层不执行 derived 公式重算."""
    frame = b"\x00\x01\x00\x02"
    assert repair_protocol_chain("udp", frame) == frame


def _minimal_schema() -> ProtocolSchema:
    return ProtocolSchema(
        name="sample",
        endian="be",
        container=("sample",),
        min_size=1,
        fields=(
            FieldSpec(
                "a",
                1,
                "a",
                False,
                None,
                "int",
                1,
                None,
                (),
                None,
                False,
            ),
        ),
        computed=(),
        derived=(),
        rules=(),
        layer_end=None,
        defaults={},
        next=None,
    )


def test_schema_validation_rejects_duplicate_fields() -> None:
    schema = _minimal_schema()
    broken = replace(schema, fields=schema.fields + schema.fields)
    with pytest.raises(SchemaError, match="重复字段名"):
        broken.validate({"sample"})


def test_schema_validation_rejects_bitfield_overflow() -> None:
    schema = _minimal_schema()
    field = replace(
        schema.fields[0],
        bitfields=(BitFieldSpec("x", 9, "x", False, 1, "int"),),
    )
    with pytest.raises(SchemaError, match="位域超出宽度"):
        replace(schema, fields=(field,)).validate({"sample"})


def test_schema_validation_rejects_unknown_derived_field() -> None:
    schema = replace(
        _minimal_schema(),
        derived=(DerivedSpec("missing", "0", None),),
    )
    with pytest.raises(SchemaError, match="未定义字段"):
        schema.validate({"sample"})


def test_schema_validation_rejects_unknown_next_target() -> None:
    schema = replace(
        _minimal_schema(),
        next=NextSpec("a", {1: "missing"}, None),
    )
    with pytest.raises(SchemaError, match="未登记协议"):
        schema.validate({"sample"})


def test_schema_validation_rejects_invalid_expression() -> None:
    schema = _minimal_schema()
    field = replace(schema.fields[0], size="1 +")
    with pytest.raises(SchemaError, match="表达式语法非法"):
        replace(schema, fields=(field,)).validate({"sample"})


def test_all_protocol_definitions_validate() -> None:
    for name in PROTOCOLS:
        load_protocol_schema(name).validate(PROTOCOLS)
