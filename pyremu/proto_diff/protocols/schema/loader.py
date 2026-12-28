# SPDX-LICENSE-IDENTIFIER: MIT
"""从 assets/yaml/protocols 读取并解析协议定义."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from pyremu.basic_types.exceptions import SchemaError
from pyremu.proto_diff.protocols.schema.specs import (
    BitFieldSpec,
    BitFieldSpecs,
    ChecksumSpec,
    ComputedSpec,
    ComputedSpecs,
    DerivedSpec,
    DerivedSpecs,
    FieldSpec,
    FieldSpecs,
    NextSpec,
    ProtocolSchema,
    RuleSpec,
    RuleSpecs,
)
from pyremu.utils.wrapper import raise_as

_REPO_ROOT = Path(__file__).resolve().parents[4]
PROTOCOL_ASSET_DIR = _REPO_ROOT / "assets" / "yaml" / "protocols"


class ProtocolSchemaLoader:
    """读取协议索引并按名称解析 YAML 协议定义."""

    def __init__(
        self,
        asset_dir: Path,
    ) -> None:
        self._asset_dir = asset_dir
        self._index: dict[str, str] | None = None

    def index(self) -> dict[str, str]:
        """返回协议名到定义文件相对路径的索引."""
        if self._index is None:
            self._index = self._load_index()
        return self._index

    def load(
        self,
        name: str,
    ) -> ProtocolSchema:
        """读取并校验一个协议定义."""
        index = self.index()
        relative = index.get(name)
        if relative is None:
            raise SchemaError(f"协议定义未登记: {name}")
        path = self._asset_dir / relative
        with raise_as(
            (OSError, yaml.YAMLError),
            SchemaError(f"协议定义读取失败: {path}"),
        ):
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise SchemaError(f"协议定义非法: {path}")
        schema = self._parse_schema(name, raw)
        schema.validate(index)
        return schema

    def _load_index(self) -> dict[str, str]:
        path = self._asset_dir / "index.yml"
        with raise_as(
            (OSError, yaml.YAMLError),
            SchemaError(f"协议索引读取失败: {path}"),
        ):
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        protocols = raw.get("protocols") if isinstance(raw, dict) else None
        if not isinstance(protocols, dict):
            raise SchemaError(f"协议索引缺少 protocols 表: {path}")
        return {
            str(name): str(relative) for name, relative in protocols.items()
        }

    def _parse_schema(
        self,
        name: str,
        raw: dict,
    ) -> ProtocolSchema:
        container = raw.get("container", [])
        if not isinstance(container, list) or not container:
            raise SchemaError(f"协议 {name} 的 container 非法")
        endian = str(raw.get("endian", "be"))
        if endian not in ("be", "le"):
            raise SchemaError(f"协议 {name} 的 endian 非法: {endian}")
        layer_end = raw.get("layer_end")
        defaults_raw = raw.get("defaults", {})
        if not isinstance(defaults_raw, dict):
            raise SchemaError(f"协议 {name} 的 defaults 必须是映射")
        return ProtocolSchema(
            name=name,
            endian=endian,
            container=tuple(str(part) for part in container),
            min_size=int(raw.get("min_size", 0)),
            fields=self._parse_fields(raw.get("fields", [])),
            computed=self._parse_computed(raw.get("computed")),
            derived=self._parse_derived(raw.get("derived")),
            rules=self._parse_rules(raw.get("rules")),
            layer_end=str(layer_end) if layer_end is not None else None,
            defaults=dict(defaults_raw),
            next=self._parse_next(raw.get("next")),
            checksum=self._parse_checksum(raw.get("checksum")),
        )

    def _parse_bitfields(
        self,
        raw: Any,
    ) -> BitFieldSpecs:
        if not raw:
            return ()
        if not isinstance(raw, list):
            raise SchemaError("bitfields 必须是列表")
        return tuple(self._parse_bitfield(item) for item in raw)

    @staticmethod
    def _parse_bitfield(item: Any) -> BitFieldSpec:
        if not isinstance(item, dict):
            raise SchemaError("bitfield 必须是对象")
        name = str(item.get("name", ""))
        bits = int(item.get("bits", 0))
        if not name or bits <= 0:
            raise SchemaError("bitfield 缺少名称或位宽")
        return BitFieldSpec(
            name=name,
            bits=bits,
            key=str(item.get("key", name)),
            internal=bool(item.get("internal", False)),
            scale=int(item.get("scale", 1)),
            format=str(item.get("format", "int")),
        )

    def _parse_fields(
        self,
        raw: Any,
    ) -> FieldSpecs:
        if not isinstance(raw, list):
            raise SchemaError("fields 必须是列表")
        return tuple(self._parse_field(item) for item in raw)

    def _parse_field(self, item: Any) -> FieldSpec:
        if not isinstance(item, dict):
            raise SchemaError("字段定义必须是对象")
        name = str(item.get("name", ""))
        if not name:
            raise SchemaError("字段缺少名称")
        size = item.get("size")
        if not isinstance(size, (int, str)):
            raise SchemaError(f"字段 {name} 的 size 非法")
        when = item.get("when")
        endian = item.get("endian")
        group = item.get("group")
        return FieldSpec(
            name=name,
            size=size,
            key=str(item.get("key", name)),
            internal=bool(item.get("internal", False)),
            endian=str(endian) if isinstance(endian, str) else None,
            format=str(item.get("format", "int")),
            scale=int(item.get("scale", 1)),
            when=str(when) if when is not None else None,
            bitfields=self._parse_bitfields(item.get("bitfields")),
            group=str(group) if group is not None else None,
            tail=bool(item.get("tail", False)),
        )

    def _parse_computed(
        self,
        raw: Any,
    ) -> ComputedSpecs:
        if not raw:
            return ()
        if not isinstance(raw, list):
            raise SchemaError("computed 必须是列表")
        result: list[ComputedSpec] = []
        for item in raw:
            if not isinstance(item, dict):
                raise SchemaError("computed 字段必须是对象")
            when = item.get("when")
            result.append(
                ComputedSpec(
                    name=str(item["name"]),
                    value=str(item["value"]),
                    when=str(when) if when is not None else None,
                )
            )
        return tuple(result)

    def _parse_derived(
        self,
        raw: Any,
    ) -> DerivedSpecs:
        if not raw:
            return ()
        if not isinstance(raw, list):
            raise SchemaError("derived 必须是列表")
        result: list[DerivedSpec] = []
        for item in raw:
            if not isinstance(item, dict) or "field" not in item:
                raise SchemaError("derived 字段缺少 field")
            if "value" not in item:
                raise SchemaError("derived 字段缺少 value")
            when = item.get("when")
            result.append(
                DerivedSpec(
                    field=str(item["field"]),
                    value=str(item["value"]),
                    when=str(when) if when is not None else None,
                )
            )
        return tuple(result)

    def _parse_rules(
        self,
        raw: Any,
    ) -> RuleSpecs:
        if not raw:
            return ()
        if not isinstance(raw, list):
            raise SchemaError("rules 必须是列表")
        result: list[RuleSpec] = []
        for item in raw:
            if not isinstance(item, dict) or "when" not in item:
                raise SchemaError("rule 缺少 when")
            result.append(
                RuleSpec(
                    when=str(item["when"]),
                    status=str(item.get("status", "ok")),
                    stop=bool(item.get("stop", False)),
                    discard=bool(item.get("discard", False)),
                )
            )
        return tuple(result)

    def _parse_checksum(
        self,
        raw: Any,
    ) -> ChecksumSpec | None:
        if raw is None:
            return None
        if not isinstance(raw, dict):
            raise SchemaError("checksum 必须是对象")
        field = raw.get("field")
        if not isinstance(field, str) or not field:
            raise SchemaError("checksum 缺少 field")
        when = raw.get("when")
        error = raw.get("error")
        return ChecksumSpec(
            field=field,
            algorithm=str(raw.get("algorithm", "internet")),
            has_pseudo=bool(raw.get("pseudo", False)),
            replace_zero=int(raw.get("replace_zero", 0)),
            has_payload=bool(raw.get("payload", True)),
            error=str(error) if error is not None else None,
            when=str(when) if when is not None else None,
        )

    def _parse_next(
        self,
        raw: Any,
    ) -> NextSpec | None:
        if raw is None:
            return None
        if not isinstance(raw, dict):
            raise SchemaError("next 必须是对象")
        mapping_raw = raw.get("map")
        if not isinstance(mapping_raw, dict):
            raise SchemaError("next.map 必须是映射")
        mapping: dict[int, str] = {}
        for key, value in mapping_raw.items():
            number = int(key, 0) if isinstance(key, str) else int(key)
            mapping[number] = str(value)
        unmatched = raw.get("unmatched_status")
        return NextSpec(
            field=str(raw["field"]),
            mapping=mapping,
            unmatched_status=(
                str(unmatched) if unmatched is not None else None
            ),
        )


@lru_cache(maxsize=None)
def load_protocol_schema(name: str) -> ProtocolSchema:
    """按需加载一个协议定义并缓存."""
    return ProtocolSchemaLoader(PROTOCOL_ASSET_DIR).load(name)
