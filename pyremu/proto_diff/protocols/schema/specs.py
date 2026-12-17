# SPDX-LICENSE-IDENTIFIER: MIT
"""协议定义的数据类型与结构一致性检查."""

from __future__ import annotations

import ast
from collections.abc import Collection, Iterator
from dataclasses import dataclass, field
from typing import Any

from pyremu.utils.wrapper import raise_as


class SchemaError(ValueError):
    """协议定义格式或表达式非法."""


@dataclass(frozen=True, slots=True)
class BitFieldSpec:
    name: str
    bits: int
    key: str
    internal: bool
    scale: int
    format: str


@dataclass(frozen=True, slots=True)
class FieldSpec:
    name: str
    size: int | str
    key: str
    internal: bool
    endian: str | None
    format: str
    scale: int
    when: str | None
    bitfields: tuple[BitFieldSpec, ...]
    group: str | None
    tail: bool


@dataclass(frozen=True, slots=True)
class ComputedSpec:
    name: str
    value: str
    when: str | None


@dataclass(frozen=True, slots=True)
class DerivedSpec:
    field: str
    value: str
    when: str | None


@dataclass(frozen=True, slots=True)
class RuleSpec:
    when: str
    status: str
    stop: bool
    discard: bool


@dataclass(frozen=True, slots=True)
class NextSpec:
    field: str
    mapping: dict[int, str]
    unmatched_status: str | None


@dataclass(frozen=True, slots=True)
class ProtocolSchema:
    name: str
    endian: str
    container: tuple[str, ...]
    min_size: int
    fields: tuple[FieldSpec, ...]
    computed: tuple[ComputedSpec, ...]
    derived: tuple[DerivedSpec, ...]
    rules: tuple[RuleSpec, ...]
    layer_end: str | None
    defaults: dict[str, Any]
    next: NextSpec | None

    def validate(self, protocol_names: Collection[str]) -> None:
        """检查字段、位域、派生与表达式定义的一致性."""
        SchemaValidator(self, protocol_names).validate()


class SchemaValidator:
    """按字段、位域、派生、跳转与表达式逐项检查协议定义."""

    def __init__(
        self,
        schema: ProtocolSchema,
        protocol_names: Collection[str],
    ) -> None:
        self._schema = schema
        self._protocol_names = protocol_names

    def validate(self) -> None:
        """执行全部一致性检查."""
        self._validate_fields()
        self._validate_computed()
        self._validate_derived()
        self._validate_next()
        self._validate_expressions()

    def _validate_fields(self) -> None:
        field_names = [spec.name for spec in self._schema.fields]
        if len(set(field_names)) != len(field_names):
            self._fail("存在重复字段名")
        for spec in self._schema.fields:
            self._validate_bitfields(spec)

    def _validate_bitfields(self, spec: FieldSpec) -> None:
        if not spec.bitfields:
            return
        names = [bitfield.name for bitfield in spec.bitfields]
        if len(set(names)) != len(names):
            self._fail(f"字段 {spec.name} 位域名重复")
        total_bits = sum(bitfield.bits for bitfield in spec.bitfields)
        if isinstance(spec.size, int) and total_bits > spec.size * 8:
            self._fail(f"字段 {spec.name} 位域超出宽度")

    def _validate_computed(self) -> None:
        names = [computed.name for computed in self._schema.computed]
        if len(set(names)) != len(names):
            self._fail("存在重复的 computed 名称")

    def _validate_derived(self) -> None:
        known_names = self._known_names()
        for derived in self._schema.derived:
            if derived.field not in known_names:
                self._fail(f"derived 引用未定义字段 {derived.field}")

    def _known_names(self) -> set[str]:
        names = {spec.name for spec in self._schema.fields}
        for spec in self._schema.fields:
            names.update(bitfield.name for bitfield in spec.bitfields)
        names.update(computed.name for computed in self._schema.computed)
        return names

    def _validate_next(self) -> None:
        next_spec = self._schema.next
        if next_spec is None:
            return
        if next_spec.field not in self._known_names():
            self._fail(f"next 引用未定义字段 {next_spec.field}")
        for target in next_spec.mapping.values():
            if target not in self._protocol_names:
                self._fail(f"next 指向未登记协议 {target}")

    def _validate_expressions(self) -> None:
        for context, expression in self._iter_expressions():
            self._check_expression(context, expression)

    def _iter_expressions(self) -> Iterator[tuple[str, str]]:
        schema = self._schema
        for spec in schema.fields:
            if isinstance(spec.size, str):
                yield f"字段 {spec.name} 的 size", spec.size
            if spec.when is not None:
                yield f"字段 {spec.name} 的 when", spec.when

        for computed in schema.computed:
            yield f"computed {computed.name} 的 value", computed.value
            if computed.when is not None:
                yield f"computed {computed.name} 的 when", computed.when

        for derived in schema.derived:
            yield f"derived {derived.field} 的 value", derived.value
            if derived.when is not None:
                yield f"derived {derived.field} 的 when", derived.when

        for index, rule in enumerate(schema.rules, start=1):
            yield f"第 {index} 条 rule 的 when", rule.when
        if schema.layer_end is not None:
            yield "layer_end", schema.layer_end

    def _check_expression(
        self,
        context: str,
        expression: str,
    ) -> None:
        with raise_as(
            SyntaxError,
            SchemaError(
                f"协议 {self._schema.name} 的{context}表达式语法非法: "
                f"{expression}"
            ),
        ):
            ast.parse(expression, mode="eval")

    def _fail(self, message: str) -> None:
        raise SchemaError(f"协议 {self._schema.name} {message}")


@dataclass(frozen=True, slots=True)
class LayerResult:
    values: dict | None
    status: str
    next_protocol: str | None = None
    next_start: int = 0
    layer_end: int = 0
    unmatched_status: str | None = None
    field_spans: dict[str, tuple[int, int]] = field(default_factory=dict)
