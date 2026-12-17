# SPDX-LICENSE-IDENTIFIER: MIT
"""从 YAML 或 JSON 描述加载外设模型.

描述中的寄存器、位域、字段映射、开关、更新与事件对应手册给出的必要信息;
解析后执行结构一致性检查, 可直接交给通用设备运行时实例化.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from pyremu.peripheral.model.primitives import (
    Event,
    MemoryField,
    MemoryFieldState,
    Register,
    RegisterField,
    RegisterFieldMap,
    RegisterFieldState,
    Switch,
    Update,
)
from pyremu.peripheral.model.semantic import PeripheralModel
from pyremu.utils.wrapper import raise_as


class LoadedPeripheralModel(PeripheralModel):
    """由描述文件解析得到的只读模型."""

    def __init__(
        self,
        name: str,
        description: str,
        parts: Mapping[str, tuple],
    ) -> None:
        self.name = name
        self.description = description
        self._parts = parts

    def registers(self) -> tuple[Register, ...]:
        return self._parts.get("registers", ())

    def fields(self) -> tuple[RegisterField, ...]:
        return self._parts.get("fields", ())

    def field_maps(self) -> tuple[RegisterFieldMap, ...]:
        return self._parts.get("field_maps", ())

    def switches(self) -> tuple[Switch, ...]:
        return self._parts.get("switches", ())

    def updates(self) -> tuple[Update, ...]:
        return self._parts.get("updates", ())

    def events(self) -> tuple[Event, ...]:
        return self._parts.get("events", ())

    def memory_fields(self) -> tuple[MemoryField, ...]:
        return self._parts.get("memory_fields", ())

    def memory_field_states(self) -> tuple[MemoryFieldState, ...]:
        return self._parts.get("memory_field_states", ())


class PeripheralModelLoader:
    """把手册整理出的寄存器描述解析为外设模型."""

    def __init__(self, base_dir: Path | None = None) -> None:
        self._base_dir = base_dir

    def load(self, path: Path | str) -> PeripheralModel:
        """读取 YAML 或 JSON 描述并构造校验通过的模型."""
        target = Path(path)
        if not target.is_absolute() and self._base_dir is not None:
            target = self._base_dir / target
        error = ValueError(f"外设模型读取失败: {target}")
        with raise_as((OSError, yaml.YAMLError), error):
            text = target.read_text(encoding="utf-8")
            raw = yaml.safe_load(text)
        return self.from_dict(raw)

    def from_dict(self, raw: Any) -> PeripheralModel:
        """按映射构造并校验模型."""
        if not isinstance(raw, dict):
            raise ValueError("外设模型描述必须是映射")
        name = self._required_str(raw, "name")
        parts = {
            "registers": self._parse_registers(raw.get("registers")),
            "fields": self._parse_fields(raw.get("fields")),
            "field_maps": self._parse_field_maps(raw.get("field_maps")),
            "switches": self._parse_switches(raw.get("switches")),
            "updates": self._parse_updates(raw.get("updates")),
            "events": self._parse_events(raw.get("events")),
            "memory_fields": self._parse_memory_fields(
                raw.get("memory_fields")
            ),
            "memory_field_states": self._parse_memory_states(
                raw.get("memory_field_states")
            ),
        }
        description = str(raw.get("description", ""))
        model = LoadedPeripheralModel(name, description, parts)
        model.validate()
        return model

    def _parse_registers(self, raw: Any) -> tuple[Register, ...]:
        items = self._list(raw, "registers")
        return tuple(self._parse_register(item) for item in items)

    def _parse_register(self, item: Any) -> Register:
        mapping = self._mapping(item, "寄存器")
        write_mask = mapping.get("write_mask")
        return Register(
            name=self._required_str(mapping, "name"),
            offset=self._required_int(mapping, "offset"),
            width=int(mapping.get("width", 4)),
            access=str(mapping.get("access", "rw")),
            write_mask=(
                None
                if write_mask is None
                else self._as_int(write_mask, "write_mask")
            ),
            reset=int(mapping.get("reset", 0)),
            description=str(mapping.get("description", "")),
        )

    def _parse_fields(self, raw: Any) -> tuple[RegisterField, ...]:
        items = self._list(raw, "fields")
        return tuple(self._parse_field(item) for item in items)

    def _parse_field(self, item: Any) -> RegisterField:
        mapping = self._mapping(item, "字段")
        return RegisterField(
            name=self._required_str(mapping, "name"),
            register=self._required_str(mapping, "register"),
            bit_offset=self._required_int(mapping, "bit_offset"),
            width=self._required_int(mapping, "width"),
            access=str(mapping.get("access", "rw")),
            description=str(mapping.get("description", "")),
        )

    def _parse_field_maps(self, raw: Any) -> tuple[RegisterFieldMap, ...]:
        items = self._list(raw, "field_maps")
        return tuple(self._parse_field_map(item) for item in items)

    def _parse_field_map(self, item: Any) -> RegisterFieldMap:
        mapping = self._mapping(item, "字段映射")
        return RegisterFieldMap(
            field=self._required_str(mapping, "field"),
            mapping=self._parse_pair_map(mapping.get("map")),
            description=str(mapping.get("description", "")),
        )

    def _parse_pair_map(self, raw: Any) -> tuple[tuple[int, int], ...]:
        if not isinstance(raw, dict):
            raise ValueError("字段映射的 map 必须是映射")
        pairs: list[tuple[int, int]] = []
        for key, value in raw.items():
            source = self._as_int(key, "map")
            pairs.append((source, self._as_int(value, "map")))
        return tuple(pairs)

    def _parse_switches(self, raw: Any) -> tuple[Switch, ...]:
        items = self._list(raw, "switches")
        return tuple(self._parse_switch(item) for item in items)

    def _parse_switch(self, item: Any) -> Switch:
        mapping = self._mapping(item, "开关")
        name = self._required_str(mapping, "name")
        return Switch(
            name=name,
            enable=self._parse_state(mapping.get("enable"), name),
            disable=self._parse_state(mapping.get("disable"), name),
            status=self._parse_state(mapping.get("status"), name),
            description=str(mapping.get("description", "")),
        )

    def _parse_updates(self, raw: Any) -> tuple[Update, ...]:
        items = self._list(raw, "updates")
        return tuple(self._parse_update(item) for item in items)

    def _parse_update(self, item: Any) -> Update:
        mapping = self._mapping(item, "更新规则")
        name = self._required_str(mapping, "name")
        return Update(
            name=name,
            condition=self._parse_states(mapping.get("condition"), name),
            action=self._parse_states(mapping.get("action"), name),
            description=str(mapping.get("description", "")),
        )

    def _parse_events(self, raw: Any) -> tuple[Event, ...]:
        items = self._list(raw, "events")
        return tuple(self._parse_event(item) for item in items)

    def _parse_event(self, item: Any) -> Event:
        mapping = self._mapping(item, "事件")
        name = self._required_str(mapping, "name")
        return Event(
            name=name,
            happen=self._parse_state(mapping.get("happen"), name),
            active=self._parse_state(mapping.get("active"), name),
            enable=self._parse_state(mapping.get("enable"), name),
            disable=self._parse_state(mapping.get("disable"), name),
            clear=self._parse_state(mapping.get("clear"), name),
            irq_line=self._required_int(mapping, "irq_line"),
            description=str(mapping.get("description", "")),
        )

    def _parse_memory_fields(self, raw: Any) -> tuple[MemoryField, ...]:
        items = self._list(raw, "memory_fields")
        return tuple(self._parse_memory_field(item) for item in items)

    def _parse_memory_field(self, item: Any) -> MemoryField:
        mapping = self._mapping(item, "内存字段")
        return MemoryField(
            name=self._required_str(mapping, "name"),
            offset=self._required_int(mapping, "offset"),
            width=self._required_int(mapping, "width"),
            description=str(mapping.get("description", "")),
        )

    def _parse_memory_states(
        self,
        raw: Any,
    ) -> tuple[MemoryFieldState, ...]:
        items = self._list(raw, "memory_field_states")
        return tuple(self._parse_memory_state(item) for item in items)

    def _parse_memory_state(self, item: Any) -> MemoryFieldState:
        mapping = self._mapping(item, "内存字段状态")
        return MemoryFieldState(
            field=self._required_str(mapping, "field"),
            value=self._required_int(mapping, "value"),
        )

    def _parse_states(
        self,
        raw: Any,
        owner: str,
    ) -> tuple[RegisterFieldState, ...]:
        if not isinstance(raw, list):
            raise ValueError(f"{owner} 的状态列表必须是列表")
        return tuple(self._parse_state(item, owner) for item in raw)

    def _parse_state(
        self,
        raw: Any,
        owner: str,
    ) -> RegisterFieldState:
        if not isinstance(raw, dict):
            raise ValueError(f"{owner} 缺少字段状态")
        field = self._required_str(raw, "field")
        return RegisterFieldState(field, self._required_int(raw, "value"))

    @staticmethod
    def _list(raw: Any, label: str) -> list:
        if raw is None:
            return []
        if not isinstance(raw, list):
            raise ValueError(f"{label} 必须是列表")
        return raw

    @staticmethod
    def _mapping(raw: Any, label: str) -> dict:
        if not isinstance(raw, dict):
            raise ValueError(f"{label}描述必须是映射")
        return raw

    @staticmethod
    def _required_str(item: dict, key: str) -> str:
        value = item.get(key)
        if not isinstance(value, str) or not value:
            raise ValueError(f"缺少字符串字段 {key}")
        return value

    @staticmethod
    def _required_int(item: dict, key: str) -> int:
        if key not in item:
            raise ValueError(f"缺少整数字段 {key}")
        return PeripheralModelLoader._as_int(item[key], key)

    @staticmethod
    def _as_int(value: Any, key: str) -> int:
        if isinstance(value, bool):
            raise ValueError(f"{key} 必须是整数")
        if isinstance(value, int):
            return value
        if isinstance(value, str):
            with raise_as(ValueError, ValueError(f"{key} 必须是整数")):
                return int(value, 0)
        raise ValueError(f"{key} 必须是整数")
