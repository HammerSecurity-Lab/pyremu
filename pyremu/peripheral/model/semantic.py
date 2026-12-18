# SPDX-LICENSE-IDENTIFIER: MIT
"""外设语义模型与结构一致性检查.

语义模型由九种原语组成; 检查覆盖名称唯一性、地址区间与位域重叠、字段引用、
状态取值与事件中断线编号, 对应 FlexEmu 对模型结果执行的自相矛盾检查.
"""

from __future__ import annotations

from dataclasses import asdict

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
from pyremu.utils.file_ops import (
    ACCESS_MODES,
    ACCESS_READ_ONLY,
    ACCESS_WRITE_ONLY,
)


class ModelValidationError(ValueError):
    """外设模型违反结构约束."""


class PeripheralModel:
    """一种外设的两层模型.

    子类给出各类原语的取值列表; ``name`` 与 ``description`` 以及各原语的
    ``description`` 描述语义层.
    """

    name = ""
    description = ""

    def registers(self) -> tuple[Register, ...]:
        """返回模型定义的寄存器."""
        return ()

    def fields(self) -> tuple[RegisterField, ...]:
        """返回模型定义的寄存器位域."""
        return ()

    def field_maps(self) -> tuple[RegisterFieldMap, ...]:
        """返回模型定义的字段取值映射."""
        return ()

    def switches(self) -> tuple[Switch, ...]:
        """返回模型定义的开关."""
        return ()

    def updates(self) -> tuple[Update, ...]:
        """返回模型定义的更新规则."""
        return ()

    def events(self) -> tuple[Event, ...]:
        """返回模型定义的事件."""
        return ()

    def memory_fields(self) -> tuple[MemoryField, ...]:
        """返回模型定义的内存字段."""
        return ()

    def memory_field_states(self) -> tuple[MemoryFieldState, ...]:
        """返回模型定义的内存字段状态."""
        return ()

    def validate(self) -> None:
        """检查模型结构; 不合法时抛出 ModelValidationError."""
        ModelValidator(self).validate()

    def register_at(
        self,
        offset: int,
    ) -> Register | None:
        for register in self.registers():
            if register.offset == offset:
                return register
        return None

    def register_named(
        self,
        name: str,
    ) -> Register | None:
        for register in self.registers():
            if register.name == name:
                return register
        return None

    def field_named(
        self,
        name: str,
    ) -> RegisterField | None:
        for field in self.fields():
            if field.name == name:
                return field
        return None

    def field_map_for(
        self,
        field: str,
    ) -> RegisterFieldMap | None:
        for field_map in self.field_maps():
            if field_map.field == field:
                return field_map
        return None

    def event_named(
        self,
        name: str,
    ) -> Event | None:
        for event in self.events():
            if event.name == name:
                return event
        return None

    def to_dict(self) -> dict[str, object]:
        """导出可序列化的模型描述."""
        return {
            "name": self.name,
            "description": self.description,
            "registers": [asdict(item) for item in self.registers()],
            "fields": [asdict(item) for item in self.fields()],
            "field_maps": [asdict(item) for item in self.field_maps()],
            "switches": [asdict(item) for item in self.switches()],
            "updates": [asdict(item) for item in self.updates()],
            "events": [asdict(item) for item in self.events()],
            "memory_fields": [asdict(item) for item in self.memory_fields()],
            "memory_field_states": [
                asdict(item) for item in self.memory_field_states()
            ],
        }


class ModelValidator:
    """对模型原语执行结构一致性检查并汇总全部错误."""

    def __init__(
        self,
        model: PeripheralModel,
    ) -> None:
        self._model = model
        self._errors: list[str] = []
        self._registers: dict[str, Register] = {}
        self._fields: dict[str, RegisterField] = {}
        self._memory_fields: dict[str, MemoryField] = {}

    def validate(self) -> None:
        """检查模型; 存在错误时抛出 ModelValidationError."""
        if not self._model.name:
            self._errors.append("模型缺少名称")
        self._validate_registers(self._model.registers())
        self._validate_fields(self._model.fields())
        self._validate_field_maps(self._model.field_maps())
        self._validate_switches(self._model.switches())
        self._validate_updates(self._model.updates())
        self._validate_events(self._model.events())
        self._validate_memory_fields(
            self._model.memory_fields(),
            self._model.memory_field_states(),
        )
        if self._errors:
            raise ModelValidationError("; ".join(self._errors))

    def _collect_unique(
        self,
        items: tuple[
            Register | RegisterField | Switch | Update | Event | MemoryField,
            ...,
        ],
        kind: str,
    ) -> None:
        seen: set[str] = set()
        for item in items:
            name = str(item.name)
            if not name:
                self._errors.append(f"{kind}缺少名称")
            elif name in seen:
                self._errors.append(f"{kind}名称重复: {name}")
            seen.add(name)

    def _check_access(
        self,
        access: str,
        label: str,
    ) -> None:
        if access not in ACCESS_MODES:
            self._errors.append(f"{label}的访问权限非法: {access}")

    def _validate_registers(
        self,
        registers: tuple[Register, ...],
    ) -> None:
        self._collect_unique(tuple(registers), "寄存器")
        for register in registers:
            self._validate_register(register)
        ordered = sorted(registers, key=lambda item: item.offset)
        for previous, current in zip(ordered, ordered[1:]):
            self._check_register_overlap(previous, current)

    def _validate_register(self, register: Register) -> None:
        self._registers.setdefault(register.name, register)
        if register.offset < 0:
            self._errors.append(f"寄存器 {register.name} 的偏移为负")
        if register.width <= 0:
            self._errors.append(f"寄存器 {register.name} 的宽度非正")
        if register.reset < 0 or register.reset >= 1 << register.bit_width:
            self._errors.append(f"寄存器 {register.name} 的复位值超出宽度")
        self._check_write_mask(register)
        self._check_access(register.access, f"寄存器 {register.name}")

    def _check_write_mask(self, register: Register) -> None:
        mask = register.write_mask
        if mask is None:
            return
        if mask < 0:
            self._errors.append(f"寄存器 {register.name} 的写掩码为负")
            return
        if mask >= 1 << register.bit_width:
            self._errors.append(f"寄存器 {register.name} 的写掩码超出宽度")

    def _check_register_overlap(
        self,
        previous: Register,
        current: Register,
    ) -> None:
        if current.offset < previous.offset + previous.width:
            self._errors.append(
                f"寄存器 {previous.name} 与 {current.name} 地址区间重叠"
            )

    def _check_field_access(
        self,
        field: RegisterField,
        register: Register | None,
    ) -> None:
        self._check_access(field.access, f"字段 {field.name}")
        if register is None:
            return
        is_field_readable = field.access != ACCESS_WRITE_ONLY
        is_register_readable = register.access != ACCESS_WRITE_ONLY
        if is_field_readable and not is_register_readable:
            self._errors.append(f"字段 {field.name} 可读但所属寄存器只写")
        is_field_writable = field.access != ACCESS_READ_ONLY
        is_register_writable = register.access != ACCESS_READ_ONLY
        if is_field_writable and not is_register_writable:
            self._errors.append(f"字段 {field.name} 可写但所属寄存器只读")

    def _check_field_spans(
        self,
        fields: tuple[RegisterField, ...],
    ) -> None:
        for register in self._registers.values():
            owned = sorted(
                (field for field in fields if field.register == register.name),
                key=lambda item: item.bit_offset,
            )
            self._check_owned_fields(register, owned)

    def _check_owned_fields(
        self,
        register: Register,
        fields: list[RegisterField],
    ) -> None:
        previous_end = 0
        previous_name = ""
        for field in fields:
            self._check_field_pair(
                register,
                field,
                previous_name,
                previous_end,
            )
            previous_end = field.bit_offset + field.width
            previous_name = field.name

    def _check_field_pair(
        self,
        register: Register,
        field: RegisterField,
        previous_name: str,
        previous_end: int,
    ) -> None:
        if field.bit_offset < previous_end:
            self._errors.append(
                f"{register.name}: {previous_name} 与 {field.name} 重叠"
            )

    def _validate_fields(
        self,
        fields: tuple[RegisterField, ...],
    ) -> None:
        self._collect_unique(tuple(fields), "字段")
        for field in fields:
            self._validate_field(field)
        self._check_field_spans(fields)

    def _validate_field(self, field: RegisterField) -> None:
        self._fields.setdefault(field.name, field)
        register = self._registers.get(field.register)
        if register is None:
            self._errors.append(
                f"字段 {field.name} 引用未定义寄存器 {field.register}"
            )
        if field.width <= 0:
            self._errors.append(f"字段 {field.name} 的宽度非正")
        if field.bit_offset < 0:
            self._errors.append(f"字段 {field.name} 的起始位为负")
        if register is not None and self._exceeds_register(field, register):
            self._errors.append(
                f"字段 {field.name} 超出寄存器 {register.name} 宽度"
            )
        self._check_field_access(field, register)

    @staticmethod
    def _exceeds_register(
        field: RegisterField,
        register: Register,
    ) -> bool:
        if field.bit_offset < 0 or field.width <= 0:
            return False
        return field.bit_offset + field.width > register.bit_width

    def _validate_field_maps(
        self,
        field_maps: tuple[RegisterFieldMap, ...],
    ) -> None:
        seen_fields: set[str] = set()
        for field_map in field_maps:
            self._validate_field_map(field_map, seen_fields)

    def _validate_field_map(
        self,
        field_map: RegisterFieldMap,
        seen_fields: set[str],
    ) -> None:
        field = self._fields.get(field_map.field)
        if field is None:
            self._errors.append(f"字段映射引用未定义字段 {field_map.field}")
        if field_map.field in seen_fields:
            self._errors.append(f"字段 {field_map.field} 存在多个映射")
        seen_fields.add(field_map.field)
        if not field_map.mapping:
            self._errors.append(f"字段 {field_map.field} 的映射为空")
        raw_values: set[int] = set()
        for raw, mapped in field_map.mapping:
            self._validate_map_entry(field_map, field, raw, mapped, raw_values)

    def _validate_map_entry(
        self,
        field_map: RegisterFieldMap,
        field: RegisterField | None,
        raw: int,
        mapped: int,
        raw_values: set[int],
    ) -> None:
        if raw in raw_values:
            self._errors.append(f"{field_map.field} 的映射键重复: {raw}")
        raw_values.add(raw)
        if raw < 0 or mapped < 0:
            self._errors.append(f"{field_map.field} 的映射取值非负")
        if field is not None and raw >= 1 << field.width:
            self._errors.append(f"映射键 {raw} 超出字段 {field.name} 位宽")

    def _check_state(
        self,
        state: RegisterFieldState,
        label: str,
    ) -> None:
        field = self._fields.get(state.field)
        if field is None:
            self._errors.append(f"{label}引用未定义字段 {state.field}")
        elif state.value < 0 or state.value >= 1 << field.width:
            self._errors.append(
                f"{label}的取值 {state.value} 超出字段 {field.name} 的位宽"
            )

    def _validate_switches(
        self,
        switches: tuple[Switch, ...],
    ) -> None:
        self._collect_unique(tuple(switches), "开关")
        for switch in switches:
            self._check_state(switch.enable, f"开关 {switch.name} 的使能状态")
            self._check_state(switch.disable, f"开关 {switch.name} 的关闭状态")
            self._check_state(switch.status, f"开关 {switch.name} 的状态")

    def _validate_updates(
        self,
        updates: tuple[Update, ...],
    ) -> None:
        self._collect_unique(tuple(updates), "更新规则")
        for update in updates:
            self._validate_update(update)

    def _validate_update(self, update: Update) -> None:
        if not update.condition:
            self._errors.append(f"更新规则 {update.name} 的条件为空")
        if not update.action:
            self._errors.append(f"更新规则 {update.name} 的动作为空")
        for state in update.condition:
            self._check_state(state, f"更新规则 {update.name} 的条件")
        for state in update.action:
            self._check_state(state, f"更新规则 {update.name} 的动作")
            field = self._fields.get(state.field)
            if field is not None and field.access == ACCESS_READ_ONLY:
                self._errors.append(f"{update.name} 写入只读字段 {state.field}")

    def _validate_events(
        self,
        events: tuple[Event, ...],
    ) -> None:
        self._collect_unique(tuple(events), "事件")
        for event in events:
            self._check_state(event.happen, f"事件 {event.name} 的发生状态")
            self._check_state(event.active, f"事件 {event.name} 的有效状态")
            self._check_state(event.enable, f"事件 {event.name} 的使能状态")
            self._check_state(event.disable, f"事件 {event.name} 的关闭状态")
            self._check_state(event.clear, f"事件 {event.name} 的清除状态")
            if event.irq_line < 0:
                self._errors.append(f"事件 {event.name} 的中断线编号为负")

    def _validate_memory_fields(
        self,
        memory_fields: tuple[MemoryField, ...],
        memory_states: tuple[MemoryFieldState, ...],
    ) -> None:
        self._collect_unique(tuple(memory_fields), "内存字段")
        for memory_field in memory_fields:
            self._validate_memory_field(memory_field)
        ordered = sorted(memory_fields, key=lambda item: item.offset)
        for previous, current in zip(ordered, ordered[1:]):
            self._check_memory_overlap(previous, current)
        for state in memory_states:
            self._validate_memory_state(state)

    def _validate_memory_field(self, memory_field: MemoryField) -> None:
        self._memory_fields.setdefault(memory_field.name, memory_field)
        if memory_field.offset < 0:
            self._errors.append(f"内存字段 {memory_field.name} 的偏移为负")
        if memory_field.width <= 0:
            self._errors.append(f"内存字段 {memory_field.name} 的宽度非正")

    def _check_memory_overlap(
        self,
        previous: MemoryField,
        current: MemoryField,
    ) -> None:
        if current.offset < previous.offset + previous.width:
            self._errors.append(
                f"内存字段 {previous.name} 与 {current.name} 地址区间重叠"
            )

    def _validate_memory_state(self, state: MemoryFieldState) -> None:
        field = self._memory_fields.get(state.field)
        if field is None:
            self._errors.append(f"内存字段状态引用未定义字段 {state.field}")
            return
        if state.value < 0 or state.value >= 1 << (field.width * 8):
            self._errors.append(
                f"内存字段 {field.name} 状态值 {state.value} 超出宽度"
            )
