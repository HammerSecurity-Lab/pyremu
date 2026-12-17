# SPDX-LICENSE-IDENTIFIER: MIT
"""由结构原语实例驱动寄存器行为的通用运行时.

运行时实现模板合成后端在 Python 侧的直接实例化: 寄存器读写按模型给出的偏移、
宽度与写掩码处理, 字段读写经过字段映射, 更新规则在写入后求值, 事件按字段
状态计算中断线电平, 快照与恢复覆盖模型中的全部寄存器.
"""

from __future__ import annotations

from collections.abc import Callable

from pyremu.memory.bus import Device
from pyremu.peripheral.model.primitives import (
    Event,
    Register,
    RegisterField,
    RegisterFieldMap,
    RegisterFieldState,
    Switch,
)
from pyremu.peripheral.model.semantic import PeripheralModel
from pyremu.utils.file_ops import ACCESS_READ_ONLY, ACCESS_WRITE_ONLY


class RegisterBank:
    """按外设模型保存寄存器并执行读写语义."""

    def __init__(
        self,
        model: PeripheralModel,
    ) -> None:
        model.validate()
        self.model = model
        registers = model.registers()
        self._register_order = registers
        self._registers = {item.name: item for item in registers}
        self._by_offset = {item.offset: item for item in registers}
        self._fields: dict[str, RegisterField] = {
            item.name: item for item in model.fields()
        }
        self._field_maps: dict[str, RegisterFieldMap] = {
            item.field: item for item in model.field_maps()
        }
        self._switches: dict[str, Switch] = {
            item.name: item for item in model.switches()
        }
        self._events: dict[str, Event] = {
            item.name: item for item in model.events()
        }
        self._updates = model.updates()
        self._values: dict[str, int] = {
            item.name: item.reset & item.value_mask for item in registers
        }
        self._read_hooks: dict[str, Callable[[], int]] = {}
        self._write_hooks: dict[str, Callable[[int, int], int | None]] = {}

    def register_named(
        self,
        name: str,
    ) -> Register:
        """按名称返回寄存器定义."""
        return self._registers[name]

    def field_named(
        self,
        name: str,
    ) -> RegisterField:
        """按名称返回字段定义."""
        return self._fields[name]

    def switch_named(
        self,
        name: str,
    ) -> Switch:
        """按名称返回开关定义."""
        return self._switches[name]

    def event_named(
        self,
        name: str,
    ) -> Event:
        """按名称返回事件定义."""
        return self._events[name]

    def stored_value(
        self,
        register: str,
    ) -> int:
        """返回寄存器当前保存的原始取值."""
        return self._values[register]

    def store_value(
        self,
        register: str,
        value: int,
    ) -> None:
        """直接写入寄存器保存值, 不经过hook与更新规则."""
        definition = self._registers[register]
        self._values[register] = int(value) & definition.value_mask

    def read_value(
        self,
        register: str,
    ) -> int:
        """返回寄存器当前读出口径的取值, 含读取钩子与只读处理."""
        definition = self._registers[register]
        hook = self._read_hooks.get(register)
        if hook is not None:
            return hook()
        if definition.access == ACCESS_WRITE_ONLY:
            return 0
        return self._values[register]

    def set_read_hook(
        self,
        register: str,
        hook: Callable[[], int] | None,
    ) -> None:
        """为寄存器设置动态读取入口; 取 None 时移除."""
        if register not in self._registers:
            raise KeyError(f"未定义寄存器: {register}")
        if hook is None:
            self._read_hooks.pop(register, None)
            return
        self._read_hooks[register] = hook

    def set_write_hook(
        self,
        register: str,
        hook: Callable[[int, int], int | None] | None,
    ) -> None:
        """为寄存器设置写入入口.

        钩子接收写入的原始取值与写入前的保存值; 返回 None 表示不保存,
        返回整数表示写入后保存的取值. 取 None 时移除.
        """
        if register not in self._registers:
            raise KeyError(f"未定义寄存器: {register}")
        if hook is None:
            self._write_hooks.pop(register, None)
            return
        self._write_hooks[register] = hook

    def read(
        self,
        offset: int,
        size: int,
    ) -> bytes:
        """读取寄存器偏移处的寄存器; 未定义偏移返回零字节."""
        if size <= 0:
            return b""
        register = self._by_offset.get(offset)
        if register is None:
            return b"\x00" * size
        value = self.read_value(register.name)
        mask = (1 << (size * 8)) - 1
        return (value & mask).to_bytes(size, "little", signed=False)

    def write(
        self,
        offset: int,
        data: bytes,
    ) -> None:
        """写入寄存器; 未定义偏移与只读寄存器忽略写入."""
        if not data:
            return
        register = self._by_offset.get(offset)
        if register is None or register.access == ACCESS_READ_ONLY:
            return
        raw_value = int.from_bytes(data, "little", signed=False)
        previous = self._values[register.name]
        hook = self._write_hooks.get(register.name)
        if hook is not None:
            stored = hook(raw_value, previous)
            if stored is None:
                return
            self._values[register.name] = stored & register.value_mask
            self._apply_updates()
            return
        self._values[register.name] = raw_value & register.value_mask
        self._apply_updates()

    def field_value(
        self,
        field: str,
    ) -> int:
        """返回字段的映射后取值."""
        definition = self._fields[field]
        raw = self._values[definition.register]
        bit_mask = (1 << definition.width) - 1
        value = (raw >> definition.bit_offset) & bit_mask
        field_map = self._field_maps.get(field)
        return field_map.decode(value) if field_map is not None else value

    def field_values(self) -> dict[str, int]:
        """返回全部字段的映射后取值."""
        return {name: self.field_value(name) for name in self._fields}

    def set_field(
        self,
        field: str,
        value: int,
    ) -> None:
        """写入字段的映射后取值并求值更新规则."""
        self._set_field_raw(field, value)
        self._apply_updates()

    def _set_field_raw(
        self,
        field: str,
        value: int,
    ) -> None:
        definition = self._fields[field]
        field_map = self._field_maps.get(field)
        encoded = field_map.encode(value) if field_map is not None else value
        if encoded < 0 or encoded >= 1 << definition.width:
            raise ValueError(
                f"字段 {field} 的取值 {value} 超出位宽 {definition.width}"
            )
        register = self._registers[definition.register]
        raw = self._values[register.name]
        field_mask = ((1 << definition.width) - 1) << definition.bit_offset
        raw = (raw & ~field_mask) | (encoded << definition.bit_offset)
        self._values[register.name] = raw & register.value_mask

    def _state_matches(
        self,
        state: RegisterFieldState,
    ) -> bool:
        return self.field_value(state.field) == state.value

    def _apply_updates(self) -> None:
        if not self._updates:
            return
        max_rounds = max(4, len(self._updates) * 4)
        for _ in range(max_rounds):
            before = dict(self._values)
            for update in self._updates:
                self._apply_update(update)
            if self._values == before:
                return

    def _apply_update(self, update) -> None:
        is_matched = all(
            self._state_matches(state) for state in update.condition
        )
        if not is_matched:
            return
        for action in update.action:
            self._set_field_raw(action.field, action.value)

    def switch_enabled(
        self,
        name: str,
    ) -> bool:
        """按字段当前取值判断开关是否打开."""
        switch = self._switches[name]
        values = self.field_values()
        return switch.is_enabled(values)

    def event_asserted(
        self,
        name: str,
    ) -> bool:
        """按字段当前取值判断事件是否置位."""
        event = self._events[name]
        values = self.field_values()
        return event.is_asserted(values)

    def irq_level(
        self,
        line: int,
    ) -> bool:
        """判断指定中断线上是否存在置位的事件."""
        values = self.field_values()
        return any(
            event.irq_line == line and event.is_asserted(values)
            for event in self._events.values()
        )

    def snapshot_state(self) -> dict:
        """导出全部寄存器的保存值."""
        return {
            "registers": {
                item.name: int(self._values[item.name])
                for item in self._register_order
            }
        }

    def restore_state(
        self,
        state: dict,
    ) -> None:
        """恢复全部寄存器的保存值."""
        registers = state.get("registers")
        if not isinstance(registers, dict):
            raise ValueError("寄存器快照缺少 registers 映射")
        if set(registers) != set(self._registers):
            raise ValueError("寄存器名称与模型不一致")
        for name, definition in self._registers.items():
            value = int(registers[name])
            if value < 0:
                raise ValueError(f"寄存器 {name} 的取值非负")
            self._values[name] = value & definition.value_mask


class ModelDevice(Device):
    """直接由语义模型提供 MMIO 寄存器行为的通用设备."""

    def __init__(
        self,
        model: PeripheralModel,
        base: int,
        size: int = 0x1000,
        irq_sink: Callable[[int, bool], None] | None = None,
    ) -> None:
        self.base_addr = base
        self.size = size
        self._bank = RegisterBank(model)
        self._irq_sink = irq_sink
        self._irq_levels: dict[int, bool] = {}
        lines = {event.irq_line for event in model.events()}
        self._irq_lines = tuple(sorted(lines))

    @property
    def bank(self) -> RegisterBank:
        return self._bank

    def set_read_hook(
        self,
        register: str,
        hook: Callable[[], int] | None,
    ) -> None:
        self._bank.set_read_hook(register, hook)

    def set_write_hook(
        self,
        register: str,
        hook: Callable[[int, int], int | None] | None,
    ) -> None:
        self._bank.set_write_hook(register, hook)

    def read(self, offset: int, size: int) -> bytes:
        data = self._bank.read(offset, size)
        self._sync_irq()
        return data

    def write(self, offset: int, data: bytes) -> None:
        self._bank.write(offset, data)
        self._sync_irq()

    def snapshot_state(self) -> dict:
        return self._bank.snapshot_state()

    def restore_state(self, state: dict) -> None:
        self._bank.restore_state(state)
        self._sync_irq()

    def _sync_irq(self) -> None:
        if self._irq_sink is None:
            return
        for line in self._irq_lines:
            level = self._bank.irq_level(line)
            if self._irq_levels.get(line, False) == level:
                continue
            self._irq_levels[line] = level
            self._irq_sink(line, level)
