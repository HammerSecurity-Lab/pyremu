# SPDX-LICENSE-IDENTIFIER: MIT
"""外设模型的九种结构原语.

结构层用九种原语描述寄存器、位域、字段状态、字段映射、开关、更新、事件与
内存字段; 语义层用这些原语组合出具体外设模型.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from pyremu.basic_types import IntPair
from pyremu.utils.file_ops import ACCESS_READ_WRITE


@dataclass(frozen=True, slots=True)
class Register:
    """寄存器: 名称、偏移、字节宽度、访问权限与复位值.

    ``write_mask`` 为写入时保留的位掩码; 取 None 时取寄存器宽度的全部位.
    """

    name: str
    offset: int
    width: int = 4
    access: str = ACCESS_READ_WRITE
    write_mask: int | None = None
    reset: int = 0
    description: str = ""

    @property
    def bit_width(self) -> int:
        return self.width * 8

    @property
    def value_mask(self) -> int:
        if self.write_mask is not None:
            return self.write_mask
        return (1 << self.bit_width) - 1


@dataclass(frozen=True, slots=True)
class RegisterField:
    """寄存器位域: 所属寄存器、起始位与位宽."""

    name: str
    register: str
    bit_offset: int
    width: int
    access: str = ACCESS_READ_WRITE
    description: str = ""


@dataclass(frozen=True, slots=True)
class RegisterFieldState:
    """字段状态: 字段名与期望取值构成的相等条件."""

    field: str
    value: int

    def matches(
        self,
        values: Mapping[str, int],
    ) -> bool:
        """判断当前字段取值是否等于状态取值."""
        return values.get(self.field) == self.value


@dataclass(frozen=True, slots=True)
class RegisterFieldMap:
    """寄存器位域的取值映射: 每对元素为原始取值与映射后的取值."""

    field: str
    mapping: FieldMappings
    description: str = ""

    def decode(
        self,
        raw_value: int,
    ) -> int:
        """把字段的原始取值转换为映射后的取值."""
        for raw, mapped in self.mapping:
            if raw == raw_value:
                return mapped
        return raw_value

    def encode(
        self,
        value: int,
    ) -> int:
        """把映射后的取值转换为字段的原始取值."""
        for raw, mapped in self.mapping:
            if mapped == value:
                return raw
        return value


@dataclass(frozen=True, slots=True)
class Switch:
    """功能开关: 打开、关闭与状态对应的字段状态.

    ``enable`` 成立且 ``disable`` 不成立时功能处于打开状态; ``status`` 给出
    读取时反映功能当前状态的字段状态.
    """

    name: str
    enable: RegisterFieldState
    disable: RegisterFieldState
    status: RegisterFieldState
    description: str = ""

    def is_enabled(
        self,
        values: Mapping[str, int],
    ) -> bool:
        """判断功能当前是否打开."""
        return self.enable.matches(values) and not self.disable.matches(values)


@dataclass(frozen=True, slots=True)
class Update:
    """更新规则: 全部条件成立时把动作给出的字段状态写入字段."""

    name: str
    condition: RegisterFieldStates
    action: RegisterFieldStates
    description: str = ""


@dataclass(frozen=True, slots=True)
class Event:
    """事件: 产生、可产生、使能、关闭、清除条件与所属中断线.

    ``happen`` 成立表示事件发生, ``active`` 成立表示事件可以发生,
    ``enable`` 成立且 ``disable`` 与 ``clear`` 不成立时事件保持置位.
    """

    name: str
    happen: RegisterFieldState
    active: RegisterFieldState
    enable: RegisterFieldState
    disable: RegisterFieldState
    clear: RegisterFieldState
    irq_line: int
    description: str = ""

    def is_asserted(
        self,
        values: Mapping[str, int],
    ) -> bool:
        """判断事件当前是否置位并请求中断线."""
        if not self.active.matches(values):
            return False
        if not self.enable.matches(values):
            return False
        if self.disable.matches(values):
            return False
        if self.clear.matches(values):
            return False
        return self.happen.matches(values)


@dataclass(frozen=True, slots=True)
class MemoryField:
    """内存字段: 内存中的偏移与字节宽度."""

    name: str
    offset: int
    width: int
    description: str = ""


@dataclass(frozen=True, slots=True)
class MemoryFieldState:
    """内存字段状态: 字段名与期望取值."""

    field: str
    value: int


FieldMapping = IntPair
FieldMappings = tuple[FieldMapping, ...]
RegisterFieldStates = tuple[RegisterFieldState, ...]
Registers = tuple[Register, ...]
RegisterFields = tuple[RegisterField, ...]
RegisterFieldMaps = tuple[RegisterFieldMap, ...]
Switches = tuple[Switch, ...]
Updates = tuple[Update, ...]
Events = tuple[Event, ...]
MemoryFields = tuple[MemoryField, ...]
MemoryFieldStates = tuple[MemoryFieldState, ...]
