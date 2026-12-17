# SPDX-LICENSE-IDENTIFIER: MIT
"""外设的两层建模: 结构原语、语义模型与寄存器运行时."""

from pyremu.peripheral.model.extract import CDefineResolver
from pyremu.peripheral.model.loader import (
    LoadedPeripheralModel,
    PeripheralModelLoader,
)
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
from pyremu.peripheral.model.runtime import ModelDevice, RegisterBank
from pyremu.peripheral.model.semantic import (
    ModelValidationError,
    ModelValidator,
    PeripheralModel,
)

__all__ = [
    "CDefineResolver",
    "LoadedPeripheralModel",
    "ModelDevice",
    "PeripheralModelLoader",
    "Event",
    "MemoryField",
    "MemoryFieldState",
    "ModelValidationError",
    "ModelValidator",
    "PeripheralModel",
    "Register",
    "RegisterBank",
    "RegisterField",
    "RegisterFieldMap",
    "RegisterFieldState",
    "Switch",
    "Update",
]
