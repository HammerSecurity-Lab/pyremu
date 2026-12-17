#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""
GPIO 控制器.

寄存器布局 (每寄存器 4 字节宽):
  偏移    名称       读写    描述
  ──────────────────────────────────────
  0x00    INPUT_VAL  R      输入引脚值 (外部电平)
  0x04    INPUT_EN   R/W    输入使能 (1=输入模式, 需 OUTPUT_EN=0)
  0x08    OUTPUT_EN  R/W    输出使能 (1=输出模式)
  0x0C    OUTPUT_VAL R/W    输出引脚值 (OUTPUT_EN=1 时驱动外部引脚)

每个 GPIO 位独立控制方向; INPUT_EN 和 OUTPUT_EN 不应同时为 1.
输出引脚值可通过 set_pin() / get_pin() 方法在外部操作.
"""

from pyremu.memory.bus import Device
from pyremu.peripheral.consts import (
    GPIO_REG_INPUT_EN,
    GPIO_REG_INPUT_VAL,
    GPIO_REG_OUTPUT_EN,
    GPIO_REG_OUTPUT_VAL,
)
from pyremu.peripheral.model.primitives import Register, RegisterField
from pyremu.peripheral.model.runtime import RegisterBank
from pyremu.peripheral.model.semantic import PeripheralModel
from pyremu.utils.file_ops import ACCESS_READ_ONLY, ACCESS_READ_WRITE


class GPIO(Device):
    """通用 I/O 控制器."""

    def __init__(
        self,
        base: int = 0x1000_3000,
        size: int = 0x1000,
        pin_count: int = 32,
    ) -> None:
        self.base_addr = base
        self.size = size
        self._pin_count = pin_count
        self._pin_mask = (1 << pin_count) - 1
        self._bank = RegisterBank(GPIOModel(pin_count))
        self._bank.set_read_hook("input_val", self._read_input_val)
        self._input_val: int = 0  # 外部驱动值

    # ---- 公开方法 (模拟外部引脚) ----

    def set_pin(self, pin: int, high: bool) -> None:
        """设置外部引脚电平 (模拟外部设备驱动)."""
        if not (0 <= pin < self._pin_count):
            return
        if high:
            self._input_val |= 1 << pin
        else:
            self._input_val &= ~(1 << pin)

    def get_pin_output(self, pin: int) -> bool:
        """读取指定引脚的输出值."""
        return bool(self._bank.stored_value("output_val") & (1 << pin))

    def set_port(self, val: int) -> None:
        """批量设置外部输入引脚值."""
        self._input_val = val & self._pin_mask

    @property
    def input_val(self) -> int:
        return self._input_val

    @property
    def output_val(self) -> int:
        return self._bank.stored_value("output_val")

    @property
    def pin_count(self) -> int:
        return self._pin_count

    # ---- Device 接口 ----

    def read(
        self,
        offset: int,
        size: int,
    ) -> bytes:
        return self._bank.read(offset, size)

    def write(
        self,
        offset: int,
        data: bytes,
    ) -> None:
        self._bank.write(offset, data)

    def snapshot_state(self) -> dict:
        """导出寄存器与外部输入电平."""
        state = self._bank.snapshot_state()
        state["input_val"] = int(self._input_val)
        return state

    def restore_state(self, state: dict) -> None:
        """恢复寄存器与外部输入电平."""
        self._bank.restore_state({"registers": state.get("registers")})
        self._input_val = int(state.get("input_val", 0)) & self._pin_mask

    def _read_input_val(self) -> int:
        input_en = self._bank.stored_value("input_en")
        output_en = self._bank.stored_value("output_en")
        output_val = self._bank.stored_value("output_val")
        return ((self._input_val & input_en) | (output_val & output_en)) & (
            self._pin_mask
        )


class GPIOModel(PeripheralModel):
    """通用输入输出控制器的模型."""

    name = "gpio"
    description = "通用输入输出控制器"

    def __init__(
        self,
        pin_count: int = 32,
    ) -> None:
        self.pin_count = pin_count

    def registers(self) -> tuple[Register, ...]:
        pin_mask = (1 << self.pin_count) - 1
        return (
            Register(
                name="input_val",
                offset=GPIO_REG_INPUT_VAL,
                access=ACCESS_READ_ONLY,
                description="输入引脚电平, 由输入与输出方向合成",
            ),
            Register(
                name="input_en",
                offset=GPIO_REG_INPUT_EN,
                write_mask=pin_mask,
                description="输入方向使能",
            ),
            Register(
                name="output_en",
                offset=GPIO_REG_OUTPUT_EN,
                write_mask=pin_mask,
                description="输出方向使能",
            ),
            Register(
                name="output_val",
                offset=GPIO_REG_OUTPUT_VAL,
                write_mask=pin_mask,
                description="输出引脚电平",
            ),
        )

    def fields(self) -> tuple[RegisterField, ...]:
        result: list[RegisterField] = []
        for register in (
            "input_val",
            "input_en",
            "output_en",
            "output_val",
        ):
            access = (
                ACCESS_READ_ONLY
                if register == "input_val"
                else ACCESS_READ_WRITE
            )
            result.extend(
                RegisterField(
                    name=f"{register}_pin{pin}",
                    register=register,
                    bit_offset=pin,
                    width=1,
                    access=access,
                    description=f"{register} 的第 {pin} 位",
                )
                for pin in range(self.pin_count)
            )
        return tuple(result)
