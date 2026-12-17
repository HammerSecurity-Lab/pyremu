#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""
I2C 主模式控制器.

寄存器布局:
  偏移   名称      读写  描述
  ─────────────────────────────────
  0x00   CTRL      R/W  控制: bit0=EN, bit1=START, bit2=STOP, bit3=ACK
  0x04   STATUS    R    状态: bit0=busy, bit1=rx_avail, bit2=tx_done, bit3=nack
  0x08   DATA      R/W  数据寄存器 (写=TX, 读=RX)
  0x0C   ADDR      R/W  从设备地址 (bit0:7=addr, bit8=rw)
  0x10   PRESCALE  R/W  时钟预分频器

传输模型: 写 ADDR + CTRL.START 后, 写 DATA 为 TX, 读 DATA 为 RX.
CTRL.STOP 结束传输. 简化为即时完成模型 (总线不实际仿真时序).
"""

from pyremu.memory.bus import Device
from pyremu.peripheral.consts import (
    I2C_CTRL_START,
    I2C_CTRL_STOP,
    I2C_REG_ADDR,
    I2C_REG_CTRL,
    I2C_REG_DATA,
    I2C_REG_PRESCALE,
    I2C_REG_STATUS,
    I2C_STATUS_BUSY,
    I2C_STATUS_NACK,
    I2C_STATUS_RX_AVAIL,
    I2C_STATUS_TX_DONE,
)
from pyremu.peripheral.model.primitives import (
    Register,
    RegisterField,
    RegisterFieldState,
    Switch,
)
from pyremu.peripheral.model.runtime import RegisterBank
from pyremu.peripheral.model.semantic import PeripheralModel
from pyremu.utils.file_ops import ACCESS_READ_ONLY
from pyremu.utils.mask import mask08


class I2C(Device):
    """I2C 主模式控制器."""

    def __init__(
        self,
        base: int = 0x1000_2000,
        size: int = 0x1000,
    ) -> None:
        self.base_addr = base
        self.size = size
        self._bank = RegisterBank(I2CModel())
        self._bank.set_read_hook("status", self._read_status)
        self._bank.set_read_hook("data", self._read_data)
        self._bank.set_write_hook("ctrl", self._write_ctrl)
        self._bank.set_write_hook("data", self._write_data)
        self._bank.set_write_hook("addr", self._write_addr)
        self._busy: bool = False
        self._nack: bool = False

        # 模拟从设备寄存器 (简化: 单一目标地址)
        self._slave_data: dict[int, int] = {}  # reg_addr -> value

    # ---- 公开方法 ----

    def set_slave_data(self, reg: int, val: int) -> None:
        """设置从设备寄存器的模拟值."""
        self._slave_data[reg] = mask08(val)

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
        """导出寄存器、传输状态与从设备数据."""
        return {
            "registers": self._bank.snapshot_state()["registers"],
            "busy": bool(self._busy),
            "nack": bool(self._nack),
            "slave_data": [
                [int(reg), int(val)]
                for reg, val in sorted(self._slave_data.items())
            ],
        }

    def restore_state(self, state: dict) -> None:
        """恢复寄存器、传输状态与从设备数据."""
        self._bank.restore_state({"registers": state.get("registers")})
        self._busy = bool(state.get("busy", False))
        self._nack = bool(state.get("nack", False))
        self._slave_data = {
            int(reg): mask08(int(val))
            for reg, val in state.get("slave_data", ())
        }

    def _read_status(self) -> int:
        """按当前忙标志与应答标志给出 STATUS."""
        st = I2C_STATUS_TX_DONE  # TX 始终就绪
        if not self._busy:
            st |= I2C_STATUS_RX_AVAIL
        else:
            st |= I2C_STATUS_BUSY
        if self._nack:
            st |= I2C_STATUS_NACK
        return st

    def _read_data(self) -> int:
        """清除忙标志后返回从设备寄存器值;
        地址未带读标志时返回本级数据寄存器."""
        self._busy = False
        addr = self._bank.stored_value("addr")
        if addr & 0x100:  # rw=1: read
            return self._slave_data.get(mask08(addr), 0)
        return self._bank.stored_value("data")

    def _write_ctrl(self, value: int, previous: int) -> int:
        if (value & I2C_CTRL_START) and not (previous & I2C_CTRL_START):
            self._busy = True
            self._nack = False
        if value & I2C_CTRL_STOP:
            self._busy = False
        return value

    def _write_data(self, value: int, previous: int) -> int:
        del previous
        self._busy = False  # 瞬时完成
        return value

    def _write_addr(self, value: int, previous: int) -> int:
        del previous
        self._nack = mask08(value) not in self._slave_data
        return value


class I2CModel(PeripheralModel):
    """I2C 主模式控制器的模型."""

    name = "i2c"
    description = "I2C 主模式控制器"

    def registers(self) -> tuple[Register, ...]:
        return (
            Register("ctrl", I2C_REG_CTRL, description="控制寄存器"),
            Register(
                "status",
                I2C_REG_STATUS,
                access=ACCESS_READ_ONLY,
                description="状态寄存器",
            ),
            Register(
                "data",
                I2C_REG_DATA,
                write_mask=0xFF,
                description="数据寄存器",
            ),
            Register("addr", I2C_REG_ADDR, description="从设备地址"),
            Register(
                "prescale",
                I2C_REG_PRESCALE,
                write_mask=0xFFFF,
                description="时钟预分频器",
            ),
        )

    def fields(self) -> tuple[RegisterField, ...]:
        return (
            RegisterField("ctrl_en", "ctrl", 0, 1, description="控制器使能"),
            RegisterField("ctrl_start", "ctrl", 1, 1, description="起始条件"),
            RegisterField("ctrl_stop", "ctrl", 2, 1, description="停止条件"),
            RegisterField("ctrl_ack", "ctrl", 3, 1, description="应答"),
            RegisterField(
                "status_busy",
                "status",
                0,
                1,
                ACCESS_READ_ONLY,
                "忙标志",
            ),
            RegisterField(
                "status_rx_avail",
                "status",
                1,
                1,
                ACCESS_READ_ONLY,
                "接收数据可用标志",
            ),
            RegisterField(
                "status_tx_done",
                "status",
                2,
                1,
                ACCESS_READ_ONLY,
                "发送完成标志",
            ),
            RegisterField(
                "status_nack",
                "status",
                3,
                1,
                ACCESS_READ_ONLY,
                "应答失败标志",
            ),
            RegisterField("data_value", "data", 0, 8, description="数据字节"),
            RegisterField(
                "addr_addr", "addr", 0, 8, description="从设备地址位"
            ),
            RegisterField("addr_rw", "addr", 8, 1, description="读写方向位"),
            RegisterField(
                "prescale_value",
                "prescale",
                0,
                16,
                description="预分频系数",
            ),
        )

    def switches(self) -> tuple[Switch, ...]:
        return (
            Switch(
                name="i2c_controller",
                enable=RegisterFieldState("ctrl_en", 1),
                disable=RegisterFieldState("ctrl_en", 0),
                status=RegisterFieldState("ctrl_en", 1),
                description="I2C 控制器使能开关",
            ),
        )
