#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""简单 SPI 主模式控制器.

寄存器布局:
  偏移   名称    读写  描述
  ─────────────────────────────────
  0x00   CTRL    R/W   控制: bit0=EN, bit1=CPOL, bit2=CPHA,
                      bit8:11=frame_len(0->8bit)
  0x04   STATUS  R     状态: bit0=busy, bit1=rx_avail
  0x08   TXDATA  W     发送数据 (写入后启动传输, 同时捕获到 RXDATA)
  0x0C   RXDATA  R     接收数据 (上次传输的结果)
  0x10   DIV     R/W   时钟除数 (sclk = coreclk / (2*(DIV+1)))

传输模型: 瞬时完成: 写 TXDATA 立即将数据镜像到 RXDATA,
模拟全双工 shift 寄存器操作. 实际固件使用时轮询 STATUS.busy=0
后写 TXDATA, 再轮询 STATUS.busy=0 后读 RXDATA.
"""

from pyremu.memory.bus import Device
from pyremu.peripheral.consts.spi import (
    SPI_REG_CTRL,
    SPI_REG_DIV,
    SPI_REG_RXDATA,
    SPI_REG_STATUS,
    SPI_REG_TXDATA,
    SPI_STATUS_BUSY,
    SPI_STATUS_RX_AVAIL,
)
from pyremu.peripheral.model.primitives import (
    Register,
    RegisterField,
    RegisterFields,
    RegisterFieldState,
    Registers,
    Switch,
    Switches,
)
from pyremu.peripheral.model.runtime import RegisterBank
from pyremu.peripheral.model.semantic import PeripheralModel
from pyremu.utils.file_ops import ACCESS_READ_ONLY, ACCESS_WRITE_ONLY
from pyremu.utils.mask import mask64


class SPI(Device):
    """SPI 主模式控制器."""

    def __init__(
        self,
        base: int = 0x1000_1000,
        size: int = 0x1000,
    ) -> None:
        self.base_addr = base
        self.size = size
        self._bank = RegisterBank(SimpleSPIModel())
        self._bank.set_read_hook("status", self._read_status)
        self._bank.set_read_hook("rxdata", self._read_rxdata)
        self._bank.set_write_hook("txdata", self._write_txdata)
        self._rxdata: int = 0
        self._busy: bool = False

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
        """导出控制寄存器、时钟除数、接收值与忙标志."""
        return {
            "ctrl": self._bank.stored_value("ctrl"),
            "div": self._bank.stored_value("div"),
            "rxdata": self._rxdata,
            "busy": self._busy,
        }

    def restore_state(self, state: dict) -> None:
        """恢复控制寄存器、时钟除数、接收值与忙标志."""
        self._bank.store_value("ctrl", int(state["ctrl"]))
        self._bank.store_value("div", int(state["div"]))
        self._rxdata = int(state["rxdata"])
        self._busy = bool(state["busy"])

    def _read_status(self) -> int:
        st = 0
        if self._busy:
            st |= SPI_STATUS_BUSY
        if self._bank.field_value("ctrl_en") and not self._busy:
            st |= SPI_STATUS_RX_AVAIL
        return st

    def _read_rxdata(self) -> int:
        return mask64(self._rxdata)

    def _write_txdata(self, value: int, previous: int) -> None:
        del previous
        self._rxdata = value
        self._busy = False  # 瞬时传输完毕


class SimpleSPIModel(PeripheralModel):
    """简单 SPI 主模式控制器的模型."""

    name = "spi"
    description = "简单 SPI 主模式控制器"

    def registers(self) -> Registers:
        return (
            Register("ctrl", SPI_REG_CTRL, description="控制寄存器"),
            Register(
                "status",
                SPI_REG_STATUS,
                access=ACCESS_READ_ONLY,
                description="状态寄存器",
            ),
            Register(
                "txdata",
                SPI_REG_TXDATA,
                access=ACCESS_WRITE_ONLY,
                description="发送数据寄存器",
            ),
            Register(
                "rxdata",
                SPI_REG_RXDATA,
                access=ACCESS_READ_ONLY,
                description="接收数据寄存器",
            ),
            Register(
                "div",
                SPI_REG_DIV,
                write_mask=0xFF,
                description="时钟除数",
            ),
        )

    def fields(self) -> RegisterFields:
        return (
            RegisterField("ctrl_en", "ctrl", 0, 1, description="SPI 使能"),
            RegisterField("ctrl_cpol", "ctrl", 1, 1, description="时钟极性"),
            RegisterField("ctrl_cpha", "ctrl", 2, 1, description="时钟相位"),
            RegisterField(
                "ctrl_frame_len", "ctrl", 8, 4, description="帧长度编码"
            ),
            RegisterField(
                "status_busy",
                "status",
                0,
                1,
                ACCESS_READ_ONLY,
                "繁忙标志",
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
                "txdata_data",
                "txdata",
                0,
                32,
                ACCESS_WRITE_ONLY,
                "发送数据",
            ),
            RegisterField(
                "rxdata_data",
                "rxdata",
                0,
                32,
                ACCESS_READ_ONLY,
                "接收数据",
            ),
            RegisterField("div_value", "div", 0, 8, description="分频系数"),
        )

    def switches(self) -> Switches:
        return (
            Switch(
                name="spi_enable",
                enable=RegisterFieldState("ctrl_en", 1),
                disable=RegisterFieldState("ctrl_en", 0),
                status=RegisterFieldState("ctrl_en", 1),
                description="SPI 控制器的使能开关",
            ),
        )
