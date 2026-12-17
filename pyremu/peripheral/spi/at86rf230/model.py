#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""AT86RF230 系列 IEEE 802.15.4 收发器的寄存器级模型.

模型挂在 :class:`pyremu.peripheral.spi.master.SpiMaster` 的片选上, 每个 SPI
字节与主机全双工交换:

  0x80 | 地址        读寄存器, 第二个字节返回寄存器值
  0xC0 | 地址        写寄存器, 第二个字节为寄存器值
  0x20               读帧缓冲区, 依次返回长度、PSDU 与 LQI
  0x60               写帧缓冲区, 依次写入长度与 PSDU

状态机覆盖 TRX_OFF、RX_ON、TX_ON、RX_AACK_ON、TX_ARET_ON 与 BUSY_TX.
发送完成与接收完成都置 IRQ_TRX_END; 中断线电平由 IRQ_MASK 与 IRQ_POLARITY
决定.
"""

from __future__ import annotations

from collections.abc import Callable

from pyremu.peripheral.spi.at86rf230.consts import (
    CMD_FB,
    CMD_REG,
    CMD_REG_MASK,
    CMD_WRITE,
    IRQ_TRX_END,
    MAN_ID_ATMEL,
    PART_AT86RF233,
    RG_IRQ_MASK,
    RG_IRQ_STATUS,
    RG_MAN_ID_0,
    RG_MAN_ID_1,
    RG_PART_NUM,
    RG_PHY_RSSI,
    RG_TRX_CTRL_1,
    RG_TRX_STATE,
    RG_TRX_STATUS,
    RG_VERSION_NUM,
    RG_VREG_CTRL,
    RX_CRC_VALID,
    RX_LQI,
    STATE_BUSY_RX_AACK,
    STATE_BUSY_TX,
    STATE_BUSY_TX_ARET,
    STATE_FORCE_TRX_OFF,
    STATE_RX_AACK_ON,
    STATE_RX_ON,
    STATE_TRX_OFF,
    STATE_TX_ARET_ON,
    STATE_TX_ON,
    TRAC_SHIFT,
    TRX_STATE_MASK,
    VREG_READY,
)
from pyremu.peripheral.spi.master import SpiSlave


class At86rf230(SpiSlave):
    """AT86RF230/231/233 的 SPI 从设备模型."""

    def __init__(
        self,
        part_num: int = PART_AT86RF233,
        version: int = 1,
        irq_sink: tuple[int, Callable[[int, bool], None]] | None = None,
        transmit: Callable[[bytes], None] | None = None,
    ) -> None:
        self._regs = bytearray(0x40)
        self._regs[RG_TRX_STATUS] = STATE_TRX_OFF
        self._regs[RG_TRX_STATE] = STATE_TRX_OFF
        self._regs[RG_VREG_CTRL] = VREG_READY
        self._regs[RG_PART_NUM] = part_num
        self._regs[RG_VERSION_NUM] = version
        self._regs[RG_MAN_ID_0] = MAN_ID_ATMEL & 0xFF
        self._regs[RG_MAN_ID_1] = MAN_ID_ATMEL >> 8

        self._irq_sink = irq_sink
        self._transmit = transmit
        self._native_rx: Callable[[bytes], None] | None = None
        self._irq_status = 0
        self._state = STATE_TRX_OFF
        self._trac = 0
        self._frame = bytearray()
        self._frame_pos = 0
        self._cmd: int | None = None

    # ---- 与链路的接口 ----

    def set_transmit(
        self,
        transmit: Callable[[bytes], None] | None,
    ) -> None:
        """设置发送帧的出口; 取 None 时丢弃发送帧."""
        self._transmit = transmit

    def set_irq_sink(
        self,
        irq_sink: tuple[int, Callable[[int, bool], None]] | None,
    ) -> None:
        """设置中断投递目标, 形如 (中断源编号, 投递函数)."""
        self._irq_sink = irq_sink

    @property
    def irq(self) -> int:
        """本设备在中断控制器中的中断源编号; 未挂接投递目标时为 0."""
        if self._irq_sink is None:
            return 0
        return self._irq_sink[0]

    def set_native_rx(
        self,
        handler: Callable[[bytes], None] | None,
    ) -> None:
        """设置加速执行模式下的帧注入入口; 取 None 恢复本模型的接收路径."""
        self._native_rx = handler

    def send_frame(self, psdu: bytes) -> None:
        """把一帧 PSDU 交给发送出口; 未设置出口时丢弃."""
        if self._transmit is not None:
            self._transmit(psdu)

    def register_state(self) -> dict[str, object]:
        """寄存器文件、状态机与帧缓冲区的当前快照."""
        return {
            "regs": bytes(self._regs),
            "state": self._state,
            "irq_status": self._irq_status,
            "trac": self._trac,
            "frame": bytes(self._frame),
            "frame_pos": self._frame_pos,
        }

    def snapshot_state(self) -> dict:
        """导出可序列化的寄存器、状态机与帧缓冲区状态."""
        state = self.register_state()
        return {
            "regs": bytes(state["regs"]).hex(),
            "state": int(state["state"]),
            "irq_status": int(state["irq_status"]),
            "trac": int(state["trac"]),
            "frame": bytes(state["frame"]).hex(),
            "frame_pos": int(state["frame_pos"]),
            "cmd": -1 if self._cmd is None else int(self._cmd),
        }

    def restore_state(self, state: dict) -> None:
        """恢复寄存器、状态机与帧缓冲区状态."""
        regs = bytes.fromhex(str(state["regs"]))
        if len(regs) != len(self._regs):
            raise ValueError("AT86RF230 寄存器数量与快照不一致")
        self._regs = bytearray(regs)
        self._state = int(state["state"])
        self._irq_status = int(state["irq_status"])
        self._trac = int(state["trac"])
        self._frame = bytearray(bytes.fromhex(str(state["frame"])))
        self._frame_pos = int(state["frame_pos"])
        cmd = int(state.get("cmd", -1))
        self._cmd = None if cmd < 0 else cmd

    def deliver_frame(self, frame: bytes) -> None:
        """注入一个接收帧并置接收完成中断."""
        if self._native_rx is not None:
            self._native_rx(bytes(frame))
            return
        self._frame = bytearray([len(frame) + 2])
        self._frame.extend(frame)
        self._frame.append(RX_LQI)
        self._frame_pos = 0
        self._regs[RG_PHY_RSSI] |= RX_CRC_VALID
        self._regs[RG_TRX_STATUS] = STATE_BUSY_RX_AACK
        self._raise_irq(IRQ_TRX_END)

    @property
    def trx_state(self) -> int:
        """当前收发器状态."""
        return self._state

    @property
    def irq_status(self) -> int:
        """当前挂起的中断位."""
        return self._irq_status

    # ---- SPI 从设备接口 ----

    def select(self) -> None:
        self._cmd = None
        self._frame_pos = 0

    def transfer(self, mosi: int) -> int:
        if self._cmd is None:
            self._cmd = mosi
            self._frame_pos = 0
            return self._status()
        return self._transfer_data(mosi)

    def deselect(self) -> None:
        self._cmd = None

    # ---- SPI 事务 ----

    def _transfer_data(self, mosi: int) -> int:
        command = self._cmd
        if command is None:
            return 0
        if command & CMD_REG:
            return self._register_access(command, mosi)
        if command == CMD_FB:
            return self._read_frame_byte()
        if command == CMD_FB | CMD_WRITE:
            self._frame.append(mosi & 0xFF)
            return 0
        return 0

    def _register_access(self, command: int, mosi: int) -> int:
        address = command & CMD_REG_MASK
        if command & CMD_WRITE:
            self._write_reg(address, mosi & 0xFF)
            return 0
        return self._read_reg(address)

    def _status(self) -> int:
        return self._regs[RG_TRX_STATUS]

    def _read_frame_byte(self) -> int:
        if self._frame_pos >= len(self._frame):
            return 0
        value = self._frame[self._frame_pos]
        self._frame_pos += 1
        return value

    # ---- 寄存器语义 ----

    def _read_reg(self, address: int) -> int:
        if address == RG_TRX_STATUS:
            return self._state
        if address == RG_TRX_STATE:
            return (self._trac << TRAC_SHIFT) | self._state
        if address == RG_IRQ_STATUS:
            value = self._irq_status
            self._irq_status = 0
            self._update_irq()
            return value
        if address >= len(self._regs):
            return 0
        return self._regs[address]

    def _write_reg(self, address: int, value: int) -> None:
        if address == RG_TRX_STATE:
            self._set_trx_state(value & TRX_STATE_MASK)
            return
        if address == RG_IRQ_STATUS:
            return
        if address >= len(self._regs):
            return
        self._regs[address] = value
        if address in (RG_IRQ_MASK, RG_TRX_CTRL_1):
            self._update_irq()

    def _set_trx_state(self, state: int) -> None:
        if state == STATE_BUSY_TX:
            self._state = STATE_BUSY_TX_ARET
            self._transmit_frame()
            self._state = STATE_TX_ON
            self._trac = 0
            self._raise_irq(IRQ_TRX_END)
            return
        if state == STATE_FORCE_TRX_OFF:
            state = STATE_TRX_OFF
        if state in (
            STATE_TRX_OFF,
            STATE_RX_ON,
            STATE_TX_ON,
            STATE_RX_AACK_ON,
            STATE_TX_ARET_ON,
        ):
            self._state = state
        self._regs[RG_TRX_STATUS] = self._state

    def _transmit_frame(self) -> None:
        self._regs[RG_TRX_STATUS] = STATE_BUSY_TX
        if self._frame:
            psdu_len = max(0, self._frame[0] - 2)
            psdu = bytes(self._frame[1 : 1 + psdu_len])
            if self._transmit is not None:
                self._transmit(psdu)
        self._frame.clear()
        self._frame_pos = 0

    # ---- 中断 ----

    def _raise_irq(self, bit: int) -> None:
        self._irq_status |= bit
        self._update_irq()

    def _update_irq(self) -> None:
        if self._irq_sink is None:
            return
        irq, sink = self._irq_sink
        level = bool(self._irq_status & self._regs[RG_IRQ_MASK])
        if self._regs[RG_TRX_CTRL_1] & 0x01:
            level = not level
        sink(irq, level)
