# SPDX-LICENSE-IDENTIFIER: MIT
"""AT86RF230 寄存器级模型测试."""

from __future__ import annotations

import pytest

from pyremu.peripheral.spi.at86rf230.consts import (
    CMD_FB,
    CMD_REG,
    CMD_WRITE,
    IRQ_TRX_END,
    RG_IRQ_MASK,
    RG_IRQ_STATUS,
    RG_MAN_ID_0,
    RG_MAN_ID_1,
    RG_PART_NUM,
    RG_TRX_STATE,
    RG_VREG_CTRL,
    STATE_BUSY_RX_AACK,
    STATE_BUSY_TX,
    STATE_RX_AACK_ON,
    STATE_TX_ON,
)
from pyremu.peripheral.spi.at86rf230.model import At86rf230


class _IrqRecorder:
    def __init__(self) -> None:
        self.calls: list[tuple[int, bool]] = []

    def set_irq(self, irq: int, level: bool) -> None:
        self.calls.append((irq, level))


def _read_reg(radio: At86rf230, address: int) -> int:
    radio.select()
    radio.transfer(CMD_REG | address)
    value = radio.transfer(0)
    radio.deselect()
    return value


def _write_reg(radio: At86rf230, address: int, value: int) -> None:
    radio.select()
    radio.transfer(CMD_REG | CMD_WRITE | address)
    radio.transfer(value)
    radio.deselect()


def _write_frame(radio: At86rf230, psdu: bytes) -> None:
    radio.select()
    radio.transfer(CMD_FB | CMD_WRITE)
    radio.transfer(len(psdu) + 2)
    for byte in psdu:
        radio.transfer(byte)
    radio.deselect()


class TestIdentification:
    """芯片标识寄存器."""

    def test_part_number(self):
        radio = At86rf230()
        assert _read_reg(radio, RG_PART_NUM) == 11

    def test_man_id(self):
        radio = At86rf230()
        assert _read_reg(radio, RG_MAN_ID_0) == 0x1F
        assert _read_reg(radio, RG_MAN_ID_1) == 0x00

    def test_vreg_reports_ready(self):
        radio = At86rf230()
        value = _read_reg(radio, RG_VREG_CTRL)
        assert value & 0x04  # DVDD_OK
        assert value & 0x40  # AVDD_OK


class TestTransmit:
    """发送帧与完成中断."""

    def test_busy_tx_emits_psdu(self):
        sent: list[bytes] = []
        radio = At86rf230(transmit=sent.append)
        _write_frame(radio, b"abc")
        _write_reg(radio, RG_TRX_STATE, STATE_BUSY_TX)
        assert sent == [b"abc"]
        assert radio.trx_state == STATE_TX_ON

    def test_irq_mask_controls_line(self):
        recorder = _IrqRecorder()
        radio = At86rf230(irq_sink=(13, recorder.set_irq))
        _write_reg(radio, RG_IRQ_MASK, IRQ_TRX_END)
        _write_frame(radio, b"abc")
        _write_reg(radio, RG_TRX_STATE, STATE_BUSY_TX)
        assert recorder.calls[-1] == (13, True)
        assert _read_reg(radio, RG_IRQ_STATUS) & IRQ_TRX_END
        assert recorder.calls[-1] == (13, False)

    def test_unmasked_irq_does_not_raise_line(self):
        recorder = _IrqRecorder()
        radio = At86rf230(irq_sink=(13, recorder.set_irq))
        radio.deliver_frame(b"abc")
        assert (13, False) in recorder.calls


class TestReceive:
    """接收帧的缓冲区布局."""

    def test_frame_buffer_layout(self):
        radio = At86rf230()
        radio.deliver_frame(b"abc")
        radio.select()
        status = radio.transfer(CMD_FB)
        length = radio.transfer(0)
        payload = [radio.transfer(0) for _ in range(3)]
        lqi = radio.transfer(0)
        radio.deselect()
        assert status == STATE_BUSY_RX_AACK
        assert length == 5
        assert bytes(payload) == b"abc"
        assert lqi == 0xFF

    def test_rx_irq_raised(self):
        recorder = _IrqRecorder()
        radio = At86rf230(irq_sink=(13, recorder.set_irq))
        _write_reg(radio, RG_IRQ_MASK, IRQ_TRX_END)
        radio.deliver_frame(b"abc")
        assert recorder.calls[-1] == (13, True)


class TestStateChanges:
    """收发器状态切换."""

    @pytest.mark.parametrize(
        "state",
        [STATE_RX_AACK_ON, STATE_TX_ON],
    )
    def test_enter_state(self, state: int):
        radio = At86rf230()
        _write_reg(radio, RG_TRX_STATE, state)
        assert radio.trx_state == state
