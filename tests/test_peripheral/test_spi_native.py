# SPDX-LICENSE-IDENTIFIER: MIT
"""SPI 主控制器与 AT86RF230 加速执行上下文、发送帧环形缓冲区与帧注入."""

from __future__ import annotations

import ctypes

import pytest

from pyremu.lib import FfiExtIrqCtx
from pyremu.nexus import DeviceRunConfig, PlicInfo, SpiMasterInfo
from pyremu.nexus.interrupt import FFI_DEV_KIND_PLIC
from pyremu.nexus.peripheral import FFI_DEV_KIND_SPI
from pyremu.nexus.peripheral.build import build_device_ffi
from pyremu.peripheral.spi.at86rf230 import At86rf230
from pyremu.peripheral.spi.at86rf230.consts import (
    CMD_REG,
    CMD_WRITE,
    IRQ_TRX_END,
    RG_IRQ_MASK,
)
from pyremu.peripheral.spi.master import SpiMaster

BASE = 0x1000_2000
SPI_IRQ = 11
RADIO_IRQ = 13


def _u32(address: int):
    return ctypes.cast(address, ctypes.POINTER(ctypes.c_uint32)).contents


def _u8(address: int):
    return ctypes.cast(address, ctypes.POINTER(ctypes.c_uint8))


class FakePlic:
    """记录中断线电平变化的中断控制器."""

    def __init__(self) -> None:
        self.calls: list[tuple[int, bool]] = []

    def set_irq(self, source: int, pending: bool) -> None:
        self.calls.append((source, pending))


def _enable_radio_irq(radio: At86rf230) -> None:
    """在挂接加速执行前通过 SPI 命令序列使能收发完成中断."""
    radio.select()
    radio.transfer(CMD_REG | CMD_WRITE | RG_IRQ_MASK)
    radio.transfer(IRQ_TRX_END)
    radio.deselect()


@pytest.fixture
def spi_ops():
    """已接入加速执行上下文的 SPI 主控制器、收发器与 PLIC."""
    plic = FakePlic()
    spi = SpiMaster(base=BASE, plic=plic, irq=SPI_IRQ)
    radio = At86rf230(irq_sink=(RADIO_IRQ, plic.set_irq))
    _enable_radio_irq(radio)
    spi.attach_slave(0, radio)
    info = SpiMasterInfo(spi, radio, FfiExtIrqCtx(), None)
    info.attach()
    try:
        yield spi, radio, plic, info
    finally:
        info.stop()


def test_build_device_ffi_registers_spi_and_binds_plic(spi_ops):
    """补充设备经登记表进入引擎, 并拿到 PLIC 上下文地址."""
    _spi, _radio, _plic, info = spi_ops
    plic = PlicInfo(
        base=0x0C00_0000,
        irqs_num=64,
        num_contexts=2,
        priority=(ctypes.c_uint8 * 65)(),
        pending=(ctypes.c_uint8 * 65)(),
        level=(ctypes.c_uint8 * 65)(),
        enable=(ctypes.c_uint32 * 4)(),
        threshold=(ctypes.c_uint8 * 2)(),
        claimed=(ctypes.c_uint32 * 2)(),
    )
    parts = build_device_ffi(
        DeviceRunConfig(
            extra_ops=((FFI_DEV_KIND_SPI, info),),
            plic=plic,
        )
    )
    part = parts.find(FFI_DEV_KIND_SPI)
    plic_part = parts.find(FFI_DEV_KIND_PLIC)
    assert part is not None
    assert part.base == BASE
    assert plic_part is not None
    assert info.ctx.plic == ctypes.addressof(plic_part.ctx)


def test_feed_updates_radio_state_and_raises_irq(spi_ops):
    """到达帧写入收发器状态并置位中断状态位, 再同步 PLIC 中断线."""
    _spi, radio, plic, info = spi_ops
    radio.deliver_frame(b"abc")
    ctx = info.ctx
    assert ctx.radio_frame_len == 5
    assert [ctx.radio_frame[i] for i in range(5)] == [5, 97, 98, 99, 0xFF]
    assert ctx.radio_state == 0x08
    assert ctx.radio_regs[0x01] == 0x11
    assert ctx.radio_regs[0x06] & 0x80
    assert ctx.radio_irq_status & IRQ_TRX_END
    assert plic.calls[-1] == (RADIO_IRQ, True)


def test_drain_tx_frames_delivers_slot_payload(spi_ops):
    """引擎写入槽位环形缓冲区的 PSDU 交给收发器发送出口."""
    _spi, radio, _plic, info = spi_ops
    sent: list[bytes] = []
    radio.set_transmit(sent.append)
    buf = _u8(info.ctx.tx_frames.buf)
    buf[0] = 3
    for index, byte in enumerate(b"xyz"):
        buf[1 + index] = byte
    _u32(info.ctx.tx_frames.wr).value = 1
    assert info.drain_tx_frames() == 1
    assert sent == [b"xyz"]
    assert _u32(info.ctx.tx_frames.rd).value == 1


def test_stop_restores_python_receive_path(spi_ops):
    """停止后帧注入回到收发器模型自身的接收路径."""
    _spi, radio, _plic, info = spi_ops
    info.stop()
    radio.deliver_frame(b"z")
    assert radio.irq_status & IRQ_TRX_END


def test_snapshot_state_reads_native_spi_and_radio_state(spi_ops):
    """快照捕获读取引擎上下文中的控制器与收发器状态."""
    spi, _radio, _plic, info = spi_ops
    ctx = info.ctx
    ctx.sckdiv = 7
    ctx.ie = 0x3
    ctx.rx_fifo[0] = 0xA5
    ctx.rx_head = 0
    ctx.rx_len = 1
    ctx.radio_regs[0x01] = 0x11
    ctx.radio_state = 0x08
    ctx.radio_irq_status = IRQ_TRX_END
    ctx.radio_frame[0] = 3
    ctx.radio_frame[1] = 0x42
    ctx.radio_frame_len = 2
    ctx.radio_frame_pos = 1
    ctx.radio_cmd = 0xC2

    state = spi.snapshot_state()

    assert state["registers"]["sckdiv"] == 7
    assert state["registers"]["ie"] == 0x3
    assert state["registers"]["rx_fifo"] == [0xA5]
    slave = state["slaves"][0]
    assert slave["cs"] == 0
    assert slave["kind"] == "At86rf230"
    assert slave["state"]["state"] == 0x08
    assert slave["state"]["irq_status"] == IRQ_TRX_END
    assert slave["state"]["frame"] == "0342"
    assert slave["state"]["frame_pos"] == 1
    assert slave["state"]["cmd"] == 0xC2


def test_restore_state_updates_native_spi_and_radio_context(spi_ops):
    """恢复快照必须把控制器寄存器与收发器状态写回引擎上下文."""
    _spi, _radio, _plic, info = spi_ops
    state = info.snapshot_master_state()
    state["registers"]["sckdiv"] = 0x124
    state["registers"]["ie"] = 0x3
    state["registers"]["rx_fifo"] = [0x11, 0x22]
    state["slaves"][0]["state"]["state"] = 0x08
    state["slaves"][0]["state"]["regs"] = "00" * 64
    state["slaves"][0]["state"]["frame"] = "0342ff"
    state["slaves"][0]["state"]["frame_pos"] = 1
    state["slaves"][0]["state"]["cmd"] = 0xC2

    spi = SpiMaster(base=BASE, irq=SPI_IRQ)
    radio = At86rf230()
    spi.attach_slave(0, radio)
    restored = SpiMasterInfo(spi, radio, FfiExtIrqCtx(), None)
    restored.attach()
    try:
        spi.restore_state(state)
        assert restored.ctx.sckdiv == 0x124
        assert restored.ctx.ie == 0x3
        assert restored.ctx.rx_len == 2
        assert restored.ctx.radio_state == 0x08
        assert restored.ctx.radio_frame_len == 3
        assert restored.ctx.radio_frame_pos == 1
        assert restored.ctx.radio_cmd == 0xC2
        assert spi.snapshot_state() == state
    finally:
        restored.stop()
