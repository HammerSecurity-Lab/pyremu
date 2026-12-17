# SPDX-LICENSE-IDENTIFIER: MIT
"""串行外设串口加速执行的双向环形缓冲区与设备登记."""

from __future__ import annotations

import ctypes

import pytest

from pyremu.lib import FfiExtIrqCtx
from pyremu.nexus import DeviceRunConfig, PlicInfo, SerialPortInfo
from pyremu.nexus.interrupt import FFI_DEV_KIND_PLIC
from pyremu.nexus.peripheral import FFI_DEV_KIND_SERIAL
from pyremu.nexus.peripheral.build import build_device_ffi
from pyremu.peripheral.uart import SerialPortUART

BASE = 0x1000_1000
IRQ = 5


def _u32(address: int):
    """把 FFI 结构中的裸地址解释为 32 位索引."""
    return ctypes.cast(address, ctypes.POINTER(ctypes.c_uint32)).contents


def _u8(address: int):
    """把 FFI 结构中的裸地址解释为字节缓冲区."""
    return ctypes.cast(address, ctypes.POINTER(ctypes.c_uint8))


class FakePlic:
    """记录中断线电平变化的中断控制器."""

    def __init__(self) -> None:
        self.calls: list[tuple[int, bool]] = []

    def set_irq(self, source: int, pending: bool) -> None:
        self.calls.append((source, pending))


@pytest.fixture
def serial_port_info():
    """已接入环形缓冲区的串行外设串口与 PLIC."""
    plic = FakePlic()
    port = SerialPortUART(base=BASE, irq=IRQ, plic=plic)
    port.write(0x0C, (0).to_bytes(4, "little"))
    port.write(0x10, (1 << 1).to_bytes(4, "little"))
    info = SerialPortInfo(port, FfiExtIrqCtx(), None)
    info.attach()
    try:
        yield port, plic, info
    finally:
        info.stop()


def test_preload_fills_rx_ring_and_raises_irq(serial_port_info):
    """preload 经接收入口写入环形缓冲区, 并按 IP 与 IE 同步中断线."""
    port, plic, info = serial_port_info
    assert port.preload(b"abc") == 3
    assert _u32(info.ctx.rx.wr).value == 3
    assert plic.calls[-1] == (IRQ, True)
    assert info.rx_pending()
    assert info.has_pending_event()


def test_drain_tx_delivers_bytes_in_one_chunk(serial_port_info):
    """引擎写入的发送字节按一次调用交给成批接收者."""
    port, _plic, info = serial_port_info
    received = bytearray()
    port.set_tx_chunk_sink(received.extend)
    buf = _u8(info.ctx.tx.buf)
    for index, byte in enumerate(b"hci"):
        buf[index] = byte
    _u32(info.ctx.tx.wr).value = 3
    info.drain_tx()
    assert bytes(received) == b"hci"
    assert not info.rx_pending()
    assert _u32(info.ctx.tx.rd).value == 3


def test_drain_tx_rechecks_bytes_arriving_during_drain(serial_port_info):
    """取出期间到达的字节没有新通知, 取出方须再次取走."""
    port, _plic, info = serial_port_info
    received = bytearray()
    buf = _u8(info.ctx.tx.buf)

    def _sink(data: bytes) -> None:
        received.extend(data)
        if len(received) == 5:
            buf[5] = ord("f")
            _u32(info.ctx.tx.wr).value = 6

    port.set_tx_chunk_sink(_sink)
    for index, byte in enumerate(b"abcde"):
        buf[index] = byte
    _u32(info.ctx.tx.wr).value = 5
    info.drain_tx()
    assert info._tx_pending()
    info.drain_tx()
    assert bytes(received) == b"abcdef"


def test_build_device_ffi_registers_serial_and_binds_plic(serial_port_info):
    """补充设备经登记表进入引擎, 并拿到 PLIC 上下文地址."""
    _port, _plic, info = serial_port_info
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
            extra_ops=((FFI_DEV_KIND_SERIAL, info),),
            plic=plic,
        )
    )
    serial = parts.find(FFI_DEV_KIND_SERIAL)
    plic_part = parts.find(FFI_DEV_KIND_PLIC)
    assert serial is not None
    assert serial.base == BASE
    assert plic_part is not None
    assert info.ctx.plic == ctypes.addressof(plic_part.ctx)


def test_snapshot_state_reads_native_serial_registers(serial_port_info):
    """快照捕获读取引擎上下文中的寄存器与接收缓冲区, 而非 Python 侧副本."""
    port, _plic, info = serial_port_info
    info.ctx.tx.ctrl = 0x0001_0001
    info.ctx.rx.ctrl = 0x0000_0001
    info.ctx.ie = 0x0000_0002
    info.ctx.div = 10
    assert port.preload(b"abc") == 3

    state = port.snapshot_state()

    assert state == {
        "txctrl": 0x0001_0001,
        "rxctrl": 0x0000_0001,
        "ie": 0x0000_0002,
        "div": 10,
        "rx_fifo": [ord("a"), ord("b"), ord("c")],
    }


def test_restore_state_updates_native_serial_context(serial_port_info):
    """恢复快照必须把寄存器与接收字节写回引擎上下文.

    TXCTRL 的 txcnt 位决定 IP.txwm; 只恢复 Python 侧副本时引擎中的 TXCTRL
    为零, 串口发送中断永不触发.
    """
    _port, _plic, info = serial_port_info
    state = {
        "txctrl": 0x0001_0001,
        "rxctrl": 0x0000_0001,
        "ie": 0x0000_0002,
        "div": 10,
        "rx_fifo": [0x04, 0x0E, 0x04],
    }
    port = SerialPortUART(base=BASE, irq=IRQ)
    restored = SerialPortInfo(port, FfiExtIrqCtx(), None)
    restored.attach()
    try:
        port.restore_state(state)
        assert restored.ctx.tx.ctrl == state["txctrl"]
        assert restored.ctx.rx.ctrl == state["rxctrl"]
        assert restored.ctx.ie == state["ie"]
        assert restored.ctx.div == state["div"]
        assert port.snapshot_state() == state
        assert _u32(restored.ctx.rx.wr).value == 3
        assert _u32(restored.ctx.rx.rd).value == 0
    finally:
        restored.stop()
        info.detach()
