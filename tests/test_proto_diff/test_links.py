# SPDX-LICENSE-IDENTIFIER: MIT
"""端点侧 HCI 串口与 SPI 射频的接线测试."""

from __future__ import annotations

import ctypes
import gc
import queue
import time
import weakref

import pytest

from bsp.trig_proto import launch
from bsp.trig_proto.config import (
    endpoint_platform,
    EndpointConfig,
    protocol_endpoints,
)
from bsp.trig_proto.links import (
    attach_hci_serial,
    attach_radio,
    HciSerialLink,
)
from bsp.trig_proto.types import EndpointImage
from pyremu.emulator import Emulator
from pyremu.lib import FfiExtIrqCtx
from pyremu.nexus import SerialPortInfo
from pyremu.nexus.peripheral import FFI_DEV_KIND_SERIAL
from pyremu.peripheral.consts import (
    RADIO_IRQ,
    SERIAL_PORT_IRQ,
)
from pyremu.peripheral.consts.spi import (
    SPI_MASTER_CSMODE_AUTO,
    SPI_MASTER_CSMODE_HOLD,
    SPI_MASTER_REG_CSMODE,
    SPI_MASTER_REG_TXDATA,
)
from pyremu.peripheral.consts.uart import (
    UART_REG_RXDATA,
    UART_REG_TXDATA,
)
from pyremu.peripheral.spi.at86rf230 import At86rf230
from pyremu.peripheral.spi.at86rf230.consts import (
    CMD_FB,
    CMD_REG,
    CMD_WRITE,
    IRQ_TRX_END,
    RG_IRQ_MASK,
    RG_TRX_STATE,
    STATE_BUSY_TX,
)
from pyremu.peripheral.uart import SerialPortUART
from pyremu.platform import SpiDevice
from pyremu.proto_diff.protocols.ble.controller import (
    acl_packet,
    command,
    command_complete,
    MinimalController,
    OP_READ_BD_ADDR,
)
from pyremu.sock.net_link import NetLink
from tests.conftest import make_test_config

ADDRESS = bytes.fromhex("010203040506")
SERIAL_BASE = 0x1000_1000
SPI_BASE = 0x1000_2000


def test_endpoint_platform_enables_serial_and_radio(emu_factory):
    """端点平台按配置启用串行外设串口与 SPI 射频."""
    endpoint = EndpointConfig(
        name="proto",
        role="tx",
        base=0x1000_7000,
        irq=2,
        mac=bytes.fromhex("020000000001"),
        ip="10.0.0.1",
        peer_ip="10.0.0.2",
        serial_base=SERIAL_BASE,
        spi_base=SPI_BASE,
    )
    emu = emu_factory(endpoint_platform(endpoint, ram_mb=64))
    port = emu.peripherals["serial"]
    assert isinstance(port, SerialPortUART)
    spi = emu.peripherals["spi"]
    assert spi.base_addr == SPI_BASE
    assert isinstance(spi.slave(0), At86rf230)
    hci = attach_hci_serial(emu, FakeLink(), MinimalController(ADDRESS))
    assert isinstance(hci, HciSerialLink)
    hci.stop()


def test_serial_port_registers_acceleration_ops(emu_factory):
    """加速执行装配逐项检查设备集合, 为串口登记补充设备."""
    endpoint = EndpointConfig(
        name="proto",
        role="tx",
        base=0x1000_7000,
        irq=2,
        mac=bytes.fromhex("020000000001"),
        ip="10.0.0.1",
        peer_ip="10.0.0.2",
        serial_base=SERIAL_BASE,
    )
    emu = emu_factory(endpoint_platform(endpoint, ram_mb=64))
    emu._init_device_ops()
    kinds = [kind for kind, _ops in emu._native.device_ops]
    assert kinds == [FFI_DEV_KIND_SERIAL]
    _kind, ops = emu._native.device_ops[0]
    port = emu.peripherals["serial"]
    assert port.preload(b"abc") == 3
    assert ops.rx_pending()


class FakeLink(NetLink):
    """内存链路: 记录发送帧, 从队列读取到达帧."""

    def __init__(self) -> None:
        self.sent: list[bytes] = []
        self.incoming: queue.Queue[bytes] = queue.Queue()
        self.is_closed = False

    def send(self, frame: bytes) -> None:
        self.sent.append(frame)

    def receive(self, timeout: float) -> bytes | None:
        try:
            return self.incoming.get(timeout=timeout)
        except queue.Empty:
            return None

    def close(self, timeout: float | None = None) -> None:
        self.is_closed = True


def _wait_delivery(deliver, timeout: float = 2.0) -> int:
    """反复调用投递入口, 直到链路后台线程把帧放入队列."""
    deadline = time.monotonic() + timeout
    delivered = 0
    while time.monotonic() < deadline and delivered == 0:
        delivered = deliver()
        time.sleep(0.01)
    return delivered


def _read_all(port: SerialPortUART, length: int) -> bytes:
    return b"".join(port.read(UART_REG_RXDATA, 1) for _ in range(length))


@pytest.fixture
def hci_serial_link():
    """串口与 HCI 控制器经内存链路接线的环境."""
    link = FakeLink()
    port = SerialPortUART(base=SERIAL_BASE, irq=SERIAL_PORT_IRQ)
    controller = MinimalController(address=ADDRESS)
    bridge = HciSerialLink(port, link, controller)
    try:
        yield port, link, bridge
    finally:
        bridge.stop()


class TestHciSerialLink:
    """H4 串口与控制器的双向接线."""

    def test_guest_command_gets_response(self, hci_serial_link):
        """客机命令的完成事件写回串口接收缓冲区."""
        port, _link, _bridge = hci_serial_link
        packet = command(OP_READ_BD_ADDR)
        for byte in packet:
            port.write(UART_REG_TXDATA, bytes([byte]))
        expected = command_complete(OP_READ_BD_ADDR, b"\x00" + ADDRESS)
        assert _read_all(port, len(expected)) == expected

    def test_guest_acl_goes_to_link(self, hci_serial_link):
        """客机 ACL 数据写入链路."""
        port, fake, _bridge = hci_serial_link
        packet = acl_packet(0x0040, b"payload")
        for byte in packet:
            port.write(UART_REG_TXDATA, bytes([byte]))
        assert fake.sent == [packet]

    def test_link_acl_goes_to_guest(self, hci_serial_link):
        """链路到达的 ACL 数据改写句柄后写回串口."""
        port, fake, _bridge = hci_serial_link
        packet = acl_packet(0x0081, b"payload")
        fake.incoming.put(packet)
        assert _wait_delivery(port.drain_link_rx) == 1
        expected = acl_packet(0x0040, b"payload")
        assert _read_all(port, len(expected)) == expected

    def test_stop_closes_link(self, hci_serial_link):
        """停止接线时关闭链路并结束接收线程."""
        _port, fake, bridge = hci_serial_link
        bridge.stop()
        assert fake.is_closed


@pytest.fixture
def native_serial_bridge():
    """引擎发送环形缓冲区经 HCI 桥接与控制器相连的环境."""
    port = SerialPortUART(base=SERIAL_BASE, irq=SERIAL_PORT_IRQ)
    info = SerialPortInfo(port, FfiExtIrqCtx(), None)
    info.attach()
    bridge = HciSerialLink(port, FakeLink(), MinimalController(ADDRESS))
    try:
        yield info
    finally:
        bridge.stop()
        info.stop()


def test_native_serial_bridge_carries_command_and_response(
    native_serial_bridge,
):
    """引擎写入发送环形缓冲区的命令经桥接与 HCI 控制器得到响应."""
    info = native_serial_bridge
    info.ctx.ie = 0x2
    info.ctx.rx.ctrl = 0
    packet = command(OP_READ_BD_ADDR)
    buf = ctypes.cast(info.ctx.tx.buf, ctypes.POINTER(ctypes.c_uint8))
    for index, byte in enumerate(packet):
        buf[index] = byte
    ctypes.cast(
        info.ctx.tx.wr, ctypes.POINTER(ctypes.c_uint32)
    ).contents.value = len(packet)
    info.drain_tx()

    expected = command_complete(OP_READ_BD_ADDR, b"\x00" + ADDRESS)
    rx_len = ctypes.cast(
        info.ctx.rx.wr, ctypes.POINTER(ctypes.c_uint32)
    ).contents.value
    rx = ctypes.cast(info.ctx.rx.buf, ctypes.POINTER(ctypes.c_uint8))
    assert bytes(rx[index] for index in range(rx_len)) == expected


def _radio_config():
    # 不注册控制台串口时不启用加速执行, 本用例验证 Python 设备路径与链路的接线.
    cfg = make_test_config(uart_base=0)
    cfg.periph.spi_model = "fifo"
    cfg.periph.spi_devices = (
        SpiDevice(
            name="radio",
            compatible="atmel,at86rf233",
            cs=0,
            irq=RADIO_IRQ,
        ),
    )
    cfg.validate()
    return cfg


def _spi_transfer(spi, command: int, data: int | None = None) -> None:
    spi.write(SPI_MASTER_REG_CSMODE, bytes([SPI_MASTER_CSMODE_HOLD]))
    spi.write(SPI_MASTER_REG_TXDATA, bytes([command]))
    if data is not None:
        spi.write(SPI_MASTER_REG_TXDATA, bytes([data]))
    spi.write(SPI_MASTER_REG_CSMODE, bytes([SPI_MASTER_CSMODE_AUTO]))


def _write_frame(spi, psdu: bytes) -> None:
    spi.write(SPI_MASTER_REG_CSMODE, bytes([SPI_MASTER_CSMODE_HOLD]))
    spi.write(SPI_MASTER_REG_TXDATA, bytes([CMD_FB | CMD_WRITE]))
    spi.write(SPI_MASTER_REG_TXDATA, bytes([len(psdu) + 2]))
    for byte in psdu:
        spi.write(SPI_MASTER_REG_TXDATA, bytes([byte]))
    spi.write(SPI_MASTER_REG_CSMODE, bytes([SPI_MASTER_CSMODE_AUTO]))


@pytest.fixture
def radio_link(emu_factory):
    """SPI 射频经内存链路接线的环境."""
    emu = emu_factory(_radio_config())
    link = FakeLink()
    backend = attach_radio(emu, link)
    spi = emu.peripherals["spi"]
    radio = spi.slave(0)
    assert isinstance(radio, At86rf230)
    try:
        yield emu, link, backend, spi, radio
    finally:
        backend.stop()


class TestRadioLink:
    """SPI 射频与帧级链路的双向接线."""

    def test_link_frame_raises_radio_irq(self, radio_link):
        """链路到达帧进入射频并置接收完成中断."""
        _emu, fake, _backend, spi, radio = radio_link
        fake.incoming.put(b"\x41\x88\x01\x02")
        assert _wait_delivery(spi.drain_link_rx) == 1
        assert radio.irq_status & IRQ_TRX_END

    def test_radio_frame_goes_to_link(self, radio_link):
        """射频发送帧写入链路."""
        _emu, fake, _backend, spi, _radio = radio_link
        _spi_transfer(spi, CMD_REG | CMD_WRITE | RG_IRQ_MASK, IRQ_TRX_END)
        _write_frame(spi, b"\x41\x88abc")
        _spi_transfer(
            spi,
            CMD_REG | CMD_WRITE | RG_TRX_STATE,
            STATE_BUSY_TX,
        )
        assert fake.sent == [b"\x41\x88abc"]

    def test_attach_requires_radio(self, emu_factory):
        """没有射频时拒绝接线."""
        emu = emu_factory(make_test_config())
        with pytest.raises(RuntimeError):
            attach_radio(emu, FakeLink())


def _protocol_emulator(protocol: str) -> Emulator:
    endpoint = next(
        item for item in protocol_endpoints(protocol) if item.role == "tx"
    )
    return Emulator(endpoint_platform(endpoint, ram_mb=16))


def test_radio_link_does_not_retain_emulator():
    """射频链路不持有模拟器的强引用."""
    gc.disable()
    try:
        emu = _protocol_emulator("ieee802154")
        backend = attach_radio(emu, FakeLink())
        ref = weakref.ref(emu)
        del emu
        assert ref() is None
        backend.stop()
    finally:
        gc.enable()


def test_serial_link_does_not_retain_emulator():
    """串行链路不持有模拟器的强引用."""
    gc.disable()
    try:
        emu = _protocol_emulator("hci")
        link = attach_hci_serial(emu, FakeLink(), MinimalController(ADDRESS))
        ref = weakref.ref(emu)
        del emu
        assert ref() is None
        link.stop()
    finally:
        gc.enable()


def test_attach_protocol_link_returns_live_hci_bridge(tmp_path) -> None:
    """launch 必须持有 HCI 串口桥接对象, 否则串口回调会随对象回收失效."""
    emu = _protocol_emulator("hci")
    endpoint = protocol_endpoints("hci")[0]
    image = EndpointImage(
        os="linux",
        firmware=tmp_path / "firmware",
        kernel=tmp_path / "kernel",
        initrd=tmp_path / "initrd",
    )
    endpoint_launch = launch.EndpointLaunch(
        image=image,
        endpoint=endpoint,
        protocol="hci",
    )
    bridge = launch.attach_protocol_link(emu, FakeLink(), endpoint_launch)
    try:
        assert isinstance(bridge, HciSerialLink)
        assert endpoint.peer_mac != endpoint.mac
    finally:
        if bridge is not None:
            bridge.stop()
        emu.close()


def test_attach_protocol_link_uses_hci_wire_address(tmp_path) -> None:
    """HCI 控制器向客机报告的 BD_ADDR 采用小端字节序."""
    endpoint = protocol_endpoints("hci")[0]
    image = EndpointImage(
        os="linux",
        firmware=tmp_path / "firmware",
        kernel=tmp_path / "kernel",
        initrd=tmp_path / "initrd",
    )
    endpoint_launch = launch.EndpointLaunch(
        image=image,
        endpoint=endpoint,
        protocol="hci",
    )
    port = SerialPortUART(base=SERIAL_BASE, irq=SERIAL_PORT_IRQ)

    class _SerialHost:
        peripherals = {"serial": port}

        def request_host_service(self) -> None:
            pass

    bridge = launch.attach_protocol_link(
        _SerialHost(), FakeLink(), endpoint_launch
    )
    try:
        packet = command(OP_READ_BD_ADDR)
        for byte in packet:
            port.write(UART_REG_TXDATA, bytes([byte]))
        expected = command_complete(
            OP_READ_BD_ADDR, b"\x00" + endpoint.mac[::-1]
        )
        assert _read_all(port, len(expected)) == expected
    finally:
        if bridge is not None:
            bridge.stop()
