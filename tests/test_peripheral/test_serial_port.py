# SPDX-LICENSE-IDENTIFIER: MIT
"""串行外设串口与设备树节点测试.

串行外设串口不承担控制台: 发送字节交给对端后端, 设备树中作为 serial1
出现, ``/chosen/stdout-path`` 仍指向控制台串口.
"""

from __future__ import annotations

import struct

import libfdt
import pytest

from pyremu.peripheral.consts import (
    SERIAL_PORT_IRQ,
    UART_IP_RXWM,
    UART_REG_IE,
    UART_REG_RXDATA,
    UART_REG_TXDATA,
    UART_RX_FIFO_SIZE,
)
from pyremu.peripheral.uart.serial_port import SerialPortUART
from pyremu.utils.dev_tree import UartPort
from pyremu.utils.dev_tree.passes.pyremu.peripheral import common
from tests.conftest import make_test_config

SERIAL_BASE = 0x1000_5000
CONSOLE_BASE = 0x1000_0000


class _IrqRecorder:
    def __init__(self) -> None:
        self.calls: list[tuple[int, bool]] = []

    def set_irq(self, irq: int, level: bool) -> None:
        self.calls.append((irq, level))


class TestSerialPortUART:
    """发送出口与接收缓冲区."""

    def test_tx_bytes_reach_sink_and_not_console(self, capsys):
        """发送字节交给对端, 不写标准输出."""
        received: list[int] = []
        port = SerialPortUART(
            base=SERIAL_BASE, irq=SERIAL_PORT_IRQ, tx_sink=received.append
        )
        port.write(UART_REG_TXDATA, b"\xa5")
        port.write(UART_REG_TXDATA, b"\x01")
        assert received == [0xA5, 0x01]
        assert capsys.readouterr().out == ""

    def test_unbound_sink_drops_bytes(self, capsys):
        """未绑定对端时丢弃发送字节, 不写标准输出."""
        port = SerialPortUART(base=SERIAL_BASE, irq=SERIAL_PORT_IRQ)
        port.write(UART_REG_TXDATA, b"\x5a")
        assert port.tx_data() == b"\x5a"
        assert capsys.readouterr().out == ""

    def test_preload_reports_accepted_bytes(self):
        """接收缓冲区按空余槽位接受, 返回实际接受的字节数."""
        port = SerialPortUART(base=SERIAL_BASE, irq=SERIAL_PORT_IRQ)
        data = bytes(range(UART_RX_FIFO_SIZE + 4))
        assert port.preload(data) == UART_RX_FIFO_SIZE
        assert port.preload(b"\x01") == 0

    def test_rx_room_notifier_fires_on_each_read(self):
        """每次读出字节都通知对端可以继续投递."""
        port = SerialPortUART(base=SERIAL_BASE, irq=SERIAL_PORT_IRQ)
        calls: list[int] = []
        port.set_rx_room_notifier(lambda: calls.append(1))
        port.preload(bytes(range(UART_RX_FIFO_SIZE)))
        assert calls == []
        assert port.read(UART_REG_RXDATA, 1) == b"\x00"
        assert calls == [1]

    def test_rx_irq_follows_fifo_and_enable(self):
        """接收中断线由缓冲区占用与使能位共同决定."""
        recorder = _IrqRecorder()
        port = SerialPortUART(
            base=SERIAL_BASE,
            irq=SERIAL_PORT_IRQ,
            plic=recorder,
        )
        port.write(UART_REG_IE, bytes([UART_IP_RXWM]))
        port.preload(b"a")
        assert recorder.calls[-1] == (SERIAL_PORT_IRQ, True)
        assert port.read(UART_REG_RXDATA, 1) == b"a"
        assert recorder.calls[-1] == (SERIAL_PORT_IRQ, False)


class TestSerialPortDeviceTree:
    """串行外设串口的节点与别名."""

    @pytest.fixture(autouse=True)
    def _legacy_cells(self, monkeypatch) -> None:
        """本类按 legacy 的中断单元数校验."""
        monkeypatch.setattr(common, "PYREMU_AIA", False)

    def _config(self):
        cfg = make_test_config()
        cfg.periph.configure_slot(
            "serial", base=SERIAL_BASE, irq=SERIAL_PORT_IRQ
        )
        cfg.validate()
        return cfg

    def test_device_registered(self, emu_factory):
        """槽位创建 SerialPortUART 实例."""
        emu = emu_factory(self._config(), bootargs="console=ttySIF0")
        assert isinstance(emu.peripherals["serial"], SerialPortUART)

    def test_node_and_alias_present(self, emu_factory):
        """节点与 serial1 别名存在, 控制台仍为 serial0."""
        emu = emu_factory(self._config(), bootargs="console=ttySIF0")
        fdt = libfdt.Fdt(emu.build_default_dtb())
        node = fdt.path_offset(
            f"/soc/serial@{SERIAL_BASE:x}", libfdt.QUIET_NOTFOUND
        )
        assert node >= 0
        compatible = bytes(fdt.getprop(node, "compatible"))
        assert compatible == b"sifive,uart0\x00"
        addr_hi, addr_lo, _size_hi, _size_lo = struct.unpack(
            ">IIII", bytes(fdt.getprop(node, "reg"))
        )
        assert (addr_hi << 32) | addr_lo == SERIAL_BASE
        cells = struct.unpack(
            ">II", bytes(fdt.getprop(node, "interrupts-extended"))
        )
        assert cells[1] == SERIAL_PORT_IRQ
        aliases = fdt.path_offset("/aliases")
        assert bytes(fdt.getprop(aliases, "serial1")) == (
            f"/soc/serial@{SERIAL_BASE:x}\x00".encode()
        )
        assert bytes(fdt.getprop(aliases, "serial0")) == (
            f"/soc/serial@{CONSOLE_BASE:x}\x00".encode()
        )
        chosen = fdt.path_offset("/chosen")
        assert bytes(fdt.getprop(chosen, "stdout-path")) == (
            f"/soc/serial@{CONSOLE_BASE:x}\x00".encode()
        )

    def test_disabled_slot_has_no_node(self, emu_factory):
        """基址取 0 时不生成节点."""
        cfg = make_test_config()
        cfg.periph.configure_slot("serial", base=0)
        cfg.validate()
        emu = emu_factory(cfg)
        fdt = libfdt.Fdt(emu.build_default_dtb())
        assert (
            fdt.path_offset(
                f"/soc/serial@{SERIAL_BASE:x}", libfdt.QUIET_NOTFOUND
            )
            < 0
        )

    def test_uart_port_is_exposed_by_default(self):
        """UartPort 默认进入设备树且不作为控制台."""
        port = UartPort(base=SERIAL_BASE, irq=SERIAL_PORT_IRQ)
        assert port.is_exposed
        assert not port.is_console
