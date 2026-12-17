# SPDX-LICENSE-IDENTIFIER: MIT
"""带片选与收发 FIFO 的 SPI 主控制器测试."""

from __future__ import annotations

import struct

import libfdt
import pytest

from pyremu.peripheral.consts.spi import (
    SPI_MASTER_CSMODE_AUTO,
    SPI_MASTER_CSMODE_HOLD,
    SPI_MASTER_IP_RXWM,
    SPI_MASTER_IP_TXWM,
    SPI_MASTER_REG_CSID,
    SPI_MASTER_REG_CSMODE,
    SPI_MASTER_REG_IE,
    SPI_MASTER_REG_IP,
    SPI_MASTER_REG_RXDATA,
    SPI_MASTER_REG_RXMARK,
    SPI_MASTER_REG_TXDATA,
    SPI_MASTER_REG_TXMARK,
    SPI_MASTER_RXDATA_EMPTY,
)
from pyremu.peripheral.spi.at86rf230 import At86rf230
from pyremu.peripheral.spi.master import SpiMaster
from pyremu.platform import SpiDevice
from pyremu.utils.dev_tree.passes.pyremu.peripheral import common
from tests.conftest import make_test_config

SPI_BASE = 0x1000_1000
RADIO_IRQ = 13


class _Slave:
    def __init__(self) -> None:
        self.events: list[object] = []

    def select(self) -> None:
        self.events.append("select")

    def transfer(self, mosi: int) -> int:
        self.events.append(("transfer", mosi))
        return mosi ^ 0xFF

    def deselect(self) -> None:
        self.events.append("deselect")


class _IrqRecorder:
    def __init__(self) -> None:
        self.calls: list[tuple[int, bool]] = []

    def set_irq(self, irq: int, level: bool) -> None:
        self.calls.append((irq, level))


def _u32(spi: SpiMaster, offset: int) -> int:
    return int.from_bytes(spi.read(offset, 4), "little", signed=False)


class TestChipSelect:
    """片选模式与从设备回调."""

    def test_hold_selects_and_auto_deselects(self):
        spi = SpiMaster()
        slave = _Slave()
        spi.attach_slave(0, slave)
        spi.write(SPI_MASTER_REG_CSMODE, bytes([SPI_MASTER_CSMODE_HOLD]))
        assert slave.events == ["select"]
        spi.write(SPI_MASTER_REG_CSMODE, bytes([SPI_MASTER_CSMODE_AUTO]))
        assert slave.events == ["select", "deselect"]

    def test_hold_keeps_selection_across_bytes(self):
        spi = SpiMaster()
        slave = _Slave()
        spi.attach_slave(0, slave)
        spi.write(SPI_MASTER_REG_CSMODE, bytes([SPI_MASTER_CSMODE_HOLD]))
        spi.write(SPI_MASTER_REG_TXDATA, b"\x01")
        spi.write(SPI_MASTER_REG_TXDATA, b"\x02")
        assert slave.events == [
            "select",
            ("transfer", 0x01),
            ("transfer", 0x02),
        ]
        assert _u32(spi, SPI_MASTER_REG_RXDATA) == 0xFE

    def test_auto_selects_per_byte(self):
        spi = SpiMaster()
        slave = _Slave()
        spi.attach_slave(0, slave)
        spi.write(SPI_MASTER_REG_TXDATA, b"\x10")
        assert slave.events == ["select", ("transfer", 0x10), "deselect"]

    def test_switch_cs_releases_current_slave(self):
        spi = SpiMaster()
        first = _Slave()
        second = _Slave()
        spi.attach_slave(0, first)
        spi.attach_slave(1, second)
        spi.write(SPI_MASTER_REG_CSMODE, bytes([SPI_MASTER_CSMODE_HOLD]))
        spi.write(SPI_MASTER_REG_CSID, b"\x01")
        assert first.events == ["select", "deselect"]
        assert second.events == ["select"]


class TestFifoAndInterrupts:
    """接收 FIFO、水位与中断线."""

    def test_rxdata_empty_bit(self):
        spi = SpiMaster()
        assert _u32(spi, SPI_MASTER_REG_RXDATA) == SPI_MASTER_RXDATA_EMPTY

    def test_rx_watermark_interrupt(self):
        recorder = _IrqRecorder()
        spi = SpiMaster(plic=recorder, irq=12)
        slave = _Slave()
        spi.attach_slave(0, slave)
        spi.write(SPI_MASTER_REG_RXMARK, b"\x00")
        spi.write(SPI_MASTER_REG_TXDATA, b"\x01")
        assert _u32(spi, SPI_MASTER_REG_IP) & SPI_MASTER_IP_RXWM
        spi.write(SPI_MASTER_REG_IE, bytes([SPI_MASTER_IP_RXWM]))
        assert recorder.calls[-1] == (12, True)
        spi.read(SPI_MASTER_REG_RXDATA, 1)
        assert recorder.calls[-1] == (12, False)

    def test_tx_watermark_interrupt(self):
        recorder = _IrqRecorder()
        spi = SpiMaster(plic=recorder, irq=12)
        spi.write(SPI_MASTER_REG_TXMARK, b"\x01")
        spi.write(SPI_MASTER_REG_IE, bytes([SPI_MASTER_IP_TXWM]))
        assert recorder.calls[-1] == (12, True)

    def test_unattached_cs_returns_zero(self):
        spi = SpiMaster()
        spi.write(SPI_MASTER_REG_TXDATA, b"\x5a")
        assert _u32(spi, SPI_MASTER_REG_RXDATA) == 0x00

    @pytest.mark.parametrize("cs", [-1, 32])
    def test_invalid_chip_select_rejected(self, cs: int):
        spi = SpiMaster()
        with pytest.raises(ValueError):
            spi.attach_slave(cs, _Slave())


def _radio_config():
    cfg = make_test_config()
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


class TestSpiPlatform:
    """平台装配与设备树节点."""

    def test_radio_attached_to_chip_select(self, emu_factory):
        emu = emu_factory(_radio_config())
        spi = emu.peripherals["spi"]
        assert isinstance(spi, SpiMaster)
        assert isinstance(spi.slave(0), At86rf230)

    def test_dtb_controller_and_child(self, monkeypatch, emu_factory):
        monkeypatch.setattr(common, "PYREMU_AIA", False)
        cfg = _radio_config()
        emu = emu_factory(cfg)
        fdt = libfdt.Fdt(emu.build_default_dtb())
        node = fdt.path_offset(f"/soc/spi@{SPI_BASE:x}", libfdt.QUIET_NOTFOUND)
        assert node >= 0
        compatible = bytes(fdt.getprop(node, "compatible"))
        assert compatible == b"sifive,spi0\x00"
        cells = struct.unpack(
            ">II", bytes(fdt.getprop(node, "interrupts-extended"))
        )
        assert cells[1] == cfg.periph.spi_irq
        child = fdt.path_offset(
            f"/soc/spi@{SPI_BASE:x}/radio@0", libfdt.QUIET_NOTFOUND
        )
        assert child >= 0
        assert bytes(fdt.getprop(child, "compatible")) == (
            b"atmel,at86rf233\x00"
        )
        assert struct.unpack(">I", bytes(fdt.getprop(child, "reg"))) == (0,)
        irq_cells = struct.unpack(
            ">II",
            bytes(fdt.getprop(child, "interrupts-extended")),
        )
        assert irq_cells[1] == RADIO_IRQ
        assert fdt.path_offset("/soc/clock", libfdt.QUIET_NOTFOUND) >= 0

    def test_simple_model_rejects_slaves(self):
        cfg = make_test_config()
        cfg.periph.spi_devices = (SpiDevice("radio", "atmel,at86rf233", cs=0),)
        with pytest.raises(AssertionError):
            cfg.validate()
