# SPDX-LICENSE-IDENTIFIER: MIT
"""多串口配置、设备装配、设备树与分路日志的用例."""

from __future__ import annotations

from pathlib import Path
import threading

import libfdt
import pytest

from pyremu.emulator import Emulator
from pyremu.lib import native_available
from pyremu.peripheral.consts import UART_IRQ
from pyremu.platform import ChipPeripheralConfig, PlatformConfig, UartConfig
from pyremu.termio import TerminalHooks, TerminalIO
from pyremu.utils import dev_tree
from tests.conftest import make_test_config

TWO_UART_DTS = """
{
    #address-cells = <1>;
    #size-cells = <1>;
    memory@80000000 {
        device_type = "memory";
        reg = <0x80000000 0x20000000>;
    };
    soc {
        #address-cells = <1>;
        #size-cells = <1>;
        ranges;
        serial@10000000 {
            compatible = "sifive,uart0";
            interrupts = <1>;
            reg = <0x10000000 0x1000>;
        };
        serial@10001000 {
            compatible = "sifive,uart0";
            interrupts = <2>;
            reg = <0x10001000 0x1000>;
        };
    };
};
"""


def test_chip_dts_multiple_uarts_enter_config() -> None:
    chip = dev_tree.parse_chip_dts_text(TWO_UART_DTS)
    assert chip.periph.uart == dev_tree.DtRegion(0x1000_0000, 0x1000)
    assert chip.periph.extra_uarts == (dev_tree.DtRegion(0x1000_1000, 0x1000),)
    assert chip.irq_vec.uart == 1
    assert chip.irq_vec.extra_uarts == (2,)
    periph = ChipPeripheralConfig.from_chip(chip)
    assert periph.uart_base == 0x1000_0000
    assert periph.uart_irq == 1
    assert periph.extra_uarts == (
        UartConfig(base=0x1000_1000, irq=2, name="uart1"),
    )


def test_platform_config_roundtrip_extra_uarts(tmp_path: Path) -> None:
    config = make_test_config(
        extra_uarts=(UartConfig(base=0x1000_5000, irq=6, name="uart1"),)
    )
    data = config.to_dict()
    loaded = PlatformConfig.from_dict(data)
    assert loaded.periph.extra_uarts == config.periph.extra_uarts


def test_multiple_uarts_registered_with_distinct_regions() -> None:
    config = make_test_config(
        extra_uarts=(UartConfig(base=0x1000_5000, irq=6, name="uart1"),)
    )
    emu = Emulator(config)
    try:
        uarts = emu.peripherals.uarts
        assert [name for name, _ in uarts] == ["uart", "uart1"]
        first = emu.peripherals.get("uart")
        second = emu.peripherals.get("uart1")
        assert first.base_addr == 0x1000_0000
        assert second.base_addr == 0x1000_5000
        assert (first.uart_index, second.uart_index) == (0, 1)
        assert (int(first.irq), second.irq) == (int(UART_IRQ), 6)
        assert emu.bus.is_device_addr(0x1000_0000)
        assert emu.bus.is_device_addr(0x1000_5000)
        ports = emu._dtb_uarts()
        assert (ports[0].base, ports[0].is_console) == (0x1000_0000, True)
        assert (ports[1].base, ports[1].is_console) == (0x1000_5000, False)
    finally:
        emu.close()


def test_first_uart_missing_leaves_console_absent() -> None:
    config = make_test_config(
        uart_base=0,
        extra_uarts=(UartConfig(base=0x1000_5000, irq=6, name="uart1"),),
    )
    emu = Emulator(config)
    try:
        assert emu.peripherals.get("uart") is None
        assert emu.peripherals.get("uart1") is not None
        assert emu.peripherals.console is None
    finally:
        emu.close()


def test_hart_logs_are_split_per_uart(tmp_path: Path) -> None:
    config = make_test_config(
        harts_num=1,
        extra_uarts=(UartConfig(base=0x1000_5000, irq=6, name="uart1"),),
    )
    emu = Emulator(config)
    try:
        emu.peripherals.set_hart_log_dir(str(tmp_path))
        emu.harts[0].mem_write_phy(0x1000_0000, b"a")
        emu.harts[0].mem_write_phy(0x1000_5000, b"b")
        for _name, uart in emu.peripherals.uarts:
            uart.close_logs()
        assert (tmp_path / "hart0-uart0.log").read_text() == "a"
        assert (tmp_path / "hart0-uart1.log").read_text() == "b"
    finally:
        emu.close()


def test_single_uart_keeps_legacy_log_name(tmp_path: Path) -> None:
    emu = Emulator(make_test_config(harts_num=1))
    try:
        emu.peripherals.set_hart_log_dir(str(tmp_path))
        emu.harts[0].mem_write_phy(0x1000_0000, b"s")
        emu.peripherals.get("uart").close_logs()
        assert (tmp_path / "hart0.log").read_text() == "s"
        assert not (tmp_path / "hart0-uart0.log").exists()
    finally:
        emu.close()


def test_dtb_has_serial_nodes_and_aliases_for_all_uarts() -> None:
    config = make_test_config(
        extra_uarts=(UartConfig(base=0x1000_5000, irq=6, name="uart1"),)
    )
    emu = Emulator(config)
    try:
        blob = emu.build_default_dtb()
        fdt = libfdt.Fdt(blob)
        assert fdt.path_offset("/soc/serial@10000000") >= 0
        assert fdt.path_offset("/soc/serial@10005000") >= 0
        aliases = fdt.path_offset("/aliases")
        assert fdt.getprop(aliases, "serial0").as_str() == (
            "/soc/serial@10000000"
        )
        assert fdt.getprop(aliases, "serial1").as_str() == (
            "/soc/serial@10005000"
        )
        chosen = fdt.path_offset("/chosen")
        assert fdt.getprop(chosen, "stdout-path").as_str() == (
            "/soc/serial@10000000"
        )
    finally:
        emu.close()


def _lui(rd: int, imm20: int) -> int:
    return ((imm20 & 0xFFFFF) << 12) | (rd << 7) | 0x37


def _sb(rs1: int, rs2: int, imm: int) -> int:
    imm12 = imm & 0xFFF
    return (
        ((imm12 >> 5) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | ((imm12 & 0x1F) << 7)
        | 0x23
    )


def test_second_uart_write_via_python_step() -> None:
    config = make_test_config(
        extra_uarts=(UartConfig(base=0x1000_5000, irq=6, name="uart1"),)
    )
    emu = Emulator(config)
    try:
        code = _lui(10, 0x10005).to_bytes(4, "little") + _sb(
            10, 11, 0
        ).to_bytes(4, "little")
        emu.bus.write(0x8000_0000, code)
        hart = emu.harts[0]
        hart.pc = 0x8000_0000
        hart.gprs[11] = ord("B")
        emu.step()
        emu.step()
        assert emu.peripherals.get("uart").tx_data() == b""
        assert emu.peripherals.get("uart1").tx_data() == b"B"
    finally:
        emu.close()


def test_second_uart_mmio_falls_back_to_python_in_native() -> None:
    if not native_available():
        pytest.skip("native 加速库不可用")
    config = make_test_config(
        extra_uarts=(UartConfig(base=0x1000_5000, irq=6, name="uart1"),)
    )
    emu = Emulator(config)
    try:
        emu._termio = TerminalIO(
            emu.peripherals.get("uart"),
            threading.Event(),
            hooks=TerminalHooks(
                ext_irq=emu._native_ext_irq,
                on_irq=emu.interrupts.sink,
            ),
        )
        emu._init_for_speedup_lib()
        assert emu._native.hart_states is not None
        code = _lui(10, 0x10005).to_bytes(4, "little") + _sb(
            10, 11, 0
        ).to_bytes(4, "little")
        emu.bus.write(0x8000_0000, code)
        hart = emu.harts[0]
        hart.pc = 0x8000_0000
        hart.gprs[11] = ord("B")
        emu.add_breakpoint(0x8000_0008)
        emu.run(timeout=2, yield_every=0)
        assert hart.pc == 0x8000_0008
        assert emu.peripherals.get("uart").tx_data() == b""
        assert emu.peripherals.get("uart1").tx_data() == b"B"
    finally:
        emu.close()
