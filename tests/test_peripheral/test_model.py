"""外设两层模型、运行时后端与驱动源码常量比对的用例."""

from __future__ import annotations

from pathlib import Path

import libfdt
import pytest

from pyremu.emulator import Emulator
from pyremu.peripheral.boot_addr import BootAddrModel
from pyremu.peripheral.crng import CRNGModel
from pyremu.peripheral.gpio import GPIO, GPIOModel
from pyremu.peripheral.i2c import I2C, I2CModel
from pyremu.peripheral.model import (
    CDefineResolver,
    Event,
    ModelDevice,
    ModelValidationError,
    PeripheralModel,
    PeripheralModelLoader,
    Register,
    RegisterBank,
    RegisterField,
    RegisterFieldMap,
    RegisterFieldState,
    Switch,
    Update,
)
from pyremu.peripheral.power_ctrl import PowerCtrlModel
from pyremu.peripheral.spi.master import SPIMasterModel
from pyremu.peripheral.spi.simple import SimpleSPIModel
from pyremu.peripheral.uart.device import UARTModel
from pyremu.peripheral.uart.serial_port import SerialPortModel
from pyremu.peripheral.watchdog import WatchdogModel
from pyremu.platform import MmioSlot
from pyremu.utils.file_ops import (
    ACCESS_READ_ONLY,
    ACCESS_READ_WRITE,
    ACCESS_WRITE_ONLY,
)
from tests.conftest import make_test_config

ROOT = Path(__file__).resolve().parents[2]
UART_HEADER = (
    ROOT
    / "vendor"
    / "freedom-u540-c000-bootloader"
    / "sifive"
    / "devices"
    / "uart.h"
)
SPI_HEADER = UART_HEADER.with_name("spi.h")
SIFIVE_UART_DRIVER = (
    ROOT / "bsp" / "os" / "linux" / "drivers" / "tty" / "serial" / "sifive.c"
)


class TupleModel(PeripheralModel):
    """由测试用例直接给出原语列表的语义模型."""

    name = "sample"
    description = "测试模型"

    def __init__(self, **parts: object) -> None:
        self._parts = parts

    def registers(self) -> tuple[Register, ...]:
        return self._parts.get("registers", ())

    def fields(self) -> tuple[RegisterField, ...]:
        return self._parts.get("fields", ())

    def field_maps(self) -> tuple[RegisterFieldMap, ...]:
        return self._parts.get("field_maps", ())

    def switches(self) -> tuple[Switch, ...]:
        return self._parts.get("switches", ())

    def updates(self) -> tuple[Update, ...]:
        return self._parts.get("updates", ())

    def events(self) -> tuple[Event, ...]:
        return self._parts.get("events", ())


def _sample_model() -> TupleModel:
    return TupleModel(
        registers=(
            Register("ctrl", 0x00, write_mask=0xFF, reset=0x01),
            Register("status", 0x04, access=ACCESS_READ_ONLY, reset=0x5),
            Register("count", 0x08, reset=0x10),
            Register("cmd", 0x0C, access=ACCESS_WRITE_ONLY),
        ),
        fields=(
            RegisterField("mode", "ctrl", 0, 2),
            RegisterField("enabled", "ctrl", 2, 1),
            RegisterField("granularity", "ctrl", 4, 2),
            RegisterField("status_bit", "status", 0, 1, ACCESS_READ_ONLY),
            RegisterField("count_value", "count", 0, 32),
        ),
        field_maps=(RegisterFieldMap("granularity", ((1, 1), (2, 4), (3, 8))),),
        switches=(
            Switch(
                "enable",
                RegisterFieldState("enabled", 1),
                RegisterFieldState("enabled", 0),
                RegisterFieldState("enabled", 1),
            ),
        ),
        updates=(
            Update(
                "mode_to_granularity",
                (RegisterFieldState("mode", 3),),
                (RegisterFieldState("granularity", 3),),
            ),
        ),
        events=(
            Event(
                "done",
                RegisterFieldState("status_bit", 1),
                RegisterFieldState("enabled", 1),
                RegisterFieldState("enabled", 1),
                RegisterFieldState("enabled", 0),
                RegisterFieldState("status_bit", 0),
                3,
            ),
        ),
    )


class TestPrimitiveSemantics:
    def test_register_value_mask_uses_width_or_override(self) -> None:
        assert Register("r", 0).value_mask == 0xFFFF_FFFF
        assert Register("r", 0, width=2).value_mask == 0xFFFF
        assert Register("r", 0, write_mask=0x3).value_mask == 0x3

    def test_field_map_decode_and_encode(self) -> None:
        field_map = RegisterFieldMap("f", ((1, 1), (2, 4), (3, 8)))
        assert field_map.decode(2) == 4
        assert field_map.decode(9) == 9
        assert field_map.encode(8) == 3
        assert field_map.encode(7) == 7

    def test_switch_requires_enable_and_rejects_disable(self) -> None:
        switch = Switch(
            "s",
            RegisterFieldState("en", 1),
            RegisterFieldState("en", 0),
            RegisterFieldState("en", 1),
        )
        assert switch.is_enabled({"en": 1})
        assert not switch.is_enabled({"en": 0})
        assert not switch.is_enabled({"en": 2})

    def test_event_requires_all_conditions(self) -> None:
        event = Event(
            "e",
            RegisterFieldState("flag", 1),
            RegisterFieldState("active", 1),
            RegisterFieldState("enable", 1),
            RegisterFieldState("enable", 0),
            RegisterFieldState("clear", 1),
            2,
        )
        state = {"flag": 1, "active": 1, "enable": 1, "clear": 0}
        assert event.is_asserted(state)
        assert not event.is_asserted({**state, "flag": 0})
        assert not event.is_asserted({**state, "active": 0})
        assert not event.is_asserted({**state, "enable": 0})
        assert not event.is_asserted({**state, "clear": 1})


class TestModelValidation:
    @pytest.mark.parametrize(
        "model",
        [
            GPIOModel(),
            SimpleSPIModel(),
            SPIMasterModel(),
            UARTModel(),
            SerialPortModel(),
            I2CModel(),
            CRNGModel(),
            PowerCtrlModel(),
            BootAddrModel(2),
            WatchdogModel(2),
        ],
    )
    def test_device_models_are_consistent(
        self,
        model: PeripheralModel,
    ) -> None:
        model.validate()
        assert model.to_dict()["name"] == model.name

    def test_register_overlap_is_rejected(self) -> None:
        model = TupleModel(
            registers=(Register("a", 0, width=4), Register("b", 2, width=4))
        )
        with pytest.raises(ModelValidationError, match="地址区间重叠"):
            model.validate()

    def test_field_beyond_register_is_rejected(self) -> None:
        model = TupleModel(
            registers=(Register("a", 0, width=1),),
            fields=(RegisterField("f", "a", 7, 2),),
        )
        with pytest.raises(ModelValidationError, match="超出寄存器"):
            model.validate()

    def test_overlapping_fields_are_rejected(self) -> None:
        model = TupleModel(
            registers=(Register("a", 0),),
            fields=(
                RegisterField("f", "a", 0, 4),
                RegisterField("g", "a", 3, 2),
            ),
        )
        with pytest.raises(ModelValidationError, match="重叠"):
            model.validate()

    def test_unknown_state_field_is_rejected(self) -> None:
        model = TupleModel(
            registers=(Register("a", 0),),
            switches=(
                Switch(
                    "s",
                    RegisterFieldState("missing", 1),
                    RegisterFieldState("missing", 0),
                    RegisterFieldState("missing", 1),
                ),
            ),
        )
        with pytest.raises(ModelValidationError, match="未定义字段"):
            model.validate()

    def test_readonly_action_is_rejected(self) -> None:
        model = TupleModel(
            registers=(
                Register("a", 0),
                Register("b", 4, access=ACCESS_READ_ONLY),
            ),
            fields=(RegisterField("f", "b", 0, 1, ACCESS_READ_ONLY),),
            updates=(
                Update(
                    "u",
                    (RegisterFieldState("f", 1),),
                    (RegisterFieldState("f", 0),),
                ),
            ),
        )
        with pytest.raises(ModelValidationError, match="只读字段"):
            model.validate()

    def test_invalid_field_map_key_is_rejected(self) -> None:
        model = TupleModel(
            registers=(Register("a", 0),),
            fields=(RegisterField("f", "a", 0, 1),),
            field_maps=(RegisterFieldMap("f", ((2, 1),)),),
        )
        with pytest.raises(ModelValidationError, match="超出字段"):
            model.validate()


class TestRegisterBank:
    def test_plain_read_write_and_width_truncation(self) -> None:
        bank = RegisterBank(_sample_model())
        bank.write(0x08, b"\x78\x56\x34\x12")
        assert bank.read(0x08, 4) == b"\x78\x56\x34\x12"
        assert bank.read(0x08, 2) == b"\x78\x56"
        assert bank.read(0x24, 4) == b"\x00" * 4
        assert bank.read(0x00, 0) == b""

    def test_write_mask_and_read_only_register(self) -> None:
        bank = RegisterBank(_sample_model())
        bank.write(0x00, b"\xff\xff\xff\xff")
        assert bank.stored_value("ctrl") == 0xFF
        bank.write(0x04, b"\x00")
        assert bank.stored_value("status") == 0x5
        bank.write(0x0C, b"\xaa")
        assert bank.stored_value("cmd") == 0xAA
        assert bank.read(0x0C, 4) == b"\x00" * 4

    def test_field_map_and_update_rule(self) -> None:
        bank = RegisterBank(_sample_model())
        bank.set_field("granularity", 8)
        assert bank.field_value("granularity") == 8
        assert bank.stored_value("ctrl") & 0x30 == 0x30
        bank.write(0x00, b"\x03")
        assert bank.field_value("mode") == 3
        assert bank.field_value("granularity") == 8
        with pytest.raises(ValueError, match="超出位宽"):
            bank.set_field("mode", 4)

    def test_switch_and_event_evaluation(self) -> None:
        bank = RegisterBank(_sample_model())
        assert not bank.switch_enabled("enable")
        bank.write(0x00, b"\x04")
        assert bank.switch_enabled("enable")
        assert bank.event_asserted("done")
        assert bank.irq_level(3)
        assert not bank.irq_level(4)
        bank.write(0x00, b"\x00")
        assert not bank.event_asserted("done")

    def test_hooks_override_read_and_write(self) -> None:
        bank = RegisterBank(_sample_model())
        bank.set_read_hook("status", lambda: 0x7)
        assert bank.read(0x04, 4) == b"\x07\x00\x00\x00"
        bank.set_read_hook("status", None)
        assert bank.read(0x04, 4) == b"\x05\x00\x00\x00"
        bank.set_write_hook("count", lambda value, previous: previous + 1)
        bank.write(0x08, b"\x99\x00\x00\x00")
        assert bank.stored_value("count") == 0x11
        bank.set_write_hook("count", lambda value, previous: None)
        bank.write(0x08, b"\x99\x00\x00\x00")
        assert bank.stored_value("count") == 0x11

    def test_snapshot_roundtrip_and_mismatch(self) -> None:
        bank = RegisterBank(_sample_model())
        bank.write(0x08, b"\x78\x56\x34\x12")
        state = bank.snapshot_state()
        other = RegisterBank(_sample_model())
        other.restore_state(state)
        assert other.snapshot_state() == state
        with pytest.raises(ValueError, match="名称与模型不一致"):
            other.restore_state({"registers": {"ctrl": 1}})


class TestDriverSourceConformance:
    def test_uart_model_matches_sifive_header_and_driver(self) -> None:
        header = CDefineResolver(UART_HEADER.read_text()).resolve()
        driver = CDefineResolver(SIFIVE_UART_DRIVER.read_text()).resolve()
        model = UARTModel()
        offsets = {
            "txdata": "UART_REG_TXFIFO",
            "rxdata": "UART_REG_RXFIFO",
            "txctrl": "UART_REG_TXCTRL",
            "rxctrl": "UART_REG_RXCTRL",
            "ie": "UART_REG_IE",
            "ip": "UART_REG_IP",
            "div": "UART_REG_DIV",
        }
        for register, macro in offsets.items():
            assert model.register_named(register).offset == header[macro]
        driver_offsets = {
            "txdata": "SIFIVE_SERIAL_TXDATA_OFFS",
            "rxdata": "SIFIVE_SERIAL_RXDATA_OFFS",
            "txctrl": "SIFIVE_SERIAL_TXCTRL_OFFS",
            "rxctrl": "SIFIVE_SERIAL_RXCTRL_OFFS",
            "ie": "SIFIVE_SERIAL_IE_OFFS",
            "ip": "SIFIVE_SERIAL_IP_OFFS",
            "div": "SIFIVE_SERIAL_DIV_OFFS",
        }
        for register, macro in driver_offsets.items():
            assert model.register_named(register).offset == driver[macro]
        for field_name, prefix in (
            ("txctrl_txen", "SIFIVE_SERIAL_TXCTRL_TXEN"),
            ("txctrl_nstop", "SIFIVE_SERIAL_TXCTRL_NSTOP"),
            ("txctrl_txcnt", "SIFIVE_SERIAL_TXCTRL_TXCNT"),
            ("rxctrl_rxen", "SIFIVE_SERIAL_RXCTRL_RXEN"),
            ("rxctrl_rxcnt", "SIFIVE_SERIAL_RXCTRL_RXCNT"),
            ("ie_txwm", "SIFIVE_SERIAL_IE_TXWM"),
            ("ie_rxwm", "SIFIVE_SERIAL_IE_RXWM"),
            ("ip_txwm", "SIFIVE_SERIAL_IP_TXWM"),
            ("ip_rxwm", "SIFIVE_SERIAL_IP_RXWM"),
        ):
            field = model.field_named(field_name)
            shift = driver[f"{prefix}_SHIFT"]
            mask = driver[f"{prefix}_MASK"] >> shift
            assert field.bit_offset == shift
            assert field.width == mask.bit_length()

    def test_spi_master_model_matches_sifive_header(self) -> None:
        header = CDefineResolver(SPI_HEADER.read_text()).resolve()
        model = SPIMasterModel()
        offsets = {
            "sckdiv": "SPI_REG_SCKDIV",
            "sckmode": "SPI_REG_SCKMODE",
            "csid": "SPI_REG_CSID",
            "csdef": "SPI_REG_CSDEF",
            "csmode": "SPI_REG_CSMODE",
            "fmt": "SPI_REG_FMT",
            "txdata": "SPI_REG_TXFIFO",
            "rxdata": "SPI_REG_RXFIFO",
            "txmark": "SPI_REG_TXCTRL",
            "rxmark": "SPI_REG_RXCTRL",
            "fctrl": "SPI_REG_FCTRL",
            "ffmt": "SPI_REG_FFMT",
            "ie": "SPI_REG_IE",
            "ip": "SPI_REG_IP",
        }
        for register, macro in offsets.items():
            assert model.register_named(register).offset == header[macro]
        assert (
            1 << model.field_named("sckmode_pha").bit_offset
            == header["SPI_SCK_PHA"]
        )
        assert (
            1 << model.field_named("sckmode_pol").bit_offset
            == header["SPI_SCK_POL"]
        )
        assert (
            1 << model.field_named("ip_txwm").bit_offset
            == header["SPI_IP_TXWM"]
        )
        assert (
            1 << model.field_named("ip_rxwm").bit_offset
            == header["SPI_IP_RXWM"]
        )

    def test_c_define_resolver_handles_aliases(self) -> None:
        defines = CDefineResolver(
            "#define BASE 0x10\n"
            "#define NEXT (BASE + 2UL)\n"
            "#define MASK(x) ((x) & 0x3)\n"
            "#define BROKEN MISSING + 1\n"
        ).resolve()
        assert defines["BASE"] == 0x10
        assert defines["NEXT"] == 0x12
        assert "MASK" not in defines
        assert "BROKEN" not in defines


class TestDeviceSnapshots:
    def test_gpio_snapshot_roundtrip(self) -> None:
        gpio = GPIO(pin_count=8)
        gpio.set_port(0x0F)
        gpio.write(0x04, b"\x0f")
        gpio.write(0x08, b"\x30")
        gpio.write(0x0C, b"\xa4")
        state = gpio.snapshot_state()
        restored = GPIO(pin_count=8)
        restored.restore_state(state)
        assert restored.snapshot_state() == state
        assert restored.read(0x00, 4) == gpio.read(0x00, 4)

    def test_i2c_snapshot_roundtrip(self) -> None:
        i2c = I2C()
        i2c.set_slave_data(0x30, 0x5A)
        i2c.write(0x0C, b"\x42")
        i2c.write(0x08, b"\x99")
        i2c.write(0x0C, b"\x30")
        i2c.write(0x00, b"\x02")
        state = i2c.snapshot_state()
        restored = I2C()
        restored.restore_state(state)
        assert restored.snapshot_state() == state
        assert restored.read(0x04, 4) == i2c.read(0x04, 4)


def test_access_modes_are_defined_in_file_ops() -> None:
    assert ACCESS_READ_WRITE == "rw"
    assert ACCESS_READ_ONLY == "ro"
    assert ACCESS_WRITE_ONLY == "wo"


MANUAL_MODEL = """name: manual_demo
description: 手册示例
registers:
  - name: ctrl
    offset: 0x00
    width: 4
    access: rw
    write_mask: 0xff
    reset: 0x01
  - name: status
    offset: 0x04
    width: 4
    access: rw
    reset: 0
  - name: data
    offset: 0x08
    width: 4
    access: rw
    write_mask: 0xff
fields:
  - {name: en, register: ctrl, bit_offset: 0, width: 1}
  - {name: scale, register: ctrl, bit_offset: 4, width: 2}
  - {name: flag, register: status, bit_offset: 0, width: 1}
  - {name: value, register: data, bit_offset: 0, width: 8}
field_maps:
  - field: scale
    map: {1: 1, 2: 4, 3: 8}
switches:
  - name: enable
    enable: {field: en, value: 1}
    disable: {field: en, value: 0}
    status: {field: en, value: 1}
events:
  - name: done
    happen: {field: flag, value: 1}
    active: {field: en, value: 1}
    enable: {field: en, value: 1}
    disable: {field: en, value: 0}
    clear: {field: flag, value: 0}
    irq_line: 7
"""


def test_manual_yaml_model_drives_generic_device(tmp_path: Path) -> None:
    path = tmp_path / "manual_demo.yml"
    path.write_text(MANUAL_MODEL, encoding="utf-8")
    model = PeripheralModelLoader().load(path)
    assert model.name == "manual_demo"
    irq_events: list[tuple[int, bool]] = []

    def record_irq(line: int, level: bool) -> None:
        irq_events.append((line, level))

    device = ModelDevice(model, base=0x2000, irq_sink=record_irq)
    device.write(0x00, b"\x21")
    assert device.bank.field_value("en") == 1
    assert device.bank.field_value("scale") == 4
    assert device.bank.switch_enabled("enable")
    device.write(0x04, b"\x01")
    assert device.bank.event_asserted("done")
    assert irq_events[-1] == (7, True)
    device.write(0x04, b"\x00")
    assert not device.bank.event_asserted("done")
    assert irq_events[-1] == (7, False)
    assert device.read(0x08, 4) == b"\x00" * 4
    snapshot = device.snapshot_state()
    restored = ModelDevice(model, base=0x2000)
    restored.restore_state(snapshot)
    assert restored.snapshot_state() == snapshot


def test_manual_yaml_model_rejects_inconsistent_spec(tmp_path: Path) -> None:
    path = tmp_path / "bad.yml"
    path.write_text(
        "name: bad\n"
        "registers:\n"
        "  - {name: ctrl, offset: 0x00, width: 4}\n"
        "fields:\n"
        "  - {name: too_wide, register: ctrl, bit_offset: 30, width: 4}\n",
        encoding="utf-8",
    )
    with pytest.raises(ModelValidationError, match="超出寄存器"):
        PeripheralModelLoader().load(path)


def test_manual_model_device_registers_and_dtb(tmp_path: Path) -> None:
    path = tmp_path / "manual_demo.yml"
    path.write_text(MANUAL_MODEL, encoding="utf-8")
    base = 0x1000_9000
    config = make_test_config()
    config.periph.slots = config.periph.slots + (
        MmioSlot(
            name="demo",
            kind="model_device",
            base=base,
            size=0x1000,
            irq=7,
            options=(
                ("model", str(path)),
                ("compatible", "vendor,demo"),
            ),
        ),
    )
    emu = Emulator(config)
    try:
        device = emu.peripherals.get("demo")
        assert isinstance(device, ModelDevice)
        emu.bus.write(base + 0x00, b"\x41")
        assert emu.bus.read(base + 0x00, 4) == b"\x41\x00\x00\x00"
        fdt = libfdt.Fdt(emu.build_default_dtb())
        node = fdt.path_offset(f"/soc/demo@{base:x}")
        assert node >= 0
        assert bytes(fdt.getprop(node, "compatible")) == b"vendor,demo\x00"
    finally:
        emu.close()
