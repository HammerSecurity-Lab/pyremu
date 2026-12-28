# SPDX-LICENSE-IDENTIFIER: MIT
"""端点平台的设备树与外设装配."""

from __future__ import annotations

from bsp.trig_proto.config.endpoint import EndpointConfig
from bsp.trig_proto.consts import (
    DEFAULT_ISA,
    DEFAULT_PMP_ENTRIES,
    DEFAULT_RAM_BASE,
    DEFAULT_RAM_MB,
    DEFAULT_ROM_BASE,
    DEFAULT_ROM_SIZE,
    DEFAULT_TIMER_FREQ,
    POWER_BASE,
)
from pyremu.basic_types import AddrRange
from pyremu.peripheral.consts import (
    RADIO_IRQ,
    SERIAL_PORT_IRQ,
    SPI_IRQ,
)
from pyremu.platform import (
    PeripheralConfig,
    PlatformConfig,
    PlatformParams,
    ReservedMemoryRequest,
    SpiDevice,
)


def configure_endpoint_peripherals(
    periph: PeripheralConfig,
    endpoint: EndpointConfig,
) -> None:
    """按端点配置启用 virtio-net, 串行外设串口与可选的 SPI 射频."""
    periph.configure_slot(
        "net0",
        base=endpoint.base,
        irq=endpoint.irq,
        options=(("mac", endpoint.mac),),
    )
    periph.configure_slot("net1", base=0)
    periph.power_base = POWER_BASE
    periph.configure_slot(
        "serial",
        base=endpoint.serial_base,
        irq=SERIAL_PORT_IRQ,
    )
    if endpoint.spi_base:
        periph.spi_base = endpoint.spi_base
        periph.spi_irq = SPI_IRQ
        periph.spi_model = "fifo"
        periph.spi_devices = (
            SpiDevice(
                name="radio",
                compatible="atmel,at86rf233",
                cs=0,
                irq=RADIO_IRQ,
            ),
        )
    else:
        periph.spi_base = 0
        periph.spi_devices = ()


def endpoint_platform_params(
    harts_num: int = 1,
    ram_mb: int = DEFAULT_RAM_MB,
    reserved_size: int | None = None,
) -> PlatformParams:
    """构造端点模拟器的平台参数."""
    base, default_size = PlatformConfig.default_firmware_reserved_range()
    return PlatformParams(
        harts_num=harts_num,
        ram=AddrRange(DEFAULT_RAM_BASE, ram_mb << 20),
        rom=AddrRange(DEFAULT_ROM_BASE, DEFAULT_ROM_SIZE),
        timebase_freq=DEFAULT_TIMER_FREQ,
        pmp_entries=DEFAULT_PMP_ENTRIES,
        isa=DEFAULT_ISA,
        reserved_memory=(
            ReservedMemoryRequest(
                name="firmware",
                base=base,
                size=default_size if reserved_size is None else reserved_size,
                purpose="firmware",
            ),
        ),
    )


def endpoint_platform(
    endpoint: EndpointConfig,
    ram_mb: int = DEFAULT_RAM_MB,
) -> PlatformConfig:
    """按端点配置生成平台配置."""
    params = endpoint_platform_params(ram_mb=ram_mb)
    config = PlatformConfig.basic_machine()
    config.harts_num = params.harts_num
    config.ram_size = params.ram.size
    configure_endpoint_peripherals(config.periph, endpoint)
    config.reserved_memory_ranges = [
        (request.base, request.size) for request in params.reserved_memory or ()
    ]
    return config
