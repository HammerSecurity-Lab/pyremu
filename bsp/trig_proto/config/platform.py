# SPDX-LICENSE-IDENTIFIER: MIT
"""端点平台的设备树与外设装配."""

from __future__ import annotations

from bsp.trig_proto.config.endpoint import EndpointConfig
from bsp.trig_proto.consts import (
    DEFAULT_RAM_MB,
    POWER_BASE,
)
from pyremu import configs_gen
from pyremu.peripheral.consts import (
    RADIO_IRQ,
    SERIAL_PORT_IRQ,
    SPI_IRQ,
)
from pyremu.platform import (
    PeripheralConfig,
    PlatformConfig,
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


def endpoint_platform(
    endpoint: EndpointConfig,
    ram_mb: int = DEFAULT_RAM_MB,
) -> PlatformConfig:
    """按端点配置生成平台配置."""
    config = PlatformConfig.basic_machine()
    config.harts_num = 1
    config.ram_size = ram_mb << 20
    configure_endpoint_peripherals(config.periph, endpoint)
    config.reserved_memory_ranges = [
        # 保留为固件区域
        (
            configs_gen.FW_RESERVED_MEM_BASE,
            configs_gen.FW_RESERVED_MEM_SIZE,
        )
    ]
    return config
