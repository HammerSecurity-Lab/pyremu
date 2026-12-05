# SPDX-LICENSE-IDENTIFIER: MIT
"""平台层的值类型: 中断模式、装配参数、外设配置与未提供模型的设备."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from pyremu import configs_gen
from pyremu.basic_types import AddrRange
from pyremu.peripheral.consts import (
    UART_IRQ,
    VIRTIO_BLK_IRQ,
    VIRTIO_NET_M_IRQ,
    VIRTIO_NET_S_IRQ,
    WATCHDOG_IRQ,
)


class InterruptMode(Enum):
    """中断子系统模式."""

    LEGACY = "legacy"  # CLINT 维持软件中断与时钟中断，PLIC 维持所有外部中断
    # CLINT 只提供 MTIP, IMSIC 提供 MSIP+MEIP+SEIP, APLIC 把有线中断转为 MSI
    AIA = "aia"


@dataclass(frozen=True)
class PlatformParams:
    """装配平台所需的取值, 按命令行、芯片设备树、configs_gen 的顺序取得."""

    harts_num: int
    ram: AddrRange
    rom: AddrRange
    timebase_freq: int
    pmp_entries: int
    isa: str  # 平台声明的扩展集合; 芯片设备树声明了扩展时取树中的声明.


@dataclass(frozen=True)
class UnsupportedDevice:
    """芯片设备树声明、但模拟器未提供模型的设备区间."""

    path: str
    compatible: str
    base: int
    size: int


@dataclass
class PeripheralConfig:
    """外设 MMIO 基址. 默认值由 mk/ 下的配置生成为 configs_gen."""

    uart_base: int = configs_gen.UART_BASE
    uart_irq: int = UART_IRQ  # 串口的中断源编号
    spi_base: int = configs_gen.SPI_BASE
    i2c_base: int = configs_gen.I2C_BASE
    gpio_base: int = configs_gen.GPIO_BASE
    clint_base: int = configs_gen.CLINT_BASE
    plic_base: int = configs_gen.PLIC_BASE
    virtio_blk_base: int = configs_gen.VIRTIO_BLK_BASE
    virtio_blk_irq: int = VIRTIO_BLK_IRQ  # 块设备的中断源编号
    # 宿主侧网卡: 中断由 S 模式接受
    virtio_net_s_base: int = configs_gen.VIRTIO_NET_S_BASE
    virtio_net_s_irq: int = VIRTIO_NET_S_IRQ  # 宿主侧网卡的中断源编号
    # 飞地侧网卡: 中断由 M 模式接受
    virtio_net_m_base: int = configs_gen.VIRTIO_NET_M_BASE
    virtio_net_m_irq: int = VIRTIO_NET_M_IRQ  # 飞地侧网卡的中断源编号
    watchdog_base: int = configs_gen.WATCHDOG_BASE
    watchdog_irq: int = WATCHDOG_IRQ  # 看门狗的中断源编号
    crng_base: int = configs_gen.CRNG_BASE
    power_base: int = configs_gen.POWER_BASE  # 关机与复位请求设备
    imsic_m_base: int = configs_gen.IMSIC_M_BASE
    imsic_s_base: int = configs_gen.IMSIC_S_BASE
    aplic_s_base: int = configs_gen.APLIC_S_BASE
    aplic_m_base: int = configs_gen.APLIC_M_BASE
    boot_addr_base: int = configs_gen.BOOT_REGS_ADDR
    boot_addr_size: int = configs_gen.BOOT_REGS_SIZE
    # 芯片设备树中声明、但本模拟器未提供模型的设备
    # (节点路径, compatible, 基址, 字节数). 由芯片设备树定义.
    unsupported_devices: tuple[UnsupportedDevice, ...] = ()
