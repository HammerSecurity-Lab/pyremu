# SPDX-LICENSE-IDENTIFIER: MIT
"""平台层的设备装配 — 按平台配置创建外设并注册到总线.

其余包只经本模块取得设备, 不直接导入外设的构造逻辑.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from pyremu.memory.bus import Bus, Device
from pyremu.peripheral import (
    BootAddrReg,
    CRNG,
    GPIO,
    I2C,
    PowerCtrl,
    SPI,
    UART,
    VirtIOBlock,
    VirtIONet,
)
from pyremu.peripheral.power_ctrl import PowerRequest
from pyremu.peripheral.virtio_net import (
    DEFAULT_VIRTIO_NET_M_MAC,
    DEFAULT_VIRTIO_NET_S_MAC,
)
from pyremu.peripheral.watchdog import HartWatchdog
from pyremu.platform.config import PlatformConfig


@dataclass(slots=True)
class DeviceBuildContext:
    """装配外设所需的共享对象与回调.

    int_ctrl 为当前模式下的有线中断路由目标: legacy 模式为 PLIC, AIA 模式为
    APLIC. irq_sink 为设备中断投递目标; stop_flag 与 wake_event 供关机请求设备
    通知执行循环.
    """

    config: PlatformConfig
    bus: Bus
    int_ctrl: Any
    irq_sink: Any
    stop_flag: Any
    wake_event: Any
    mem_read: Callable[[int, int], bytes]
    mem_write: Callable[[int, bytes], None]


def stop_request(devices: Mapping[str, Device]) -> PowerRequest | None:
    """返回关机与复位请求设备置位的请求; 未注册该设备或未置位时返回 None.

    执行命令与执行循环经本函数查询设备是否要求停止执行.
    """
    ctrl = devices.get("power_ctrl")
    if ctrl is None:
        return None
    return ctrl.request


def _create_virtio_net(
    ctx: DeviceBuildContext,
    base: int,
    irq: int,
    mac: bytes,
) -> VirtIONet:
    """按 MMIO 基址、中断源编号与 MAC 创建 virtio-net 并注册到总线.

    主存访问路径取自 MainMem 而不取 Bus: Bus 持有该设备, 设备再持有 Bus 的
    绑定方法会使二者之间形成环形引用, 见 Bus.main_mem.
    """
    net = VirtIONet(
        mem_read=ctx.mem_read,
        mem_write=ctx.mem_write,
        mac=mac,
        irq_sink=(irq, ctx.irq_sink),
    )
    ctx.bus.add_device(base, net)
    return net


def build_peripherals(ctx: DeviceBuildContext) -> dict[str, Device]:
    """按平台配置创建并注册全部外设, 返回设备名到实例的映射.

    基址取 0 的设备跳过; 消费的键与 SetupOps 的公开字段一一对应.
    """
    cfg = ctx.config
    p = cfg.periph
    devices: dict[str, Device] = {}

    if p.uart_base:
        uart = UART(base=p.uart_base, plic=ctx.int_ctrl, irq=p.uart_irq)
        ctx.bus.add_device(p.uart_base, uart)
        devices["uart"] = uart
    if p.spi_base:
        spi = SPI(base=p.spi_base)
        ctx.bus.add_device(p.spi_base, spi)
        devices["spi"] = spi
    if p.i2c_base:
        i2c = I2C(base=p.i2c_base)
        ctx.bus.add_device(p.i2c_base, i2c)
        devices["i2c"] = i2c
    if p.gpio_base:
        gpio = GPIO(base=p.gpio_base)
        ctx.bus.add_device(p.gpio_base, gpio)
        devices["gpio"] = gpio
    if p.virtio_blk_base and cfg.disk_image:
        blk = VirtIOBlock(
            image_path=cfg.disk_image,
            mem_read=ctx.mem_read,
            mem_write=ctx.mem_write,
            irq_sink=(p.virtio_blk_irq, ctx.irq_sink),
        )
        ctx.bus.add_device(p.virtio_blk_base, blk)
        devices["virtio_blk"] = blk
    if p.virtio_net_s_base:
        devices["virtio_net_s"] = _create_virtio_net(
            ctx,
            p.virtio_net_s_base,
            p.virtio_net_s_irq,
            DEFAULT_VIRTIO_NET_S_MAC,
        )
    if p.virtio_net_m_base:
        devices["virtio_net_m"] = _create_virtio_net(
            ctx,
            p.virtio_net_m_base,
            p.virtio_net_m_irq,
            DEFAULT_VIRTIO_NET_M_MAC,
        )
    if p.watchdog_base:
        # 看门狗时钟由设备自带的守护线程维护, 中断经设备中断投递目标拉高:
        # 不持有 Emulator 或它的绑定方法, 以免构成环形引用.
        watchdog = HartWatchdog(
            irq_sink=(p.watchdog_irq, ctx.irq_sink),
            base=p.watchdog_base,
            harts_num=cfg.harts_num,
        )
        ctx.bus.add_device(p.watchdog_base, watchdog)
        devices["watchdog"] = watchdog
        watchdog.start()
    if p.crng_base:
        crng = CRNG(base=p.crng_base)
        ctx.bus.add_device(p.crng_base, crng)
        devices["crng"] = crng
    if p.power_base:
        power = PowerCtrl(
            base=p.power_base,
            stop_flag=ctx.stop_flag,
            wake_event=ctx.wake_event,
        )
        ctx.bus.add_device(p.power_base, power)
        devices["power_ctrl"] = power
    if p.boot_addr_base:
        boot_addr = BootAddrReg(
            harts_num=cfg.harts_num,
            base=p.boot_addr_base,
            size=p.boot_addr_size,
        )
        ctx.bus.add_device(p.boot_addr_base, boot_addr)
        devices["boot_addr"] = boot_addr
    return devices
