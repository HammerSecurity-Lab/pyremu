# SPDX-LICENSE-IDENTIFIER: MIT
"""平台层的设备装配: 按平台配置创建外设并注册到总线.

其余包只经本模块取得设备, 不直接导入外设的构造逻辑.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable, TYPE_CHECKING

from pyremu.memory.bus import Bus, Device
from pyremu.peripheral import (
    At86rf230,
    BootAddrReg,
    CRNG,
    GPIO,
    I2C,
    PowerCtrl,
    SerialPortUART,
    SPI,
    SpiMaster,
    UART,
    VirtIOBlock,
    VirtIONet,
)
from pyremu.peripheral.model import (
    ModelDevice,
    PeripheralModelLoader,
)
from pyremu.peripheral.spi.master import SpiSlave
from pyremu.peripheral.watchdog import HartWatchdog

if TYPE_CHECKING:
    from pyremu.peripheral.power_ctrl import PowerRequest
    from pyremu.platform.config import PlatformConfig
    from pyremu.platform.types import MmioSlot, SpiDevice


@runtime_checkable
class ConsoleDevice(Protocol):
    """控制台设备: 可包装物理写路径, 供终端输入输出桥接使用."""

    def wrap_phy_write(self, hart_id: int, write: Callable) -> Callable: ...


@runtime_checkable
class StoppableDevice(Protocol):
    """需要显式停止的后台设备."""

    def stop(self) -> None: ...


@runtime_checkable
class ResettableDevice(Protocol):
    """可清除运行期状态的设备."""

    def reset(self) -> None: ...


@runtime_checkable
class LinkPollable(Protocol):
    """需要由执行循环排空链路到达帧的设备."""

    def drain_link_rx(self, max_frames: int = 0) -> int: ...


class DeviceSet(Mapping[str, Device]):
    """设备名到实例的映射, 并提供按能力给出的视图.

    其余模块经 ``console``、``stoppable`` 与 ``resettable`` 取用设备, 新增一种
    外设时不必在调用方增加字段或分支. 映射本身保持只读; ``set_device`` 供需要
    替换或移除设备的调试路径使用.
    """

    def __init__(self, devices: Mapping[str, Device]) -> None:
        self._devices: dict[str, Device] = dict(devices)

    def __getitem__(self, key: str) -> Device:
        return self._devices[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._devices)

    def __len__(self) -> int:
        return len(self._devices)

    def set_device(self, name: str, device: Device | None) -> None:
        """替换或移除一个设备; ``device`` 为 None 时移除."""
        if device is None:
            self._devices.pop(name, None)
        else:
            self._devices[name] = device

    @property
    def console(self) -> ConsoleDevice | None:
        """控制台设备; 未注册时返回 None."""
        dev = self._devices.get("uart")
        return dev if isinstance(dev, ConsoleDevice) else None

    @property
    def stoppable(self) -> tuple[StoppableDevice, ...]:
        """需要在关闭时停止的设备."""
        return tuple(
            dev
            for dev in self._devices.values()
            if isinstance(dev, StoppableDevice)
        )

    @property
    def resettable(self) -> tuple[ResettableDevice, ...]:
        """需要清除运行期状态的设备."""
        return tuple(
            dev
            for dev in self._devices.values()
            if isinstance(dev, ResettableDevice)
        )

    @property
    def pollable(self) -> tuple[LinkPollable, ...]:
        """需要由执行循环排空链路到达帧的设备."""
        return tuple(
            dev
            for dev in self._devices.values()
            if isinstance(dev, LinkPollable)
        )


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
    slot: MmioSlot,
) -> VirtIONet:
    """按槽位创建 virtio-net 并注册到总线.

    主存访问路径取自 MainMem 而不取 Bus: Bus 持有该设备, 设备再持有 Bus 的
    绑定方法会使二者之间形成环形引用, 见 Bus.main_mem.
    """
    mac = slot.option("mac")
    if not isinstance(mac, bytes) or len(mac) != 6:
        raise ValueError(
            f"槽位 {slot.name} 的 virtio-net 需要 6 字节 MAC, 实际 {mac!r}"
        )
    net = VirtIONet(
        mem_read=ctx.mem_read,
        mem_write=ctx.mem_write,
        mac=mac,
        irq_sink=(slot.irq, ctx.irq_sink),
    )
    ctx.bus.add_device(slot.base, net)
    return net


def _create_serial_port(
    ctx: DeviceBuildContext,
    slot: MmioSlot,
) -> SerialPortUART:
    """按槽位创建串行外设串口, 不接入终端桥接."""
    port = SerialPortUART(
        base=slot.base,
        size=slot.size,
        plic=ctx.int_ctrl,
        irq=slot.irq,
    )
    ctx.bus.add_device(slot.base, port)
    return port


# AT86RF230 系列各型号的芯片标识.
_AT86RF230_PART_NUM = {
    "atmel,at86rf230": 2,
    "atmel,at86rf231": 3,
    "atmel,at86rf233": 11,
}


def _create_at86rf230(
    ctx: DeviceBuildContext,
    device: SpiDevice,
) -> At86rf230:
    """按从设备配置创建 AT86RF230 系列收发器."""
    part_num = _AT86RF230_PART_NUM[device.compatible]
    irq_sink = (device.irq, ctx.irq_sink) if device.irq > 0 else None
    return At86rf230(part_num=part_num, irq_sink=irq_sink)


# SPI 从设备的 compatible 到构造函数的映射.
SPI_DEVICE_FACTORIES: dict[
    str, Callable[[DeviceBuildContext, SpiDevice], SpiSlave]
] = {
    "atmel,at86rf230": _create_at86rf230,
    "atmel,at86rf231": _create_at86rf230,
    "atmel,at86rf233": _create_at86rf230,
}


def _create_spi(ctx: DeviceBuildContext) -> SPI | SpiMaster:
    """按配置创建 SPI 控制器, 并挂接其从设备."""
    p = ctx.config.periph
    if p.spi_model == "fifo":
        spi: SPI | SpiMaster = SpiMaster(
            base=p.spi_base,
            plic=ctx.int_ctrl,
            irq=p.spi_irq,
        )
    else:
        spi = SPI(base=p.spi_base)
    ctx.bus.add_device(p.spi_base, spi)
    if isinstance(spi, SpiMaster):
        for device in p.spi_devices:
            factory = SPI_DEVICE_FACTORIES.get(device.compatible)
            if factory is None:
                raise ValueError(f"未知 SPI 从设备: {device.compatible}")
            spi.attach_slave(device.cs, factory(ctx, device))
    return spi


def _create_model_device(
    ctx: DeviceBuildContext,
    slot: MmioSlot,
) -> ModelDevice:
    """按手册描述文件创建通用模型设备."""
    model_path = slot.option("model")
    compatible = slot.option("compatible")
    if not isinstance(model_path, (str, Path)) or not str(model_path):
        raise ValueError(f"槽位 {slot.name} 缺少模型描述路径")
    if not isinstance(compatible, str) or not compatible:
        raise ValueError(f"槽位 {slot.name} 缺少 compatible 字符串")
    model = PeripheralModelLoader().load(model_path)
    device = ModelDevice(
        model,
        base=slot.base,
        size=slot.size,
        irq_sink=ctx.irq_sink,
    )
    ctx.bus.add_device(slot.base, device)
    return device


# 设备种类到槽位构造函数的映射. 新增可多实例挂接的设备时在此登记.
SLOT_FACTORIES: dict[str, Callable[[DeviceBuildContext, MmioSlot], Device]] = {
    "virtio_net": _create_virtio_net,
    "serial_port": _create_serial_port,
    "model_device": _create_model_device,
}


def build_peripherals(ctx: DeviceBuildContext) -> DeviceSet:
    """按平台配置创建并注册全部外设, 返回设备集合.

    单实例外设按各自的基址字段创建, 多实例设备按槽位创建; 基址取 0 的设备跳过.
    消费的键与 SetupOps 的公开字段一一对应.
    """
    cfg = ctx.config
    p = cfg.periph
    devices: dict[str, Device] = {}

    if p.uart_base:
        uart = UART(base=p.uart_base, plic=ctx.int_ctrl, irq=p.uart_irq)
        ctx.bus.add_device(p.uart_base, uart)
        devices["uart"] = uart
    if p.spi_base:
        spi = _create_spi(ctx)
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
    for slot in p.slots:
        if not slot.base:
            continue
        factory = SLOT_FACTORIES.get(slot.kind)
        if factory is None:
            raise ValueError(f"未知设备种类: {slot.kind}")
        devices[slot.name] = factory(ctx, slot)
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
    return DeviceSet(devices)
