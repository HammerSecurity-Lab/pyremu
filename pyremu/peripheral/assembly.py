# SPDX-LICENSE-IDENTIFIER: MIT
"""平台层的设备装配: 按平台配置创建外设并注册到总线.

其余包只经本模块取得设备, 不直接导入外设的构造逻辑.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable, TYPE_CHECKING
import weakref

from pyremu.basic_types import AddrRange
from pyremu.memory.bus import Bus, Device
from pyremu.peripheral import (
    At86rf230,
    BootAddrReg,
    CRNG,
    GPIO,
    I2C,
    PciBdf,
    PciBridgeConfig,
    PciHostBridge,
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
from pyremu.peripheral.pci.virtio import (
    PciVirtioNetRuntime,
    VirtioPciOptions,
)
from pyremu.peripheral.watchdog import HartWatchdog
from pyremu.platform.types import DeviceKind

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


NamedUart = tuple[str, UART]
NamedUarts = tuple[NamedUart, ...]
NamedBlock = tuple[str, VirtIOBlock]
NamedBlocks = tuple[NamedBlock, ...]
Stoppables = tuple[StoppableDevice, ...]
Resettables = tuple[ResettableDevice, ...]
LinkPollables = tuple[LinkPollable, ...]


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
    def uarts(self) -> NamedUarts:
        """按设备表顺序返回全部普通串口实例."""
        return tuple(
            (name, dev)
            for name, dev in self._devices.items()
            if isinstance(dev, UART) and not isinstance(dev, SerialPortUART)
        )

    @property
    def virtio_blks(self) -> NamedBlocks:
        """按设备表顺序返回全部 virtio-blk 实例."""
        return tuple(
            (name, dev)
            for name, dev in self._devices.items()
            if isinstance(dev, VirtIOBlock)
        )

    def set_hart_log_dir(self, log_dir: str | None) -> None:
        """为全部串口设置每 hart 日志目录; 多串口时文件名带串口序号."""
        uarts = self.uarts
        is_multiple = len(uarts) > 1
        for _name, uart in uarts:
            uart.set_hart_log_dir(log_dir, is_multiple=is_multiple)

    def wrap_phy_write(
        self,
        hart_id: int,
        write: Callable,
    ) -> Callable:
        """包装物理写入口, 在写入任意串口区间时记录写者 hart 编号."""
        uarts = [uart for _name, uart in self.uarts]
        if not uarts:
            return write

        def _write(pa: int, data: bytes) -> None:
            for uart in uarts:
                if uart.base_addr <= pa < uart.base_addr + uart.size:
                    uart.note_writer(hart_id)
                    break
            write(pa, data)

        return _write

    @property
    def stoppable(self) -> Stoppables:
        """需要在关闭时停止的设备."""
        return tuple(
            dev
            for dev in self._devices.values()
            if isinstance(dev, StoppableDevice)
        )

    @property
    def resettable(self) -> Resettables:
        """需要清除运行期状态的设备."""
        return tuple(
            dev
            for dev in self._devices.values()
            if isinstance(dev, ResettableDevice)
        )

    @property
    def pollable(self) -> LinkPollables:
        """需要由执行循环排空链路到达帧的设备."""
        return tuple(
            dev
            for dev in self._devices.values()
            if isinstance(dev, LinkPollable)
        )

    @property
    def stop_request(self) -> PowerRequest | None:
        """关机与复位请求设备置位的请求; 未注册设备或未置位时返回 None."""
        ctrl = self._devices.get("power_ctrl")
        if not isinstance(ctrl, PowerCtrl):
            return None
        return ctrl.request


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


class PciMsiWriter:
    """把一条 MSI 消息写入物理地址对应设备窗口的回调."""

    def __init__(self, bus: Bus) -> None:
        self._bus = weakref.ref(bus)

    def __call__(self, address: int, data: int) -> None:
        bus = self._bus()
        if bus is not None:
            bus.write(address, data.to_bytes(4, "little"))


class PeripheralFactory:
    """按平台配置创建设备并注册到总线.

    单实例外设按各自的基址字段创建, 多实例设备按槽位创建; 基址取 0 的设备
    跳过. 消费的键与 SetupOps 的公开字段一一对应.
    """

    _AT86RF230_PART_NUM = {
        "atmel,at86rf230": 2,
        "atmel,at86rf231": 3,
        "atmel,at86rf233": 11,
    }

    def __init__(self, ctx: DeviceBuildContext) -> None:
        self._ctx = ctx

    def build(self) -> DeviceSet:
        cfg = self._ctx.config
        p = cfg.periph
        devices: dict[str, Device] = {}
        for index, name, base, irq in p.uart_entries():
            if not base:
                continue
            uart = UART(
                base=base,
                plic=self._ctx.int_ctrl,
                irq=irq,
            )
            uart.set_uart_index(index)
            if name != "uart":
                uart.set_is_console(False)
                uart.set_console_echo(False)
                uart.set_console_submit(False)
            self._ctx.bus.add_device(base, uart)
            devices[name] = uart
        if p.spi_base:
            devices["spi"] = self._create_spi()
        if p.i2c_base:
            i2c = I2C(base=p.i2c_base)
            self._ctx.bus.add_device(p.i2c_base, i2c)
            devices["i2c"] = i2c
        if p.gpio_base:
            gpio = GPIO(base=p.gpio_base)
            self._ctx.bus.add_device(p.gpio_base, gpio)
            devices["gpio"] = gpio
        for index, name, base, irq, image in p.virtio_blk_entries():
            image_path = cfg.disk_image if index == 0 else image
            if not base or not image_path:
                continue
            blk = VirtIOBlock(
                image_path=image_path,
                mem_read=self._ctx.mem_read,
                mem_write=self._ctx.mem_write,
                irq_sink=(irq, self._ctx.irq_sink),
            )
            self._ctx.bus.add_device(base, blk)
            devices[name] = blk
        factories: dict[DeviceKind, Callable[[MmioSlot], Device]] = {
            DeviceKind.VIRTIO_NET: self._create_virtio_net,
            DeviceKind.SERIAL_PORT: self._create_serial_port,
            DeviceKind.MODEL_DEVICE: self._create_model_device,
            DeviceKind.PCI_HOST_BRIDGE: self._create_pci_host_bridge,
        }
        for slot in p.slots:
            if not slot.base:
                continue
            factory = factories.get(slot.kind)
            if factory is None:
                raise ValueError(f"未知设备种类: {slot.kind}")
            devices[slot.name] = factory(slot)
        devices.update(self._build_watchdog())
        devices.update(self._build_crng())
        devices.update(self._build_power_ctrl())
        devices.update(self._build_boot_addr())
        return DeviceSet(devices)

    def _build_watchdog(self) -> dict[str, Device]:
        p = self._ctx.config.periph
        if not p.watchdog_base:
            return {}
        # 看门狗时钟由设备自带的守护线程维护, 中断经设备中断投递目标拉高:
        # 不持有 Emulator 或它的绑定方法, 以免构成环形引用.
        watchdog = HartWatchdog(
            irq_sink=(p.watchdog_irq, self._ctx.irq_sink),
            base=p.watchdog_base,
            harts_num=self._ctx.config.harts_num,
        )
        self._ctx.bus.add_device(p.watchdog_base, watchdog)
        return {"watchdog": watchdog}

    def _build_crng(self) -> dict[str, Device]:
        p = self._ctx.config.periph
        if not p.crng_base:
            return {}
        crng = CRNG(base=p.crng_base)
        self._ctx.bus.add_device(p.crng_base, crng)
        return {"crng": crng}

    def _build_power_ctrl(self) -> dict[str, Device]:
        p = self._ctx.config.periph
        if not p.power_base:
            return {}
        power = PowerCtrl(
            base=p.power_base,
            stop_flag=self._ctx.stop_flag,
            wake_event=self._ctx.wake_event,
        )
        self._ctx.bus.add_device(p.power_base, power)
        return {"power_ctrl": power}

    def _build_boot_addr(self) -> dict[str, Device]:
        p = self._ctx.config.periph
        if not p.boot_addr_base:
            return {}
        boot_addr = BootAddrReg(
            harts_num=self._ctx.config.harts_num,
            base=p.boot_addr_base,
            size=p.boot_addr_size,
        )
        self._ctx.bus.add_device(p.boot_addr_base, boot_addr)
        return {"boot_addr": boot_addr}

    def _create_virtio_net(self, slot: MmioSlot) -> VirtIONet:
        """按槽位创建 virtio-net 并注册到总线.

        主存访问路径取自 MainMem 而不取 Bus: Bus 持有该设备, 设备再持有 Bus
        的绑定方法会使二者之间形成环形引用, 见 Bus.main_mem.
        """
        mac = slot.bytes_option("mac", 6)
        if mac is None:
            raise ValueError(f"槽位 {slot.name} 的 virtio-net 需要 6 字节 MAC")
        net = VirtIONet(
            mem_read=self._ctx.mem_read,
            mem_write=self._ctx.mem_write,
            mac=mac,
            irq_sink=(slot.irq, self._ctx.irq_sink),
        )
        self._ctx.bus.add_device(slot.base, net)
        return net

    def _create_serial_port(self, slot: MmioSlot) -> SerialPortUART:
        """按槽位创建串行外设串口, 不接入终端桥接."""
        port = SerialPortUART(
            base=slot.base,
            size=slot.size,
            plic=self._ctx.int_ctrl,
            irq=slot.irq,
        )
        self._ctx.bus.add_device(slot.base, port)
        return port

    def _create_at86rf230(self, device: SpiDevice) -> At86rf230:
        """按从设备配置创建 AT86RF230 系列收发器."""
        part_num = self._AT86RF230_PART_NUM[device.compatible]
        irq_sink = (device.irq, self._ctx.irq_sink) if device.irq > 0 else None
        return At86rf230(part_num=part_num, irq_sink=irq_sink)

    def _create_spi(self) -> SPI | SpiMaster:
        """按配置创建 SPI 控制器, 并挂接其从设备."""
        p = self._ctx.config.periph
        if p.spi_model == "fifo":
            spi: SPI | SpiMaster = SpiMaster(
                base=p.spi_base,
                plic=self._ctx.int_ctrl,
                irq=p.spi_irq,
            )
        else:
            spi = SPI(base=p.spi_base)
        self._ctx.bus.add_device(p.spi_base, spi)
        if isinstance(spi, SpiMaster):
            for device in p.spi_devices:
                if device.compatible not in self._AT86RF230_PART_NUM:
                    raise ValueError(f"未知 SPI 从设备: {device.compatible}")
                spi.attach_slave(device.cs, self._create_at86rf230(device))
        return spi

    def _create_model_device(self, slot: MmioSlot) -> ModelDevice:
        """按手册描述文件创建通用模型设备."""
        model_path = slot.str_option("model")
        compatible = slot.str_option("compatible")
        if not model_path or not Path(model_path):
            raise ValueError(f"槽位 {slot.name} 缺少模型描述路径")
        if not compatible:
            raise ValueError(f"槽位 {slot.name} 缺少 compatible 字符串")
        model = PeripheralModelLoader().load(model_path)
        device = ModelDevice(
            model,
            base=slot.base,
            size=slot.size,
            irq_sink=self._ctx.irq_sink,
        )
        self._ctx.bus.add_device(slot.base, device)
        return device

    def _pci_bridge_config(self, slot: MmioSlot) -> PciBridgeConfig:
        """按槽位选项构造 PCIe 主机桥的几何范围与资源窗口."""
        bus_start = slot.int_option("bus_start", 0)
        bus_end = slot.int_option("bus_end", bus_start)
        bar_base = slot.int_option("bar_base", 0)
        bar_size = slot.int_option("bar_size", 0)
        if bar_size and not bar_base:
            raise ValueError(
                f"槽位 {slot.name} 的 bar_base 须与 bar_size 同时给出"
            )
        bar_window = AddrRange(bar_base, bar_size) if bar_size else None
        irq_base = slot.int_option("irq_base", 0)
        irq_count = slot.int_option("irq_count", 0)
        irq_sources = (
            tuple(range(irq_base, irq_base + irq_count)) if irq_count else None
        )
        return PciBridgeConfig(
            base=slot.base,
            size=slot.size,
            bus_start=bus_start,
            bus_end=bus_end,
            bar_window=bar_window,
            irq_sources=irq_sources,
        )

    @staticmethod
    def _pci_net_bdf(slot: MmioSlot, bus_start: int) -> PciBdf:
        raw = slot.option("net_bdf")
        if raw is None:
            return PciBdf(bus_start, 0, 0)
        rid = slot.int_option("net_bdf", 0)
        if not 0 <= rid <= 0xFFFF:
            raise ValueError(f"槽位 {slot.name} 的 net_bdf 超出范围: {rid}")
        return PciBdf((rid >> 8) & 0xFF, (rid >> 3) & 0x1F, rid & 0x7)

    def _attach_pci_net(
        self,
        bridge: PciHostBridge,
        slot: MmioSlot,
        bus_start: int,
    ) -> None:
        """按槽位选项在主机桥上挂接 virtio-net PCIe 功能."""
        mac = slot.bytes_option("mac", 6)
        if mac is None:
            return
        vf_count = slot.int_option("vf_count", 0)
        PciVirtioNetRuntime.attach(
            bridge,
            self._pci_net_bdf(slot, bus_start),
            mac,
            VirtioPciOptions(total_vfs=vf_count),
        )

    def _create_pci_host_bridge(self, slot: MmioSlot) -> PciHostBridge:
        """按槽位创建 PCIe ECAM 主机桥并注册到总线."""
        config = self._pci_bridge_config(slot)
        bridge = PciHostBridge(config)
        bridge.bind_dma(self._ctx.mem_read, self._ctx.mem_write)
        bridge.set_msi_writer(PciMsiWriter(self._ctx.bus))
        self._ctx.bus.add_device(slot.base, bridge)
        self._attach_pci_net(bridge, slot, config.bus_start)
        return bridge
