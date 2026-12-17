# SPDX-LICENSE-IDENTIFIER: MIT
"""平台层的值类型: 中断模式、装配参数、外设配置与未提供模型的设备."""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from typing import Any

from pyremu import configs_gen
from pyremu.basic_types import AddrRange
from pyremu.peripheral.consts import (
    DEFAULT_VIRTIO_NET0_MAC,
    DEFAULT_VIRTIO_NET1_MAC,
    SERIAL_PORT_IRQ,
    SPI_IRQ,
    UART_IRQ,
    VIRTIO_BLK_IRQ,
    VIRTIO_MMIO_SIZE,
    WATCHDOG_IRQ,
)


def _options_to_raw(
    options: tuple[tuple[str, object], ...],
) -> list[list[str | object]]:
    """把选项键值对转换为可 JSON 序列化的二维列表."""
    return [
        [key, list(value) if isinstance(value, bytes) else value]
        for key, value in options
    ]


class InterruptMode(Enum):
    """中断子系统模式."""

    LEGACY = "legacy"  # CLINT 维持软件中断与时钟中断，PLIC 维持所有外部中断
    # CLINT 只提供 MTIP, IMSIC 提供 MSIP+MEIP+SEIP, APLIC 把有线中断转为 MSI
    AIA = "aia"


class IrqDomain(Enum):
    """设备中断进入的特权域."""

    MACHINE = "machine"
    SUPERVISOR = "supervisor"


class DeviceExposure(Enum):
    """设备是否出现在提供给受调试程序的设备树中."""

    GUEST = "guest"
    PRIVATE = "private"


@dataclass(frozen=True)
class MmioSlot:
    """一个 MMIO 设备实例的挂接点.

    设备种类与实例分离: 槽位给出实例放在哪个地址窗口、用哪条中断、中断进入
    哪个特权域, 以及是否进入设备树; 设备模型本身不感知这些属性.

    字段:
        name: 实例名, 也是设备集合中的键.
        kind: 设备种类, 决定由哪个构造函数创建实例.
        base: MMIO 窗口起始地址; 取 0 表示该实例不注册.
        size: 窗口字节数.
        irq: 中断源编号; 取 0 表示不投递中断.
        irq_domain: 中断进入的特权域.
        exposure: 设备树曝光方式.
        align: 地址区间重新分配时的对齐字节数.
        options: 设备种类自己的构造参数, 按名读取.
    """

    name: str
    kind: str
    base: int
    size: int
    irq: int = 0
    irq_domain: IrqDomain = IrqDomain.SUPERVISOR
    exposure: DeviceExposure = DeviceExposure.GUEST
    align: int = 0x1000
    options: tuple[tuple[str, object], ...] = ()

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的字典."""
        return {
            "name": self.name,
            "kind": self.kind,
            "base": self.base,
            "size": self.size,
            "irq": self.irq,
            "irq_domain": self.irq_domain.value,
            "exposure": self.exposure.value,
            "align": self.align,
            "options": _options_to_raw(self.options),
        }

    def option(
        self,
        key: str,
        default: object | None = None,
    ) -> object | None:
        """按名读取构造参数; 未给出时返回 *default*."""
        for name, value in self.options:
            if name == key:
                return value
        return default


@dataclass(frozen=True)
class SpiDevice:
    """挂在 SPI 控制器片选上的从设备.

    字段:
        name: 设备树节点名.
        compatible: 设备树 compatible, 也是构造函数的登记键.
        cs: 片选编号.
        irq: 中断源编号; 取 0 表示不投递中断.
        options: 设备自己的构造参数, 按名读取.
    """

    name: str
    compatible: str
    cs: int
    irq: int = 0
    options: tuple[tuple[str, object], ...] = ()

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的字典."""
        return {
            "name": self.name,
            "compatible": self.compatible,
            "cs": self.cs,
            "irq": self.irq,
            "options": _options_to_raw(self.options),
        }

    def option(
        self,
        key: str,
        default: object | None = None,
    ) -> object | None:
        """按名读取构造参数; 未给出时返回 *default*."""
        for name, value in self.options:
            if name == key:
                return value
        return default


def _slot_options(raw: object) -> tuple[tuple[str, object], ...]:
    """把序列化后的选项表转成槽位使用的键值元组."""
    if not isinstance(raw, (list, tuple)):
        raise ValueError("槽位的 options 须为序列")
    out: list[tuple[str, object]] = []
    for entry in raw:
        if not isinstance(entry, (list, tuple)) or len(entry) != 2:
            raise ValueError("槽位的每个选项须为二元组")
        key, value = entry
        if isinstance(value, list):
            value = bytes(value)
        out.append((str(key), value))
    return tuple(out)


def _slots_from_raw(raw: object) -> tuple[MmioSlot, ...]:
    """把序列化后的槽位表转成 :class:`MmioSlot`."""
    if not isinstance(raw, (list, tuple)):
        raise ValueError("periph.slots 须为序列")
    out: list[MmioSlot] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("periph.slots 的每一项须为映射")
        data = dict(item)
        data["irq_domain"] = IrqDomain(
            data.get("irq_domain", IrqDomain.SUPERVISOR.value)
        )
        data["exposure"] = DeviceExposure(
            data.get("exposure", DeviceExposure.GUEST.value)
        )
        data["options"] = _slot_options(data.get("options", ()))
        out.append(MmioSlot(**data))
    return tuple(out)


def _spi_devices_from_raw(raw: object) -> tuple[SpiDevice, ...]:
    """把序列化后的 SPI 从设备表转成 :class:`SpiDevice`."""
    if not isinstance(raw, (list, tuple)):
        raise ValueError("periph.spi_devices 须为序列")
    out: list[SpiDevice] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("periph.spi_devices 的每一项须为映射")
        data = dict(item)
        data["options"] = _slot_options(data.get("options", ()))
        out.append(SpiDevice(**data))
    return tuple(out)


@dataclass(frozen=True)
class ReservedMemoryRequest:
    """调用方声明的一段保留内存.

    字段:
        name: 区域名称, 用于区分同一次启动的多段保留内存.
        base: 物理起始地址.
        size: 字节数.
        purpose: 保留该区域的原因.
    """

    name: str
    base: int
    size: int
    purpose: str = ""


@dataclass(frozen=True)
class PlatformParams:
    """装配平台所需的取值, 按命令行、芯片设备树、configs_gen 的顺序取得."""

    harts_num: int
    ram: AddrRange
    rom: AddrRange
    timebase_freq: int
    pmp_entries: int
    isa: str  # 平台声明的扩展集合; 芯片设备树声明了扩展时取树中的声明.
    # 本次启动所需的保留内存; 取 None 时使用平台默认区间.
    reserved_memory: tuple[ReservedMemoryRequest, ...] | None = None


@dataclass(frozen=True)
class UnsupportedDevice:
    """芯片设备树声明、但模拟器未提供模型的设备区间."""

    path: str
    compatible: str
    base: int
    size: int

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的字典."""
        return {
            "path": self.path,
            "compatible": self.compatible,
            "base": self.base,
            "size": self.size,
        }


@dataclass
class PeripheralConfig:
    """外设 MMIO 基址与多实例设备的挂接点.

    默认值由 mk/ 下的配置生成为 configs_gen.
    """

    uart_base: int = configs_gen.UART_BASE
    uart_irq: int = UART_IRQ  # 串口的中断源编号
    spi_base: int = configs_gen.SPI_BASE
    spi_irq: int = SPI_IRQ  # SPI 控制器的中断源编号
    # SPI 控制器模型: "simple" 为简单镜像控制器, "fifo" 为带片选与收发 FIFO
    # 的控制器, 后者可挂接从设备并进入设备树.
    spi_model: str = "simple"
    spi_devices: tuple[SpiDevice, ...] = ()
    i2c_base: int = configs_gen.I2C_BASE
    gpio_base: int = configs_gen.GPIO_BASE
    clint_base: int = configs_gen.CLINT_BASE
    plic_base: int = configs_gen.PLIC_BASE
    virtio_blk_base: int = configs_gen.VIRTIO_BLK_BASE
    virtio_blk_irq: int = VIRTIO_BLK_IRQ  # 块设备的中断源编号
    # 多实例设备的挂接点. 单实例外设仍使用各自的基址字段; 任何需要多实例、
    # 指定中断域或不在设备树中出现的设备都经此登记.
    #
    # net1 的中断进入 M 域: 标准 S 模式 PLIC/APLIC S 路径无法把中断交给 M 模式,
    # 而飞地运行时在 M 模式接管该设备的中断. 副作用: 需要独立中断源与 APLIC M
    # 绑定; 不进入受调试程序的设备树; 固件 CONFIG_ENCLAVE_NET_BASE 指向该实例;
    # PMP 只授予飞地域访问该区间.
    slots: tuple[MmioSlot, ...] = (
        MmioSlot(
            name="net0",
            kind="virtio_net",
            base=configs_gen.VIRTIO_NET0_BASE,
            size=VIRTIO_MMIO_SIZE,
            irq=configs_gen.VIRTIO_NET0_IRQ,
            irq_domain=IrqDomain.SUPERVISOR,
            exposure=DeviceExposure.GUEST,
            options=(("mac", DEFAULT_VIRTIO_NET0_MAC),),
        ),
        MmioSlot(
            name="net1",
            kind="virtio_net",
            base=configs_gen.VIRTIO_NET1_BASE,
            size=VIRTIO_MMIO_SIZE,
            irq=configs_gen.VIRTIO_NET1_IRQ,
            irq_domain=IrqDomain.MACHINE,
            exposure=DeviceExposure.PRIVATE,
            options=(
                ("mac", DEFAULT_VIRTIO_NET1_MAC),
                ("eiid", configs_gen.VIRTIO_NET1_EIID),
            ),
        ),
        # 串行外设串口: 与宿主侧字节流对端交换字节, 不承担控制台.
        MmioSlot(
            name="serial",
            kind="serial_port",
            base=configs_gen.SERIAL_BASE,
            size=0x1000,
            irq=SERIAL_PORT_IRQ,
            irq_domain=IrqDomain.SUPERVISOR,
            exposure=DeviceExposure.GUEST,
        ),
    )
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

    def slot_named(
        self,
        name: str,
    ) -> MmioSlot:
        """按实例名取槽位."""
        for slot in self.slots:
            if slot.name == name:
                return slot
        raise KeyError(name)

    def set_slot(
        self,
        slot: MmioSlot,
    ) -> None:
        """以 *slot* 替换同名槽位."""
        if not any(item.name == slot.name for item in self.slots):
            raise KeyError(slot.name)
        self.slots = tuple(
            slot if item.name == slot.name else item for item in self.slots
        )

    def configure_slot(
        self,
        name: str,
        **changes: object,
    ) -> None:
        """修改同名槽位的字段."""
        self.set_slot(replace(self.slot_named(name), **changes))

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的嵌套字典."""
        return {
            "uart_base": self.uart_base,
            "uart_irq": self.uart_irq,
            "spi_base": self.spi_base,
            "spi_irq": self.spi_irq,
            "spi_model": self.spi_model,
            "spi_devices": [item.to_dict() for item in self.spi_devices],
            "i2c_base": self.i2c_base,
            "gpio_base": self.gpio_base,
            "clint_base": self.clint_base,
            "plic_base": self.plic_base,
            "virtio_blk_base": self.virtio_blk_base,
            "virtio_blk_irq": self.virtio_blk_irq,
            "slots": [item.to_dict() for item in self.slots],
            "watchdog_base": self.watchdog_base,
            "watchdog_irq": self.watchdog_irq,
            "crng_base": self.crng_base,
            "power_base": self.power_base,
            "imsic_m_base": self.imsic_m_base,
            "imsic_s_base": self.imsic_s_base,
            "aplic_s_base": self.aplic_s_base,
            "aplic_m_base": self.aplic_m_base,
            "boot_addr_base": self.boot_addr_base,
            "boot_addr_size": self.boot_addr_size,
            "unsupported_devices": [
                item.to_dict() for item in self.unsupported_devices
            ],
        }

    def validate(self) -> None:
        """检查 SPI 控制器模型与从设备挂接点."""
        if self.spi_model == "simple":
            assert not self.spi_devices, "简单 SPI 控制器不支持从设备"
            return
        assert self.spi_model == "fifo", (
            f"未知 SPI 控制器模型: {self.spi_model}"
        )
        names = [device.name for device in self.spi_devices]
        chip_selects = [device.cs for device in self.spi_devices]
        assert len(names) == len(set(names)), f"SPI 从设备名重复: {names}"
        assert len(chip_selects) == len(set(chip_selects)), (
            f"SPI 片选重复: {chip_selects}"
        )
        assert all(0 <= cs < 32 for cs in chip_selects), (
            f"SPI 片选超出范围: {chip_selects}"
        )
        if self.spi_devices:
            assert self.spi_base, "SPI 从设备需要非零的 SPI 基址"

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PeripheralConfig:
        """从字典构造外设配置, 转换槽位与 SPI 从设备的嵌套结构."""
        fields = set(cls.__dataclass_fields__)
        kwargs = {key: value for key, value in raw.items() if key in fields}
        if "slots" in kwargs:
            kwargs["slots"] = _slots_from_raw(kwargs["slots"])
        if "spi_devices" in kwargs:
            kwargs["spi_devices"] = _spi_devices_from_raw(kwargs["spi_devices"])
        return cls(**kwargs)
