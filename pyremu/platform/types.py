# SPDX-LICENSE-IDENTIFIER: MIT
"""平台层的值类型: 中断模式、装配参数、外设配置与未提供模型的设备."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum, StrEnum

from pyremu import configs_gen
from pyremu.basic_types import AddrRange, FieldPair, FieldPairs
from pyremu.check_configs import DevAddrAttrs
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
from pyremu.peripheral.pci.consts import PCI_ECAM_BUS_STRIDE
from pyremu.utils.cast import cast_int, cast_str

UartEntry = tuple[int, str, int, int]
UartEntries = tuple[UartEntry, ...]
VirtioBlkEntry = tuple[int, str, int, int, str]
VirtioBlkEntries = tuple[VirtioBlkEntry, ...]


def _options_to_raw(
    options: FieldPairs,
) -> list[list[str | object]]:
    """把选项键值对转换为可 JSON 序列化的二维列表."""
    return [
        [key, list(value) if isinstance(value, bytes) else value]
        for key, value in options
    ]


def _options_from_raw(
    raw: object,
    label: str,
) -> FieldPairs:
    """把序列化后的选项表转成槽位使用的键值元组."""
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"{label} 须为序列")
    out: list[FieldPair] = []
    for entry in raw:
        if not isinstance(entry, (list, tuple)) or len(entry) != 2:
            raise ValueError(f"{label} 的每个选项须为二元组")
        key, value = entry
        if isinstance(value, list):
            value = bytes(value)
        out.append((cast_str(key), value))
    return tuple(out)


def _require_mapping(
    raw: object,
    label: str,
) -> dict[str, object]:
    if not isinstance(raw, dict):
        raise ValueError(f"{label} 须为映射")
    return raw


def _require_sequence(
    raw: object,
    label: str,
) -> RawObjects:
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"{label} 须为序列")
    return tuple(raw)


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


class DeviceKind(StrEnum):
    """平台支持的设备种类标识."""

    UART = "uart"
    SPI = "spi"
    I2C = "i2c"
    GPIO = "gpio"
    CRNG = "crng"
    POWER = "power"
    CLINT = "clint"
    BOOT_ADDR = "boot_addr"
    WATCHDOG = "watchdog"
    VIRTIO_BLK = "virtio_blk"
    PLIC = "plic"
    IMSIC_M = "imsic_m"
    IMSIC_S = "imsic_s"
    APLIC_S = "aplic_s"
    APLIC_M = "aplic_m"
    VIRTIO_NET = "virtio_net"
    SERIAL_PORT = "serial_port"
    MODEL_DEVICE = "model_device"
    PCI_HOST_BRIDGE = "pci_host_bridge"


def _parse_irq_domain(value: object) -> IrqDomain:
    if isinstance(value, IrqDomain):
        return value
    return IrqDomain(cast_str(value))


def _parse_exposure(value: object) -> DeviceExposure:
    if isinstance(value, DeviceExposure):
        return value
    return DeviceExposure(cast_str(value))


@dataclass(frozen=True, slots=True)
class MmioSlot:
    """一个 MMIO 设备实例的挂接点.

    设备种类与实例分离: 槽位给出实例放在哪个地址窗口、用哪条中断、中断进入
    哪个特权域, 以及是否进入设备树; 设备模型本身不感知这些属性.
    """

    name: str
    kind: DeviceKind
    base: int
    size: int
    irq: int = 0
    irq_domain: IrqDomain = IrqDomain.SUPERVISOR
    exposure: DeviceExposure = DeviceExposure.GUEST
    align: int = 0x1000
    attrs: DevAddrAttrs = field(default_factory=DevAddrAttrs)
    options: FieldPairs = ()

    def __post_init__(self) -> None:
        if not isinstance(self.kind, DeviceKind):
            object.__setattr__(self, "kind", DeviceKind(self.kind))

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的字典."""
        return {
            "name": self.name,
            "kind": self.kind.value,
            "base": self.base,
            "size": self.size,
            "irq": self.irq,
            "irq_domain": self.irq_domain.value,
            "exposure": self.exposure.value,
            "align": self.align,
            "attrs": self.attrs.to_dict(),
            "options": _options_to_raw(self.options),
        }

    @classmethod
    def from_dict(cls, raw: object) -> MmioSlot:
        """从配置字典构造槽位."""
        data = _require_mapping(raw, "槽位")
        default = cls(
            name="",
            kind=DeviceKind.SERIAL_PORT,
            base=0,
            size=0,
        )
        raw_kind = data.get("kind")
        if raw_kind is None:
            raise ValueError("槽位缺少 kind")
        return cls(
            name=cast_str(data.get("name", default.name)),
            kind=cast_str(raw_kind),
            base=cast_int(data.get("base", default.base)),
            size=cast_int(data.get("size", default.size)),
            irq=cast_int(data.get("irq", default.irq)),
            irq_domain=_parse_irq_domain(
                data.get("irq_domain", default.irq_domain.value)
            ),
            exposure=_parse_exposure(
                data.get("exposure", default.exposure.value)
            ),
            align=cast_int(data.get("align", default.align)),
            attrs=(
                default.attrs
                if data.get("attrs") is None
                else DevAddrAttrs.from_dict(data.get("attrs"))
            ),
            options=_options_from_raw(
                data.get("options", default.options),
                "槽位的 options",
            ),
        )

    @property
    def is_guest_visible(self) -> bool:
        """是否应出现在提供给受调试程序的设备树中."""
        return (
            self.exposure is DeviceExposure.GUEST
            and not self.attrs.is_firmware_only
        )

    def option(
        self,
        key: str,
        default: object | None = None,
    ) -> object | None:
        """按名读取构造参数; 未给出时返回 default."""
        for name, value in self.options:
            if name == key:
                return value
        return default

    def int_option(self, key: str, default: int = 0) -> int:
        """读取整数选项; 未给出时返回 default."""
        raw = self.option(key)
        if raw is None:
            return default
        if isinstance(raw, bool) or not isinstance(raw, (int, str)):
            raise ValueError(f"槽位 {self.name} 的 {key} 须为整数")
        return cast_int(raw)

    def bytes_option(
        self,
        key: str,
        length: int,
        default: bytes | None = None,
    ) -> bytes | None:
        """读取定长字节选项; 未给出时返回 default."""
        raw = self.option(key)
        if raw is None:
            return default
        if not isinstance(raw, bytes) or len(raw) != length:
            raise ValueError(f"槽位 {self.name} 的 {key} 须为 {length} 字节")
        return raw

    def str_option(self, key: str, default: str | None = None) -> str | None:
        """读取字符串选项; 未给出时返回 default."""
        raw = self.option(key)
        if raw is None:
            return default
        if not isinstance(raw, str):
            raise ValueError(f"槽位 {self.name} 的 {key} 须为字符串")
        return raw


@dataclass(frozen=True, slots=True)
class SpiDevice:
    """挂在 SPI 控制器片选上的从设备."""

    name: str
    compatible: str
    cs: int
    irq: int = 0
    options: FieldPairs = ()

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的字典."""
        return {
            "name": self.name,
            "compatible": self.compatible,
            "cs": self.cs,
            "irq": self.irq,
            "options": _options_to_raw(self.options),
        }

    @classmethod
    def from_dict(cls, raw: object) -> SpiDevice:
        """从配置字典构造 SPI 从设备."""
        data = _require_mapping(raw, "SPI 从设备")
        default = cls("", "", 0)
        return cls(
            name=cast_str(data.get("name", default.name)),
            compatible=cast_str(data.get("compatible", default.compatible)),
            cs=cast_int(data.get("cs", default.cs)),
            irq=cast_int(data.get("irq", default.irq)),
            options=_options_from_raw(
                data.get("options", default.options),
                "SPI 从设备的 options",
            ),
        )

    def option(
        self,
        key: str,
        default: object | None = None,
    ) -> object | None:
        """按名读取构造参数; 未给出时返回 default."""
        for name, value in self.options:
            if name == key:
                return value
        return default


def _slots_from_raw(raw: object) -> MmioSlots:
    return tuple(
        MmioSlot.from_dict(item)
        for item in _require_sequence(raw, "periph.slots")
    )


def _spi_devices_from_raw(raw: object) -> SpiDevices:
    return tuple(
        SpiDevice.from_dict(item)
        for item in _require_sequence(raw, "periph.spi_devices")
    )


@dataclass(frozen=True, slots=True)
class ReservedMemoryRequest:
    """调用方声明的一段保留内存."""

    name: str
    base: int
    size: int
    purpose: str = ""


@dataclass(frozen=True, slots=True)
class PlatformParams:
    """装配平台所需的取值, 按命令行、芯片设备树、configs_gen 的顺序取得."""

    harts_num: int
    ram: AddrRange
    rom: AddrRange
    timebase_freq: int
    pmp_entries: int
    isa: str
    # 本次启动所需的保留内存; 取 None 时使用平台默认区间.
    reserved_memory: ReservedMemoryRequests | None = None


@dataclass(frozen=True, slots=True)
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

    @classmethod
    def from_dict(cls, raw: object) -> UnsupportedDevice:
        data = _require_mapping(raw, "未支持设备")
        return cls(
            path=cast_str(data.get("path", "")),
            compatible=cast_str(data.get("compatible", "")),
            base=cast_int(data.get("base", 0)),
            size=cast_int(data.get("size", 0)),
        )


@dataclass(frozen=True, slots=True)
class UartConfig:
    """一个附加串口实例的 MMIO 区间与中断源."""

    base: int
    irq: int = 0
    name: str = ""

    def to_dict(self) -> dict[str, object]:
        return {"base": self.base, "irq": self.irq, "name": self.name}

    @classmethod
    def from_dict(cls, raw: object) -> UartConfig:
        data = _require_mapping(raw, "串口配置")
        return cls(
            base=cast_int(data.get("base", 0)),
            irq=cast_int(data.get("irq", 0)),
            name=cast_str(data.get("name", "")),
        )


@dataclass(frozen=True, slots=True)
class VirtioBlkConfig:
    """一个附加 virtio-blk 设备的 MMIO 区间、中断源与镜像路径."""

    base: int
    irq: int = 0
    image: str = ""
    name: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "base": self.base,
            "irq": self.irq,
            "image": self.image,
            "name": self.name,
        }

    @classmethod
    def from_dict(cls, raw: object) -> VirtioBlkConfig:
        data = _require_mapping(raw, "块设备配置")
        return cls(
            base=cast_int(data.get("base", 0)),
            irq=cast_int(data.get("irq", 0)),
            image=cast_str(data.get("image", "")),
            name=cast_str(data.get("name", "")),
        )


@dataclass(slots=True)
class PeripheralConfig:
    """外设 MMIO 基址与多实例设备的挂接点.

    默认值由 mk/ 下的配置生成为 configs_gen.
    """

    uart_base: int = configs_gen.UART_BASE
    uart_irq: int = UART_IRQ
    extra_uarts: UartConfigs = ()
    spi_base: int = configs_gen.SPI_BASE
    spi_irq: int = SPI_IRQ
    spi_model: str = "simple"
    spi_devices: SpiDevices = ()
    i2c_base: int = configs_gen.I2C_BASE
    gpio_base: int = configs_gen.GPIO_BASE
    clint_base: int = configs_gen.CLINT_BASE
    plic_base: int = configs_gen.PLIC_BASE
    virtio_blk_base: int = configs_gen.VIRTIO_BLK_BASE
    virtio_blk_irq: int = VIRTIO_BLK_IRQ
    extra_virtio_blks: VirtioBlkConfigs = ()
    slots: MmioSlots = (
        MmioSlot(
            name="net0",
            kind=DeviceKind.VIRTIO_NET,
            base=configs_gen.VIRTIO_NET0_BASE,
            size=VIRTIO_MMIO_SIZE,
            irq=configs_gen.VIRTIO_NET0_IRQ,
            irq_domain=IrqDomain.SUPERVISOR,
            exposure=DeviceExposure.GUEST,
            options=(("mac", DEFAULT_VIRTIO_NET0_MAC),),
        ),
        MmioSlot(
            name="net1",
            kind=DeviceKind.VIRTIO_NET,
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
        MmioSlot(
            name="serial",
            kind=DeviceKind.SERIAL_PORT,
            base=configs_gen.SERIAL_BASE,
            size=0x1000,
            irq=SERIAL_PORT_IRQ,
            irq_domain=IrqDomain.SUPERVISOR,
            exposure=DeviceExposure.GUEST,
        ),
        MmioSlot(
            name="pcie",
            kind=DeviceKind.PCI_HOST_BRIDGE,
            base=0,
            size=PCI_ECAM_BUS_STRIDE,
            align=PCI_ECAM_BUS_STRIDE,
            options=(("bus_start", 0), ("bus_end", 0)),
        ),
    )
    watchdog_base: int = configs_gen.WATCHDOG_BASE
    watchdog_irq: int = WATCHDOG_IRQ
    crng_base: int = configs_gen.CRNG_BASE
    power_base: int = configs_gen.POWER_BASE
    imsic_m_base: int = configs_gen.IMSIC_M_BASE
    imsic_s_base: int = configs_gen.IMSIC_S_BASE
    imsic_geilen: int = 0
    aplic_s_base: int = configs_gen.APLIC_S_BASE
    aplic_m_base: int = configs_gen.APLIC_M_BASE
    boot_addr_base: int = configs_gen.BOOT_REGS_ADDR
    boot_addr_size: int = configs_gen.BOOT_REGS_SIZE
    unsupported_devices: UnsupportedDevices = ()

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
        """以 slot 替换同名槽位."""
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

    def uart_entries(
        self,
    ) -> UartEntries:
        """按配置顺序返回全部串口条目: (序号, 名称, 基址, 中断源).

        首个串口序号为 0, 名称为 ``uart``; 其余串口从 1 开始编号.
        """
        entries: list[UartEntry] = [(0, "uart", self.uart_base, self.uart_irq)]
        for index, item in enumerate(self.extra_uarts, start=1):
            name = item.name or f"uart{index}"
            entries.append((index, name, item.base, item.irq))
        return tuple(entries)

    def _uart_name_at(self, index: int) -> str:
        return (
            "uart"
            if index == 0
            else (self.extra_uarts[index - 1].name or f"uart{index}")
        )

    def virtio_blk_entries(
        self,
    ) -> VirtioBlkEntries:
        """按配置顺序返回全部块设备条目: (序号, 名称, 基址, 中断源, 映像)."""
        entries: list[VirtioBlkEntry] = [
            (0, "virtio_blk", self.virtio_blk_base, self.virtio_blk_irq, "")
        ]
        for index, item in enumerate(self.extra_virtio_blks, start=1):
            name = item.name or f"virtio_blk{index}"
            entries.append((index, name, item.base, item.irq, item.image))
        return tuple(entries)

    def _blk_name_at(self, index: int) -> str:
        if index == 0:
            return "virtio_blk"
        item = self.extra_virtio_blks[index - 1]
        return item.name or f"virtio_blk{index}"

    def device_base(self, name: str) -> int:
        """按设备区间名读取单实例外设基址."""
        bases = {
            "uart": self.uart_base,
            "spi": self.spi_base,
            "i2c": self.i2c_base,
            "gpio": self.gpio_base,
            "clint": self.clint_base,
            "plic": self.plic_base,
            "virtio_blk": self.virtio_blk_base,
            "watchdog": self.watchdog_base,
            "crng": self.crng_base,
            "power": self.power_base,
            "imsic_m": self.imsic_m_base,
            "imsic_s": self.imsic_s_base,
            "aplic_s": self.aplic_s_base,
            "aplic_m": self.aplic_m_base,
            "boot_addr": self.boot_addr_base,
        }
        if name in bases:
            return bases[name]
        for index, item in enumerate(self.extra_uarts, start=1):
            if self._uart_name_at(index) == name:
                return item.base
        for index, item in enumerate(self.extra_virtio_blks, start=1):
            if self._blk_name_at(index) == name:
                return item.base
        raise KeyError(name)

    def set_device_base(self, name: str, base: int) -> None:
        """按设备区间名写入单实例外设基址."""
        if self._set_io_device_base(name, base):
            return
        for index, item in enumerate(self.extra_uarts, start=1):
            if self._uart_name_at(index) == name:
                self.extra_uarts = tuple(
                    replace(entry, base=base) if pos == index - 1 else entry
                    for pos, entry in enumerate(self.extra_uarts)
                )
                return
        for index, item in enumerate(self.extra_virtio_blks, start=1):
            if self._blk_name_at(index) == name:
                self.extra_virtio_blks = tuple(
                    replace(entry, base=base) if pos == index - 1 else entry
                    for pos, entry in enumerate(self.extra_virtio_blks)
                )
                return
        self._set_controller_device_base(name, base)

    def _set_io_device_base(self, name: str, base: int) -> bool:
        if name == "uart":
            self.uart_base = base
        elif name == "spi":
            self.spi_base = base
        elif name == "i2c":
            self.i2c_base = base
        elif name == "gpio":
            self.gpio_base = base
        elif name == "crng":
            self.crng_base = base
        elif name == "power":
            self.power_base = base
        else:
            return False
        return True

    def _set_controller_device_base(self, name: str, base: int) -> None:
        if name == "clint":
            self.clint_base = base
        elif name == "plic":
            self.plic_base = base
        elif name == "virtio_blk":
            self.virtio_blk_base = base
        elif name == "watchdog":
            self.watchdog_base = base
        elif name == "imsic_m":
            self.imsic_m_base = base
        elif name == "imsic_s":
            self.imsic_s_base = base
        elif name == "aplic_s":
            self.aplic_s_base = base
        elif name == "aplic_m":
            self.aplic_m_base = base
        elif name == "boot_addr":
            self.boot_addr_base = base
        else:
            raise KeyError(name)

    def set_device_irq(self, name: str, irq: int) -> None:
        """按设备区间名写入单实例外设中断源编号."""
        if name == "uart":
            self.uart_irq = irq
            return
        if name == "spi":
            self.spi_irq = irq
            return
        if name == "virtio_blk":
            self.virtio_blk_irq = irq
            return
        if name == "watchdog":
            self.watchdog_irq = irq
            return
        self._set_extra_device_irq(name, irq)

    def _set_extra_device_irq(self, name: str, irq: int) -> None:
        for index in range(1, len(self.extra_uarts) + 1):
            if self._uart_name_at(index) == name:
                self.extra_uarts = tuple(
                    replace(entry, irq=irq) if pos == index - 1 else entry
                    for pos, entry in enumerate(self.extra_uarts)
                )
                return
        for index in range(1, len(self.extra_virtio_blks) + 1):
            if self._blk_name_at(index) == name:
                self.extra_virtio_blks = tuple(
                    replace(entry, irq=irq) if pos == index - 1 else entry
                    for pos, entry in enumerate(self.extra_virtio_blks)
                )
                return
        raise KeyError(name)

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的嵌套字典."""
        return {
            "uart_base": self.uart_base,
            "uart_irq": self.uart_irq,
            "extra_uarts": [item.to_dict() for item in self.extra_uarts],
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
            "extra_virtio_blks": [
                item.to_dict() for item in self.extra_virtio_blks
            ],
            "slots": [item.to_dict() for item in self.slots],
            "watchdog_base": self.watchdog_base,
            "watchdog_irq": self.watchdog_irq,
            "crng_base": self.crng_base,
            "power_base": self.power_base,
            "imsic_m_base": self.imsic_m_base,
            "imsic_s_base": self.imsic_s_base,
            "imsic_geilen": self.imsic_geilen,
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
        assert 0 <= self.imsic_geilen <= 63, (
            f"imsic_geilen={self.imsic_geilen} 须在 0..63 范围内"
        )

    @classmethod
    def from_dict(cls, raw: object) -> PeripheralConfig:
        """从字典构造外设配置, 转换槽位、SPI 与未支持设备的嵌套结构."""
        data = _require_mapping(raw, "periph")
        default = cls()
        raw_slots = data.get("slots")
        slots = (
            default.slots if raw_slots is None else _slots_from_raw(raw_slots)
        )
        raw_spi = data.get("spi_devices")
        spi_devices = (
            default.spi_devices
            if raw_spi is None
            else _spi_devices_from_raw(raw_spi)
        )
        raw_blks = data.get("extra_virtio_blks")
        extra_blks = (
            default.extra_virtio_blks
            if raw_blks is None
            else tuple(
                VirtioBlkConfig.from_dict(item)
                for item in _require_sequence(
                    raw_blks, "periph.extra_virtio_blks"
                )
            )
        )
        raw_uarts = data.get("extra_uarts")
        extra_uarts = (
            default.extra_uarts
            if raw_uarts is None
            else tuple(
                UartConfig.from_dict(item)
                for item in _require_sequence(raw_uarts, "periph.extra_uarts")
            )
        )
        raw_unsupported = data.get("unsupported_devices")
        unsupported = (
            default.unsupported_devices
            if raw_unsupported is None
            else tuple(
                UnsupportedDevice.from_dict(item)
                for item in _require_sequence(
                    raw_unsupported, "periph.unsupported_devices"
                )
            )
        )
        return cls(
            uart_base=cast_int(data.get("uart_base", default.uart_base)),
            uart_irq=cast_int(data.get("uart_irq", default.uart_irq)),
            extra_uarts=extra_uarts,
            spi_base=cast_int(data.get("spi_base", default.spi_base)),
            spi_irq=cast_int(data.get("spi_irq", default.spi_irq)),
            spi_model=cast_str(data.get("spi_model", default.spi_model)),
            spi_devices=spi_devices,
            i2c_base=cast_int(data.get("i2c_base", default.i2c_base)),
            gpio_base=cast_int(data.get("gpio_base", default.gpio_base)),
            clint_base=cast_int(data.get("clint_base", default.clint_base)),
            plic_base=cast_int(data.get("plic_base", default.plic_base)),
            virtio_blk_base=cast_int(
                data.get("virtio_blk_base", default.virtio_blk_base)
            ),
            virtio_blk_irq=cast_int(
                data.get("virtio_blk_irq", default.virtio_blk_irq)
            ),
            extra_virtio_blks=extra_blks,
            slots=slots,
            watchdog_base=cast_int(
                data.get("watchdog_base", default.watchdog_base)
            ),
            watchdog_irq=cast_int(
                data.get("watchdog_irq", default.watchdog_irq)
            ),
            crng_base=cast_int(data.get("crng_base", default.crng_base)),
            power_base=cast_int(data.get("power_base", default.power_base)),
            imsic_m_base=cast_int(
                data.get("imsic_m_base", default.imsic_m_base)
            ),
            imsic_s_base=cast_int(
                data.get("imsic_s_base", default.imsic_s_base)
            ),
            imsic_geilen=cast_int(
                data.get("imsic_geilen", default.imsic_geilen)
            ),
            aplic_s_base=cast_int(
                data.get("aplic_s_base", default.aplic_s_base)
            ),
            aplic_m_base=cast_int(
                data.get("aplic_m_base", default.aplic_m_base)
            ),
            boot_addr_base=cast_int(
                data.get("boot_addr_base", default.boot_addr_base)
            ),
            boot_addr_size=cast_int(
                data.get("boot_addr_size", default.boot_addr_size)
            ),
            unsupported_devices=unsupported,
        )


RawObjects = tuple[object, ...]
MmioSlots = tuple[MmioSlot, ...]
SpiDevices = tuple[SpiDevice, ...]
ReservedMemoryRequests = tuple[ReservedMemoryRequest, ...]
UartConfigs = tuple[UartConfig, ...]
VirtioBlkConfigs = tuple[VirtioBlkConfig, ...]
UnsupportedDevices = tuple[UnsupportedDevice, ...]


__all__ = [
    "DeviceExposure",
    "DeviceKind",
    "InterruptMode",
    "IrqDomain",
    "MmioSlot",
    "PeripheralConfig",
    "PlatformParams",
    "ReservedMemoryRequest",
    "SpiDevice",
    "UnsupportedDevice",
]
