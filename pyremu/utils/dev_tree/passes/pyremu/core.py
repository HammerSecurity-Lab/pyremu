# SPDX-LICENSE-IDENTIFIER: MIT
"""按平台配置组装完整设备树."""

from __future__ import annotations

from pyremu.basic_types import IntPair
from pyremu.check_configs import check_reserved_ranges
from pyremu.platform import InterruptMode, PlatformConfig
from pyremu.utils.dev_tree.dtb.writer import (
    DtbWriter,
    PhandleAllocator,
)
from pyremu.utils.dev_tree.passes.pyremu.interrupt import InterruptNodes
from pyremu.utils.dev_tree.passes.pyremu.memory import MemoryNodes
from pyremu.utils.dev_tree.passes.pyremu.peripheral import (
    PeripheralNodes,
)
from pyremu.utils.dev_tree.passes.pyremu.types import (
    BuildContext,
    DefaultDtbDev,
    Initrd,
)
from pyremu.utils.isa import isa_ext_list


class DtbBuilder:
    """按根节点、内存、中断控制器与外设的顺序构建设备树."""

    def __init__(
        self,
        cfg: PlatformConfig,
        devices: DefaultDtbDev,
        bootargs: str | None,
        initrd: Initrd | None,
        reserved_ranges: list[IntPair],
    ) -> None:
        self._cfg = cfg
        self._devices = devices
        self._bootargs = bootargs
        self._initrd = initrd
        self._reserved_ranges = reserved_ranges
        is_aia = cfg.interrupt_mode == InterruptMode.AIA
        self._writer = DtbWriter()
        self._ctx = BuildContext(cfg, devices, is_aia, self._writer)

    def build(self) -> bytes:
        writer = self._writer
        writer.begin_node("")
        writer.property_u32("#address-cells", 2)
        writer.property_u32("#size-cells", 2)
        writer.property_string("compatible", "riscv64")
        writer.property_string("model", self._cfg.isa)

        memory = MemoryNodes(self._ctx)
        peripherals = PeripheralNodes(self._ctx)
        console_uart = next(
            (uart for uart in self._devices.uarts if uart.is_console),
            None,
        )
        memory.chosen(console_uart, self._bootargs, self._initrd)
        peripherals.emit_aliases()
        cpu_phandles = self._emit_cpus()
        memory.memory()
        memory.reserved_memory(self._reserved_ranges)

        phandles = PhandleAllocator(len(cpu_phandles) + 1)
        interrupts = InterruptNodes(self._ctx, cpu_phandles, phandles)
        writer.begin_node("soc")
        writer.property_u32("#address-cells", 2)
        writer.property_u32("#size-cells", 2)
        writer.property_string("compatible", "simple-bus")
        writer.property("ranges", b"")
        if interrupts.interrupt_parent_phandle is not None:
            writer.property_u32(
                "interrupt-parent", interrupts.interrupt_parent_phandle
            )
        interrupts.emit()
        peripherals.emit_soc_nodes(
            phandles, interrupts.interrupt_parent_phandle
        )
        writer.end_node()
        writer.end_node()
        return writer.to_bytes()

    def _emit_cpus(self) -> list[int]:
        writer = self._writer
        cfg = self._cfg
        writer.begin_node("cpus")
        writer.property_u32("#address-cells", 1)
        writer.property_u32("#size-cells", 0)
        writer.property_u32("timebase-frequency", cfg.timebase_freq)

        isa_str = cfg.isa
        if self._ctx.is_aia and "_smaia" not in isa_str:
            isa_str = f"{isa_str}_smaia_ssaia"
        isa_extensions = isa_ext_list(isa_str)
        isa_ext_bytes = b"".join(
            extension.encode("ascii") + b"\x00" for extension in isa_extensions
        )

        cpu_phandles: list[int] = []
        for i in range(cfg.harts_num):
            writer.begin_node(f"cpu@{i}")
            writer.property_string("device_type", "cpu")
            writer.property_u32("reg", i)
            writer.property_string("compatible", "riscv")
            writer.property_string("riscv,isa", isa_str)
            writer.property("riscv,isa-extensions", isa_ext_bytes)
            writer.property_string("mmu-type", "riscv,sv39")
            writer.property_string("status", "okay")

            writer.begin_node("interrupt-controller")
            writer.property_string("compatible", "riscv,cpu-intc")
            writer.property_u32("#interrupt-cells", 1)
            writer.property("interrupt-controller", b"")
            phandle = i + 1
            writer.property_u32("phandle", phandle)
            cpu_phandles.append(phandle)
            writer.end_node()
            writer.end_node()
        writer.end_node()
        return cpu_phandles


def build_default_dtb(
    cfg: PlatformConfig,
    devices: DefaultDtbDev | None = None,
    bootargs: str | None = None,
    initrd: Initrd | None = None,
    reserved_ranges: list[IntPair] | None = None,
) -> bytes:
    """基于平台配置和外设映射构建完整的 DTB blob.

    Args:
        cfg: 平台配置, 描述 CPU 拓扑、内存布局和 ISA 特性.
        devices: 设备实例集合, 未给出的成员对应的节点省略.
        bootargs: 内核命令行参数, 写入 /chosen/bootargs.
        initrd: 初始内存盘 (None 则 /chosen 不写 initrd 相关属性).
        reserved_ranges: (base, size) 列表, 生成 /reserved-memory no-map 子节点.

    Returns:
        完整的 DTB blob 字节串, 可直接写入 RAM 供固件使用.
    """
    ranges = reserved_ranges or []
    check_reserved_ranges(cfg.ram_base, cfg.ram_size, ranges)
    devices = devices or DefaultDtbDev()
    return DtbBuilder(cfg, devices, bootargs, initrd, ranges).build()
