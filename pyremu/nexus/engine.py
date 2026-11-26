#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""加速执行引擎的一次连续执行 — 配置结构、上下文编组与调用.

本模块把 Python 侧的设备状态编组为 Rust 侧的 repr(C) 上下文, 调用
``run_parallel``, 并在返回后回读引擎改写过的状态. 结构体定义由
``pyremu/_native/defs_aux.py`` 从 Rust 侧 DI 元数据生成.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass, field
from typing import Any

from pyremu._native import defs_gen, loaded_lib
from pyremu.utils.mask import mask64


@dataclass(slots=True)
class PmpInfo:
    """各 hart 共用的 PMP 条目缓冲区.

    cfg 每项 1 字节, addr 每项 1 个 u64, 两者按 hart 依次拼接;
    hart h 的切片自索引 h * num 起, num 为每个 hart 的条目数.
    """

    cfg: Any
    addr: Any
    num: int
    pmpsplit: int = 0

    @classmethod
    def from_buffers(
        cls,
        cfg: Any,
        addr: Any,
        hart_num: int,
        pmpsplit: int = 0,
    ) -> PmpInfo:
        """按共享缓冲区与 hart 数量给出每 hart 的条目数."""
        if len(cfg) != len(addr):
            raise ValueError(
                f"PMP 缓冲区长度不一致: cfg {len(cfg)}, addr {len(addr)}"
            )
        if hart_num <= 0 or len(cfg) % hart_num != 0:
            raise ValueError(
                f"PMP 缓冲区长度 {len(cfg)} 无法被 hart 的数量 {hart_num} 整除"
            )
        num = len(cfg) // hart_num
        if num > 0xFF:
            raise ValueError(
                f"per-hart PMP num={num} 超出 FfiPmpCtx.num (u8) 范围"
            )
        return cls(cfg=cfg, addr=addr, num=num, pmpsplit=pmpsplit)


@dataclass(slots=True)
class ClintInfo:
    """CLINT state"""

    mtime: int = 0
    mtimecmp: Any = None
    msip: Any = None
    base: int = 0
    timebase_hz: int = 10_000_000  # mtime 时钟源频率
    frac: int = 0  # 指令计数换算 mtime 时无法整除时间单位所剩余下来的余数


class AplicEoiTable:
    """APLIC EOI 重投目标表 — ctypes 缓冲区与发布入口.

    APLIC 在输入电平、使能、触发类型或投递目标变化时调用 :meth:`update`,
    表项编码 ``(hart << 32) | (M 文件 << 31) | eiid``, 取 0 表示无需重投.
    引擎读取同一份缓冲区内联处理 ``setipnum_le``.
    """

    def __init__(self, irqs_num: int) -> None:
        self.irqs_num = irqs_num
        self.table = (ctypes.c_uint64 * (irqs_num + 1))()

    def update(self, source: int, encoded: int) -> None:
        """发布源 ``source`` 的重投目标."""
        if 0 < source <= self.irqs_num:
            self.table[source] = encoded


@dataclass(slots=True)
class DevInfo:
    bases: Any = None  # ctypes array of uint64
    ends: Any = None  # ctypes array of uint64
    aplic_base: int = 0
    aplic_eoi: Any = None  # ctypes array of uint64
    aplic_num: int = 0
    rom_base: int = 0
    rom_size: int = 0
    rom_data: Any = None


@dataclass(slots=True)
class PlicInfo:
    """PLIC 内联上下文: 数组由 PLIC 对象持有, Rust 在加速执行内联读写.

    数组在该对象生命周期内保持同一份, 设备线程经 set_irq 设置 pending 与 level,
    使批次内新到达的设备中断对 Rust 内联仲裁可见.
    """

    base: int = 0
    irqs_num: int = 0
    num_contexts: int = 0
    priority: Any = None  # ctypes array of uint8 (irqs_num+1)
    pending: Any = None  # ctypes array of uint8 (irqs_num+1)
    level: Any = None  # ctypes array of uint8 (irqs_num+1)
    enable: Any = None  # ctypes array of uint32 (num_contexts * num_words)
    threshold: Any = None  # ctypes array of uint8 (num_contexts)
    claimed: Any = None  # ctypes array of uint32 (num_contexts)


@dataclass(slots=True)
class UartInfo:
    base: int = 0
    # 持久 ctypes FfiUartCtx — 由 Emulator 持有并注入 UART 设备, 设备侧
    # 状态变化时直接改写其寄存器字段; 提供时不再每轮重建快照.
    ffi: Any = None


@dataclass(slots=True)
class VirtIOInfo:
    base: int = 0
    capacity: int = 0
    queue_num_max: int = 256
    device_features_sel: int = 0
    driver_features_sel: int = 0
    driver_features: int = 0
    queue_sel: int = 0
    queue_num: int = 0
    queue_ready: bool = False
    queue_desc: int = 0
    queue_driver: int = 0
    queue_device: int = 0
    status: int = 0
    interrupt_status: int = 0


class TlbFlushCounter:
    """已发生的 TLB 刷新次数.

    计数保存在 ctypes 单元格中, 加速执行引擎按地址读写同一单元格; Python 侧经
    note 加一. 引擎在两次调用之间沿用既有的翻译条目, 计数发生变化时 Python 侧
    的两个 TLB 一并作废.
    """

    def __init__(self) -> None:
        self.cell = ctypes.c_uint64(0)

    @property
    def value(self) -> int:
        """当前计数."""
        return self.cell.value

    def note(self) -> None:
        """计数加一."""
        self.cell.value += 1


@dataclass(slots=True)
class HartRunConfig:
    """hart 分组: 每 hart 的状态数组、指令组输出与停止标志."""

    states: Any  # ctypes array of HartState
    harts_num: int
    result: Any  # InstrToBeExec
    stop_flag: Any = None  # ctypes.c_uint8 — Ctrl+Q 与设备共用的停止标志
    bp_addrs: list[int] | None = None


@dataclass(slots=True)
class MemRunConfig:
    """内存分组: 主存窗口、影子区间、TLB 刷新计数与 PMP."""

    ram_ptr: int
    ram_size: int
    ram_base: int
    shadow_base: int
    shadow_size: int
    flush_cnt: Any = None  # ctypes.c_uint64 — TlbFlushCounter.cell
    flush_cnt_per_hart: Any = None
    pmp: PmpInfo | None = None


@dataclass(slots=True)
class DeviceRunConfig:
    """设备分组: 设备窗口、UART、virtio、PLIC 与看门狗超时."""

    dev: DevInfo | None = None
    uart: UartInfo | None = None
    virtio: VirtIOInfo | None = None
    plic: PlicInfo | None = None
    watchdog_timeout_ns: int = 0  # 时钟源超时时间 (纳秒); 0 = 禁用


@dataclass(slots=True)
class InterruptRunConfig:
    """中断分组: CLINT 状态与外部中断上下文."""

    clint: ClintInfo | None = None
    ext_irq: Any = None  # FfiExtIrqCtx — 外部中断上下文


@dataclass(slots=True)
class RunConfig:
    """一次 run_parallel 调用的输入, 按职责分为四组."""

    hart: HartRunConfig
    mem: MemRunConfig
    device: DeviceRunConfig = field(default_factory=DeviceRunConfig)
    interrupt: InterruptRunConfig = field(default_factory=InterruptRunConfig)


@dataclass(slots=True)
class FfiParts:
    """一个 FFI 结构与它指向的 ctypes 缓冲区.

    FFI 结构内只存裸地址, 缓冲区由本对象的 buffers 持有, 存活至 run_parallel
    返回; 缺少该引用时引擎会读到已释放的内存.
    """

    ctx: Any
    buffers: tuple[Any, ...] = ()
    is_present: bool = True


@dataclass(slots=True)
class MemParts:
    """内存分组的编组产物: 主存窗口、PMP 与 TLB 上下文."""

    ctx: Any  # FfiMemCtx
    ram: Any  # MemCtx
    tlb: Any  # FfiTlbCtx
    pmp: FfiParts


@dataclass(slots=True)
class DeviceParts:
    """设备分组的编组产物: 设备上下文、UART、virtio 与 PLIC."""

    ctx: Any  # FfiDevicesCtx
    uart: FfiParts
    virtio: FfiParts
    plic: FfiParts
    # 窗口表与窗口数组, 存活至本次调用返回
    holds: tuple[Any, ...] = ()


@dataclass(slots=True)
class IntrParts:
    """中断分组的编组产物: 中断上下文、CLINT 副本与外部中断地址."""

    ctx: Any  # FfiInterruptCtx
    clint: ClintMarshal
    ext_irq: int


def _addr_or_zero(obj) -> int:
    """对象为 None 时返回 0, 否则返回其地址.

    按"是否提供"判定, 不能用真值判定: ctypes 标量的真值取自它的当前取值
    (c_uint8(0) 为假), 真值判定会把取值为 0 的停止标志与计数器当作未提供,
    从而向引擎传空指针.
    """
    return ctypes.addressof(obj) if obj is not None else 0


class ClintMarshal:
    """CLINT 状态在调用期间的 ctypes 副本: 调用前写入, 返回后回读."""

    def __init__(self, clint: ClintInfo | None, harts_num: int) -> None:
        nh = self.harts_num = max(int(harts_num), 1)
        self.mtime = ctypes.c_uint64(0)
        self.frac = ctypes.c_uint64(0)
        self.mtimecmp = (ctypes.c_uint64 * nh)()
        self.msip = (ctypes.c_uint8 * nh)()
        if clint is None:
            for i in range(nh):
                self.mtimecmp[i] = 0xFFFF_FFFF_FFFF_FFFF
        else:
            self.mtime.value = clint.mtime
            self.frac.value = clint.frac
            if clint.mtimecmp:
                for i in range(min(nh, len(clint.mtimecmp))):
                    self.mtimecmp[i] = int(clint.mtimecmp[i])
            else:
                for i in range(nh):
                    self.mtimecmp[i] = 0xFFFF_FFFF_FFFF_FFFF
            if clint.msip:
                for i in range(min(nh, len(clint.msip))):
                    self.msip[i] = int(clint.msip[i])

        self.ctx = defs_gen.FfiClintCtx()
        self.ctx.mtime = ctypes.addressof(self.mtime)
        self.ctx.mtime_frac = ctypes.addressof(self.frac)
        self.ctx.mtimecmp = ctypes.addressof(self.mtimecmp)
        self.ctx.msip = ctypes.addressof(self.msip)
        self.ctx.base = clint.base if clint is not None else 0
        self.ctx.timebase_hz = clint.timebase_hz if clint is not None else 0

    def sync_back(self, clint: ClintInfo | None) -> None:
        """把引擎改写后的 mtime、mtimecmp 与 msip 复制回调用方的 ClintInfo.

        mtime 由引擎逐指令按原子操作推进; mtimecmp 与 msip 可能被引擎内的
        内联 CLINT 处理改写, 两者都要回读.
        """
        if clint is None:
            return
        clint.mtime = self.mtime.value
        clint.frac = self.frac.value
        if clint.msip:
            for i in range(min(self.harts_num, len(clint.msip))):
                clint.msip[i] = int(self.msip[i])
        if clint.mtimecmp:
            for i in range(min(self.harts_num, len(clint.mtimecmp))):
                clint.mtimecmp[i] = int(self.mtimecmp[i])


def _build_pmp_ffi(pmp: PmpInfo | None) -> FfiParts:
    ffi = defs_gen.FfiPmpCtx()
    if pmp is None:
        return FfiParts(ffi)
    ffi.num = pmp.num
    ffi.pmpsplit = pmp.pmpsplit
    if pmp.num <= 0:
        return FfiParts(ffi)
    ffi.cfg = ctypes.addressof(pmp.cfg)
    ffi.addr = ctypes.addressof(pmp.addr)
    return FfiParts(ffi, (pmp.cfg, pmp.addr))


def _build_device_windows(
    dev: DevInfo,
) -> tuple[defs_gen.DevMMIOAddrInfo, Any]:
    """构造设备窗口表, 返回结构与需由调用方持有的窗口数组."""
    ffi = defs_gen.DevMMIOAddrInfo()
    if (
        dev.bases is None
        or len(dev.bases) == 0
        or dev.ends is None
        or len(dev.ends) == 0
    ):
        return ffi, None
    dev_map = []
    for i in range(len(dev.bases)):
        base = int(dev.bases[i])
        end = int(dev.ends[i])
        attr, data, data_len = 3, 0, 0
        if dev.rom_base and base == int(dev.rom_base):
            attr |= 4
            data = int(dev.rom_data or 0)
            data_len = int(dev.rom_size)
        dev_map.append((base, end, attr, data, data_len))
    dev_map.sort(key=lambda w: w[0])
    for prev, cur in zip(dev_map, dev_map[1:]):
        if prev[1] > cur[0]:
            raise ValueError(
                f"device windows overlap: [{prev[0]:#x}, {prev[1]:#x}) "
                f"and [{cur[0]:#x}, {cur[1]:#x})"
            )
    keep = (defs_gen.DevAddrInfo * len(dev_map))()
    for i, (base, end, attr, data, data_len) in enumerate(dev_map):
        keep[i].base = base
        keep[i].end = end
        keep[i].attr = attr
        keep[i].data = data
        keep[i].data_len = data_len
    ffi.addrs = ctypes.addressof(keep)
    ffi.num = len(dev_map)
    return ffi, keep


def _build_uart_ffi(uart: UartInfo | None) -> FfiParts:
    # 调用方提供持久上下文时直接复用; 否则只保留基址.
    if uart is None:
        return FfiParts(defs_gen.FfiUartCtx())
    if uart.ffi is not None:
        return FfiParts(uart.ffi)

    ffi = defs_gen.FfiUartCtx()
    ffi.base = uart.base
    return FfiParts(ffi)


def _build_virtio_ffi(virtio: VirtIOInfo | None) -> FfiParts:
    ffi = defs_gen.FfiVirtIoCtx()
    if virtio is None or virtio.base == 0:
        return FfiParts(ffi, is_present=False)
    ffi.base = virtio.base
    ffi.capacity = virtio.capacity
    ffi.queue_num_max = virtio.queue_num_max
    ffi.device_features_sel = virtio.device_features_sel
    ffi.driver_features_sel = virtio.driver_features_sel
    ffi.driver_features = virtio.driver_features
    ffi.queue_sel = virtio.queue_sel
    ffi.queue_num = (
        virtio.queue_num if virtio.queue_num else virtio.queue_num_max
    )
    ffi.queue_ready = int(virtio.queue_ready)
    ffi.queue_desc = virtio.queue_desc
    ffi.queue_driver = virtio.queue_driver
    ffi.queue_device = virtio.queue_device
    ffi.status = virtio.status
    ffi.interrupt_status = virtio.interrupt_status
    return FfiParts(ffi)


def _build_plic_ffi(plic: PlicInfo | None) -> FfiParts:
    ffi = defs_gen.FfiPlicCtx()
    if plic is None or plic.base == 0:
        return FfiParts(ffi, is_present=False)
    ffi.base = plic.base
    ffi.irqs_num = plic.irqs_num
    ffi.num_contexts = plic.num_contexts
    ffi.priority = ctypes.addressof(plic.priority)
    ffi.pending = ctypes.addressof(plic.pending)
    ffi.level = ctypes.addressof(plic.level)
    ffi.enable = ctypes.addressof(plic.enable)
    ffi.threshold = ctypes.addressof(plic.threshold)
    ffi.claimed = ctypes.addressof(plic.claimed)
    return FfiParts(ffi)


def _build_bp_ffi(bp_addrs: list[int] | None) -> FfiParts:
    ffi = defs_gen.FfiBpCtx()
    if not bp_addrs:
        return FfiParts(ffi)
    arr = (ctypes.c_uint64 * len(bp_addrs))()
    for i, addr in enumerate(bp_addrs):
        arr[i] = mask64(addr)
    ffi.addrs = ctypes.addressof(arr)
    ffi.count = len(bp_addrs)
    return FfiParts(ffi, (arr,))


def _build_watchdog_ffi(
    timeout_ns: int,
) -> tuple[defs_gen.FfiWatchdogCtx, bool]:
    """时钟源超时时间的 FFI 结构与"是否提供"标志; 0 表示禁用, 不传指针."""
    ffi = defs_gen.FfiWatchdogCtx()
    if not timeout_ns:
        return ffi, False
    ffi.timeout_ns = mask64(int(timeout_ns))
    return ffi, True


def _build_hart_ffi(hart: HartRunConfig) -> defs_gen.FfiHartCtx:
    """构造 hart 分组的 FFI 结构; ext_irq 由中断分组给出, 见 run_parallel."""
    ffi = defs_gen.FfiHartCtx()
    ffi.states = ctypes.addressof(hart.states) if hart.states is not None else 0
    ffi.harts_num = hart.harts_num
    ffi.instr_group = ctypes.addressof(hart.result)
    ffi.stop_flag = _addr_or_zero(hart.stop_flag)
    return ffi


def _build_mem_ffi(mem: MemRunConfig) -> MemParts:
    """构造内存分组: 主存窗口、PMP 与 TLB 刷新计数."""
    ram = defs_gen.MemCtx()
    ram.ram = int(mem.ram_ptr) if mem.ram_ptr else 0
    ram.ram_size = mem.ram_size
    ram.ram_base = mem.ram_base
    ram.shadow_base = mem.shadow_base
    ram.shadow_size = mem.shadow_size
    pmp = _build_pmp_ffi(mem.pmp)
    ctx = defs_gen.FfiMemCtx()
    ctx.mem = ctypes.addressof(ram)
    ctx.pmp = ctypes.addressof(pmp.ctx)
    tlb = defs_gen.FfiTlbCtx()
    tlb.flush_cnt = _addr_or_zero(mem.flush_cnt)
    tlb.flush_cnt_per_hart = _addr_or_zero(mem.flush_cnt_per_hart)
    return MemParts(ctx=ctx, ram=ram, tlb=tlb, pmp=pmp)


def _build_dev_ffi(device: DeviceRunConfig) -> DeviceParts:
    """构造设备分组: 设备窗口表、UART、virtio、PLIC 与看门狗超时."""
    ctx = defs_gen.FfiDevicesCtx()
    windows = defs_gen.DevMMIOAddrInfo()
    holds: tuple[Any, ...] = ()
    if device.dev is not None:
        windows, keep = _build_device_windows(device.dev)
        if keep is not None:
            holds = (keep,)
        if device.dev.aplic_eoi is not None:
            ctx.aplic_base = device.dev.aplic_base
            ctx.aplic_eoi = ctypes.addressof(device.dev.aplic_eoi)
            ctx.aplic_num = device.dev.aplic_num
    ctx.dev = ctypes.addressof(windows)
    uart = _build_uart_ffi(device.uart)
    ctx.uart = ctypes.addressof(uart.ctx)
    virtio = _build_virtio_ffi(device.virtio)
    ctx.virtio = _addr_or_zero(virtio.ctx) if virtio.is_present else 0
    watchdog_ffi, has_watchdog = _build_watchdog_ffi(device.watchdog_timeout_ns)
    ctx.watchdog = _addr_or_zero(watchdog_ffi) if has_watchdog else 0
    plic = _build_plic_ffi(device.plic)
    # 看门狗结构同样只被 FFI 结构引用, 与窗口表一并持有至调用返回.
    return DeviceParts(
        ctx=ctx,
        uart=uart,
        virtio=virtio,
        plic=plic,
        holds=(windows, watchdog_ffi, *holds),
    )


def _build_intr_ffi(intr: InterruptRunConfig, harts_num: int) -> IntrParts:
    """构造中断分组: CLINT 副本与外部中断地址."""
    clint = ClintMarshal(intr.clint, harts_num)
    ctx = defs_gen.FfiInterruptCtx()
    ctx.clint = ctypes.addressof(clint.ctx)
    return IntrParts(ctx=ctx, clint=clint, ext_irq=_addr_or_zero(intr.ext_irq))


def kick_harts() -> None:
    """唤醒本轮全部 hart 与看门狗线程."""
    lib = loaded_lib()
    if lib is not None:
        lib.native_kick_harts()


def run_parallel(cfg: RunConfig) -> defs_gen.FfiVirtIoCtx | None:
    lib = loaded_lib()
    if lib is None:
        return None

    hart_ctx = _build_hart_ffi(cfg.hart)
    mem_parts = _build_mem_ffi(cfg.mem)
    dev_parts = _build_dev_ffi(cfg.device)
    intr_parts = _build_intr_ffi(cfg.interrupt, cfg.hart.harts_num)
    bp_parts = _build_bp_ffi(cfg.hart.bp_addrs)

    # ext_irq 与 PLIC 上下文在 FFI 结构中不属于对应的分组, 由装配方写入.
    hart_ctx.ext_irq = intr_parts.ext_irq
    intr_parts.ctx.plic = (
        _addr_or_zero(dev_parts.plic.ctx) if dev_parts.plic.is_present else 0
    )

    lib.run_parallel(
        ctypes.byref(hart_ctx),
        ctypes.byref(mem_parts.ctx),
        ctypes.byref(intr_parts.ctx),
        ctypes.byref(dev_parts.ctx),
        ctypes.byref(bp_parts.ctx),
        ctypes.byref(mem_parts.tlb),
    )

    intr_parts.clint.sync_back(cfg.interrupt.clint)

    # Return the virtio FFI struct so the caller can read back changed fields.
    return dev_parts.virtio.ctx if cfg.device.virtio else None
