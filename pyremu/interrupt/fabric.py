# SPDX-LICENSE-IDENTIFIER: MIT
"""中断控制器装配: 创建控制器并完成 MMIO 注册、源路由与 hart 接线.

其余包只经本模块取得中断控制器, 不直接导入具体控制器. 平台模式之间的差异
只在本文件的 ``create`` 中出现一次.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, TYPE_CHECKING

from pyremu.interrupt.aplic import APLIC
from pyremu.interrupt.clint import CLINT
from pyremu.interrupt.consts import IID_EXT_MIN
from pyremu.interrupt.imsic import IMSIC, ImsicRouting
from pyremu.interrupt.plic import PLIC
from pyremu.platform import InterruptMode, IrqDomain, PlatformConfig

if TYPE_CHECKING:
    from pyremu.interrupt.irq_sink import DeviceIrqSink
    from pyremu.memory.bus import Bus


@dataclass(frozen=True)
class ControllerSet:
    """一组按中断模式选出的控制器; 未使用的成员为 None."""

    clint: CLINT
    plic: PLIC | None = None
    imsic: IMSIC | None = None
    aplic: APLIC | None = None
    aplic_m: APLIC | None = None


class InterruptFabric:
    """当前平台的一组中断控制器.

    ``clint`` 始终存在; ``plic`` 与 ``imsic``、``aplic`` 按中断模式二选一.
    ``aplic_m`` 只在 AIA 且配置了 M 域基址时创建.
    """

    def __init__(
        self,
        controllers: ControllerSet,
        sink: DeviceIrqSink,
    ) -> None:
        self.clint = controllers.clint
        self.plic = controllers.plic
        self.imsic = controllers.imsic
        self.aplic = controllers.aplic
        self.aplic_m = controllers.aplic_m
        self.sink = sink

    @classmethod
    def create(
        cls,
        config: PlatformConfig,
        sink: DeviceIrqSink,
        kick: Callable[[], None],
        wake: Callable[[], None],
    ) -> InterruptFabric:
        """按 ``interrupt_mode`` 创建控制器, 并登记中断源路由."""
        clint = CLINT(
            harts_num=config.harts_num, base_addr=config.periph.clint_base
        )
        if config.interrupt_mode != InterruptMode.AIA:
            plic = PLIC(
                base_addr=config.periph.plic_base,
                irqs_num=128,
                num_contexts=2 * config.harts_num,
            )
            # legacy 模式下全部中断源交给 PLIC.
            sink.set_fallback(plic)
            return cls(
                controllers=ControllerSet(clint=clint, plic=plic),
                sink=sink,
            )
        p = config.periph
        if not (p.imsic_m_base and p.imsic_s_base and p.aplic_s_base):
            raise SystemExit(
                "AIA 模式需要非零的 IMSIC 与 APLIC 基址; 请设置 "
                "IMSIC_M_BASE, IMSIC_S_BASE 与 APLIC_S_BASE"
            )
        imsic = IMSIC(
            harts_num=config.harts_num,
            m_base_addr=p.imsic_m_base,
            s_base_addr=p.imsic_s_base,
            routing=ImsicRouting(
                ipi_target=clint,  # 路由 IPI 到 CLINT MSIP
                kick=kick,
                wake=wake,
            ),
        )
        aplic = APLIC(imsic=imsic, base_addr=p.aplic_s_base, irqs_num=128)
        sink.set_fallback(aplic)
        aplic_m: APLIC | None = None
        if p.aplic_m_base:
            aplic_m = APLIC(
                imsic=imsic,
                base_addr=p.aplic_m_base,
                irqs_num=128,
                is_mmode=True,
            )
            for slot in p.slots:
                if (
                    slot.base
                    and slot.irq
                    and slot.irq_domain is IrqDomain.MACHINE
                ):
                    eiid = slot.option("eiid", IID_EXT_MIN)
                    if not isinstance(eiid, int):
                        raise ValueError(f"槽位 {slot.name} 的 eiid 须为整数")
                    aplic_m.bind_source(slot.irq, 0, eiid)
                    sink.bind(slot.irq, aplic_m)
        return cls(
            controllers=ControllerSet(
                clint=clint,
                imsic=imsic,
                aplic=aplic,
                aplic_m=aplic_m,
            ),
            sink=sink,
        )

    def attach(self, bus: Bus) -> None:
        """把各控制器注册到总线."""
        bus.add_device(self.clint.base_addr, self.clint)
        if self.imsic is not None:
            bus.add_device(self.imsic.m_base_addr, self.imsic)
        if self.aplic is not None:
            bus.add_device(self.aplic.base_addr, self.aplic)
        if self.aplic_m is not None:
            bus.add_device(self.aplic_m.base_addr, self.aplic_m)
        if self.plic is not None:
            bus.add_device(self.plic.base_addr, self.plic)

    @property
    def wired_router(self) -> PLIC | APLIC:
        """有线设备中断的路由目标: legacy 为 PLIC, AIA 为 APLIC S 域."""
        if self.aplic is not None:
            return self.aplic
        assert self.plic is not None, "平台未注册有线中断控制器"
        return self.plic

    def bind_hart(self, hart) -> None:
        """把本平台的控制器接到一个 hart 上."""
        hart.interrupt_ctrl = self.clint
        hart.plic = self.plic
        hart.imsic = self.imsic

    def bind_ffi_states(self, states) -> None:
        """登记引擎使用的 hart 状态数组; 只有 IMSIC 需要."""
        if self.imsic is not None:
            self.imsic.bind_ffi_states(states)

    def reset(self) -> None:
        """清除各控制器的运行期状态."""
        for ctrl in (self.plic, self.imsic, self.aplic, self.aplic_m):
            if ctrl is not None:
                ctrl.reset()

    def controllers(self) -> tuple[object, ...]:
        """已注册的控制器, 供调试视图遍历."""
        return tuple(
            ctrl
            for ctrl in (self.clint, self.plic, self.imsic, self.aplic)
            if ctrl is not None
        )
