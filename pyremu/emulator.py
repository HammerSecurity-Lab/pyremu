#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026
# Created at 2026/06/06 星期六 17:00:47
# Last modified at 2026/11/27 星期五

"""
多核 RISC-V 模拟器 — 管理 Bus、CLINT、外设、多个 Hart 的执行流程.

上电后 hart 从可配置的复位向量开始执行.
裸金属固件应被直接加载到复位向量对应的物理地址.

平台拓扑通过 PlatformConfig 描述, 外设按配置自动创建并注册.
可选生成设备树二进制数据 (DTB) 供固件以 a1 寄存器接收.

装配、装载、执行循环与加速执行引擎的状态同步分别实现在pyremu/emu的
四个模块中, 本模块只保留构造流程与对外的公开接口.

Usage:
    from pyremu.platform import PlatformConfig

    cfg = PlatformConfig.sifive_u54()
    emu = Emulator(cfg)
    emu.load_code(addr=0x80000000, code=my_firmware)
    emu.step()        # 所有 hart 各执行一条指令
    emu.run()         # 连续执行, 直至固件执行停机序列 (semihosting SYS_EXIT)
"""

from __future__ import annotations

import threading
from typing import Any, TYPE_CHECKING

from pyremu.defaults.boot import DEFAULT_INITRAMFS_BOOTARGS
from pyremu.emu.hart import Hart
from pyremu.emu.load import LoadOps
from pyremu.emu.native import NativeOps
from pyremu.emu.run import RunOps, RunStopReason, TimeoutError
from pyremu.emu.setup import SetupOps
from pyremu.emu.state import ExecutionState, NativeState
from pyremu.emu.wfi import WfiOps
from pyremu.interrupt.controller import InterruptController
from pyremu.interrupt.fabric import InterruptFabric
from pyremu.interrupt.irq_sink import DeviceIrqSink
from pyremu.nexus import FfiExtIrqCtx, kick_harts
from pyremu.platform import PeripheralConfig, PlatformConfig
from pyremu.platform.devices import DeviceSet
from pyremu.utils import dev_tree
from pyremu.utils.str_aux import fmt_hexdump
from pyremu.utils.wrapper import silent_on_err

if TYPE_CHECKING:
    from pyremu.interrupt.aplic import APLIC
    from pyremu.interrupt.clint import CLINT
    from pyremu.interrupt.imsic import IMSIC
    from pyremu.interrupt.plic import PLIC
    from pyremu.memory.bus import Device

__all__ = ["Emulator", "RunStopReason", "TimeoutError"]


class Emulator(LoadOps, NativeOps, RunOps, SetupOps, WfiOps):
    """多核 RISC-V 模拟器.

    管理 N 个 hart, 共享总线、中断控制器和外设.
    提供 step / run 执行循环及状态检查辅助方法.
    """

    @staticmethod
    def _build_default_config(**kwargs: int) -> PlatformConfig:
        """缺少时使用默认配置."""
        if not kwargs:
            return PlatformConfig.basic_machine()
        periph_kw = {"clint_base": 0x0200_0000}
        plat_kw: dict[str, Any] = {"periph": PeripheralConfig(**periph_kw)}
        for field_name in PlatformConfig.__dataclass_fields__:
            if field_name in kwargs:
                plat_kw[field_name] = kwargs[field_name]
        return PlatformConfig(**plat_kw)

    def __init__(
        self,
        config: PlatformConfig | None = None,
        bootargs: str | None = None,
        **kwargs: int,
    ) -> None:
        """根据 *config* 初始化模拟器.

        兼容 kwargs 传参方式: ``Emulator(harts_num=4, ram_base=0, ...)`` 等价于
        用对应字段构建 Minimal PlatformConfig.
        *config* 传入时忽略 **kwargs.
        """
        if config is None:
            config = self._build_default_config(**kwargs)

        # 装配前再检查调用方有没有在构造配置后修改了外设基址
        config.validate()
        self._cfg = config

        # 最近一次写入设备树的物理地址
        self._dtb_addr: int | None = None
        # 最近一次写入的设备树字节数
        self._dtb_size: int = 0
        # 最近一次写入的设备树内容
        self._dtb_blob: bytes | None = None

        self._bootargs = (
            bootargs if bootargs is not None else DEFAULT_INITRAMFS_BOOTARGS
        )

        # 时间源、执行计数与停止通道, 由各操作类共享.
        self._exec = ExecutionState()

        # initramfs 的物理范围, 由 load_initrd 设置, 未加载时为 None;
        # build_default_dtb 据此写入 /chosen 下的 linux,initrd-start 与
        # linux,initrd-end.
        self._initrd: dev_tree.Initrd | None = None

        # 终端 I/O 管理器, 由 _init_termio 在 UART 就绪后创建; 后台线程管理标准
        # 输入与标准输出.
        self._termio = None

        # 资源是否已释放, 供 close() 幂等使用. 生命周期结束时须显式关闭 termio
        # 的管道与 UART 日志文件, 否则每个实例泄漏文件描述符; 进程内的
        # 描述符编号达到 1024 之后 select() 无法监视.
        self._closed = False

        # 外部中断共享上下文: 接收守护线程写入 UART 数据后置 pending 为 1,
        # Rust 循环检出后退出本轮, 以便 Python 把 PLIC 中断同步到 mip.
        # ctypes.Structure 实例构造时字段自动清零.
        self._native_ext_irq = FfiExtIrqCtx()

        # WFI 唤醒事件 — 全部 hart 等待时用于阻塞而非轮询
        self._wake_event = threading.Event()

        # 共享总线
        self.bus = self._create_bus(config)

        # 设备中断投递目标: 设备经 on_irq 持有本对象, 不持有 Emulator 的绑定
        # 方法, 理由见 DeviceIrqSink. 中断源编号与中断控制器的对应关系由装配
        # 对象经 set_fallback 与 bind 登记.
        self._irq_sink = DeviceIrqSink(
            self._native_ext_irq, self._wake_event, kick=kick_harts
        )
        # 中断控制器由装配对象统一创建并注册; 本模块不导入具体控制器.
        self._interrupts = InterruptFabric.create(
            config,
            sink=self._irq_sink,
            kick=kick_harts,
            wake=self._wake_event.set,
        )
        self._interrupts.attach(self.bus)

        # 外设按配置创建并注册, 基址取 0 的设备不在集合中.
        self._peripherals: DeviceSet = DeviceSet({})
        self._setup_peripherals(config)

        # 全部 hart, 由 _create_harts 原地填充. 本列表先于 hart 创建而存在, 使
        # 早于 hart 创建的外设可直接持有它.
        self.harts: list[Hart] = []
        self._create_harts(config)

        # 加速执行引擎的状态, 由 NativeOps 与装配步骤共同建立.
        self._native = NativeState()

        # 断点地址表
        self._bp_addrs: list[int] = []

        # WFI 空闲轮询回调: 调试器设为其标准输入转发函数, 使内核处于 WFI 等待
        # 期间用户输入仍能及时写入 UART 接收路径并触发中断唤醒.
        # fn: () -> bool
        self._stdin_forward_callback: Any = None

        self._init_termio()
        self._init_for_speedup_lib()

    @property
    def config(self) -> PlatformConfig:
        return self._cfg

    @property
    def peripherals(self) -> DeviceSet:
        return self._peripherals

    @property
    def dtb_addr(self) -> int | None:
        """最近一次写入设备树的物理地址; 未写入时为 None."""
        return self._dtb_addr

    @property
    def dtb_size(self) -> int:
        """最近一次写入的设备树字节数; 未写入时为 0."""
        return self._dtb_size

    @property
    def dtb_blob(self) -> bytes | None:
        """最近一次写入的设备树内容; 未写入时为 None."""
        return self._dtb_blob

    @property
    def initrd(self) -> dev_tree.Initrd | None:
        """initramfs 的物理范围; 未加载时为 None."""
        return self._initrd

    @property
    def bootargs(self) -> str | None:
        """写入 /chosen/bootargs 的命令行; 未给出时为 None."""
        return self._bootargs

    @property
    def harts_num(self) -> int:
        return self._cfg.harts_num

    #  中断控制器与设备
    #
    # 实例由 InterruptFabric 与 DeviceSet 持有, 本类只做转发. 写入保留给调试
    # 与用例替换实例使用: 替换控制器只改变装配对象中的引用, 已接线的 hart 仍
    # 持有原实例.

    @property
    def clint(self) -> CLINT:
        return self._interrupts.clint

    @clint.setter
    def clint(self, value: CLINT) -> None:
        self._interrupts.clint = value

    @property
    def plic(self) -> PLIC | None:
        return self._interrupts.plic

    @plic.setter
    def plic(self, value: PLIC | None) -> None:
        self._interrupts.plic = value

    @property
    def imsic(self) -> IMSIC | None:
        return self._interrupts.imsic

    @imsic.setter
    def imsic(self, value: IMSIC | None) -> None:
        self._interrupts.imsic = value

    @property
    def aplic(self) -> APLIC | None:
        return self._interrupts.aplic

    @aplic.setter
    def aplic(self, value: APLIC | None) -> None:
        self._interrupts.aplic = value

    @property
    def uart(self) -> Device | None:
        return self._peripherals.get("uart")

    @uart.setter
    def uart(self, value: Device | None) -> None:
        self._peripherals.set_device("uart", value)

    @property
    def spi(self) -> Device | None:
        return self._peripherals.get("spi")

    @spi.setter
    def spi(self, value: Device | None) -> None:
        self._peripherals.set_device("spi", value)

    @property
    def i2c(self) -> Device | None:
        return self._peripherals.get("i2c")

    @i2c.setter
    def i2c(self, value: Device | None) -> None:
        self._peripherals.set_device("i2c", value)

    @property
    def gpio(self) -> Device | None:
        return self._peripherals.get("gpio")

    @gpio.setter
    def gpio(self, value: Device | None) -> None:
        self._peripherals.set_device("gpio", value)

    @property
    def virtio_blk(self) -> Device | None:
        return self._peripherals.get("virtio_blk")

    @virtio_blk.setter
    def virtio_blk(self, value: Device | None) -> None:
        self._peripherals.set_device("virtio_blk", value)

    @property
    def virtio_net_s(self) -> Device | None:
        return self._peripherals.get("virtio_net_s")

    @virtio_net_s.setter
    def virtio_net_s(self, value: Device | None) -> None:
        self._peripherals.set_device("virtio_net_s", value)

    @property
    def virtio_net_m(self) -> Device | None:
        return self._peripherals.get("virtio_net_m")

    @virtio_net_m.setter
    def virtio_net_m(self, value: Device | None) -> None:
        self._peripherals.set_device("virtio_net_m", value)

    @property
    def watchdog(self) -> Device | None:
        return self._peripherals.get("watchdog")

    @watchdog.setter
    def watchdog(self, value: Device | None) -> None:
        self._peripherals.set_device("watchdog", value)

    @property
    def crng(self) -> Device | None:
        return self._peripherals.get("crng")

    @crng.setter
    def crng(self, value: Device | None) -> None:
        self._peripherals.set_device("crng", value)

    @property
    def power_ctrl(self) -> Device | None:
        return self._peripherals.get("power_ctrl")

    @power_ctrl.setter
    def power_ctrl(self, value: Device | None) -> None:
        self._peripherals.set_device("power_ctrl", value)

    @property
    def boot_addr_reg(self) -> Device | None:
        return self._peripherals.get("boot_addr")

    @boot_addr_reg.setter
    def boot_addr_reg(self, value: Device | None) -> None:
        self._peripherals.set_device("boot_addr", value)

    @property
    def cycle(self) -> int:
        return self._exec.cycles

    @property
    def total_instructions(self) -> int:
        return self._exec.total_instrs

    @property
    def prog_cnt(self) -> int:
        return self._cfg.prog_cnt

    @property
    def irq_route(self) -> dict[int, InterruptController]:
        """中断源编号与中断控制器的对应关系.

        由 _setup_interrupt_controllers 填充.
        """
        return self._irq_sink.irq_route

    @property
    def irq_sink(self) -> DeviceIrqSink:
        """设备中断投递目标, 供 Emulator 之外的调用方修改中断线电平.

        调用形式为 ``emu.irq_sink(source, pending)``: 按中断源编号选中处理该
        中断源的控制器, 写入其挂起状态并置 ext_irq 通知位. 设备经构造参数
        ``on_irq`` 持有同一对象, 理由见 DeviceIrqSink.
        """
        return self._irq_sink

    def notify_processor(self) -> None:
        """通知处理器暂停执行.

        供磁盘、串口与调试器的 Ctrl+Q 处理等外部实体调用: 置
        stop_flag, 加速执行引擎逐指令检查该标志, 在本轮加速执行内退出, 并唤醒
        处于 WFI 等待的 hart. 模拟器自身不设定时停机的线程, 需要按时间或条件
        暂停的外部设备都经本接口通知处理器; 这是打断连续执行的唯一通道.
        """
        self._exec.stop_flag.value = 1
        self._wake_event.set()
        kick_harts()

    def add_breakpoint(self, addr: int) -> None:
        """登记连续执行的停止地址.

        地址命中时 ``run()`` 以 ``BREAKPOINT`` 停止. 地址表与调试器注入的
        断点相同: 纯 Python 循环在每步之前比对, 加速执行引擎在每条指令执行
        之前比对.
        """
        if addr not in self._bp_addrs:
            self._bp_addrs.append(addr)

    def dump_hart_regs(self, hart_id: int = 0) -> dict:
        """导出指定 hart 的关键寄存器状态."""
        h = self.harts[hart_id]
        return {
            "hart_id": h.id,
            "pc": h.pc,
            "mode": h.mode.name,
            "mstatus": hex(h.mstatus_val),
            "mepc": hex(h.mepc_val),
            "mcause": hex(h.mcause_val),
            "mtval": hex(h.mtval_val),
            "mie": h.mie,
            "gprs": {f"x{i}": hex(h.gprs[i]) for i in range(32)},
        }

    def dump_memory(self, addr: int, size: int) -> bytes:
        """读取物理内存的 *size* 字节."""
        return self.bus.read(addr, size)

    def mem_hexdump(self, addr: int, size: int) -> str:
        """返回物理内存的十六进制转储字符串; 读取失败返回提示文本."""
        data = self.bus.try_read(addr, size)
        if data is None:
            return "(无法读取该地址)"
        return fmt_hexdump(data, addr)

    def close(self) -> None:
        """释放本 Emulator 占用的全部输入输出资源; 重复调用不产生效果.

        调试器退出、测试清理与对象回收时调用. 先停止看门狗线程, 再停止
        TerminalIO 并关闭 UART 的 hart 日志文件: 线程退出之后不会再触碰已经
        停用的中断控制器与串口. TerminalIO.stop() 关闭 3 个管道, 共 6 个文件
        描述符; 不释放时每个实例占用 6 个文件描述符, 进程内的描述符编号达到
        1024 之后 select() 无法监视.
        """
        if self._closed:
            return
        if self.watchdog is not None:
            self.watchdog.stop()
        if self._termio is not None:
            self._termio.stop()
        if self.uart is not None:
            self.uart.close_logs()
        self._closed = True

    @silent_on_err
    def __del__(self) -> None:
        """对象回收时释放资源: 未显式调用 close() 的实例在此释放文件描述符."""
        self.close()
