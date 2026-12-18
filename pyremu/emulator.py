#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026
# Created at 2026/06/06 星期六 17:00:47
# Last modified at 2026/11/27 星期五

"""
多核 RISC-V 模拟器: 管理 Bus、CLINT、外设、多个 Hart 的执行流程.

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
import time

from pyremu.defaults.boot import DEFAULT_INITRAMFS_BOOTARGS
from pyremu.emu.hart import Hart
from pyremu.emu.load import LoadOps
from pyremu.emu.native import NativeOps
from pyremu.emu.run import RunOps, RunStopReason, TimeoutError
from pyremu.emu.setup import SetupOps
from pyremu.emu.state import BootState, ExecutionState, NativeState
from pyremu.emu.wfi import WfiOps
from pyremu.interrupt.fabric import InterruptFabric
from pyremu.interrupt.irq_sink import DeviceIrqSink
from pyremu.memory.assembly import create_bus
from pyremu.nexus import (
    FfiExtIrqCtx,
    HookContextBuilder,
    kick_harts,
)
from pyremu.peripheral.assembly import DeviceSet
from pyremu.platform import PeripheralConfig, PlatformConfig
from pyremu.preload.binaries import ImageKind, LoadedImage
from pyremu.utils.type_aux.string import fmt_hexdump
from pyremu.utils.wrapper import silent_on_err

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
        raw_periph = kwargs.get("periph")
        periph = (
            raw_periph
            if isinstance(raw_periph, PeripheralConfig)
            else PeripheralConfig(clint_base=0x0200_0000)
        )
        return PlatformConfig.with_overrides(kwargs, periph=periph)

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

        # 本次启动装载的设备树、initramfs 与命令行, 由 LoadOps 写入.
        self._boot = BootState(
            bootargs=(
                bootargs if bootargs is not None else DEFAULT_INITRAMFS_BOOTARGS
            )
        )
        # 已装入映像的登记表: (类别, 物理起始地址) -> 映像.
        self._images: dict[tuple[ImageKind, int], LoadedImage] = {}

        # 时间源、执行计数与停止通道, 由各操作类共享.
        self._exec = ExecutionState()

        # 终端 I/O 管理器, 由 _init_termio 在 UART 就绪后创建
        # 后台线程管理标准输入与标准输出.
        self._termio = None

        # 资源是否已释放, 供 close() 幂等使用. 生命周期结束时须显式关闭
        # termio 的管道与 UART 日志文件, 否则每个实例泄漏文件描述符;
        # 进程内的描述符编号达到 1024 之后 select() 无法监视.
        self._closed = False

        # 外部中断共享上下文: 接收守护线程写入 UART 数据后置 pending 为 1,
        # Rust 循环检出后退出本轮, 以便 Python 把 PLIC 中断同步到 mip.
        # ctypes.Structure 实例构造时字段自动清零.
        self._native_ext_irq = FfiExtIrqCtx()

        # WFI 唤醒事件: 全部 hart 等待时用于阻塞而非轮询
        self._wake_event = threading.Event()

        # 共享总线
        self.bus = create_bus(config)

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

        # 全部 hart, 由 _create_harts 原地填充.
        # 本列表先于 hart 创建而存在, 使早于 hart 创建的
        # 外设可直接持有它.
        self.harts: list[Hart] = []
        self._create_harts(config)

        # 加速执行引擎的状态, 由 NativeOps 与装配步骤共同建立.
        self._native = NativeState()

        # 加速执行钩子构建器; None 表示不注册钩子.
        self._hook_builder: HookContextBuilder | None = None
        # 纯 Python 指令循环使用的追踪器; None 表示不追踪.
        self._python_tracer = None

        # 断点地址表
        self._bp_addrs: list[int] = []

        self._init_termio()
        self._init_for_speedup_lib()

    @property
    def config(self) -> PlatformConfig:
        return self._cfg

    def set_hook(
        self,
        builder: HookContextBuilder | None,
        python_tracer=None,
    ) -> None:
        """设置执行钩子构建器, 以及纯 Python 路径使用的追踪器."""
        self._hook_builder = builder
        self._python_tracer = python_tracer

    def disable_native_execution(self) -> None:
        """关闭原生批量执行, 使后续 run() 走纯 Python 指令循环."""
        self._native.hart_states = None

    @property
    def peripherals(self) -> DeviceSet:
        return self._peripherals

    @property
    def boot_state(self) -> BootState:
        """本次启动装载的设备树、initramfs 与命令行."""
        return self._boot

    @property
    def harts_num(self) -> int:
        return self._cfg.harts_num

    @property
    def interrupts(self) -> InterruptFabric:
        """当前平台的中断控制器组."""
        return self._interrupts

    @property
    def cycle(self) -> int:
        return self._exec.cycles

    @property
    def total_instructions(self) -> int:
        return self._exec.total_instrs

    @property
    def prog_cnt(self) -> int:
        return self._cfg.prog_cnt

    def snapshot_runtime_state(self) -> dict:
        """导出执行循环与加速引擎之间的运行期计数."""
        return {
            "cycles": int(self._exec.cycles),
            "total_instrs": int(self._exec.total_instrs),
            "mtime_instr_frac": int(self._exec.mtime_instr_frac),
            "clint_msip_edge": list(self._native.clint_msip_edge),
            "clint_msip_prev": list(self._native.clint_msip_prev),
        }

    def restore_runtime_state(self, state: dict) -> None:
        """恢复运行期计数并清除停止标志、缓存与临时加速状态."""
        self._exec.cycles = int(state.get("cycles", 0))
        self._exec.total_instrs = int(state.get("total_instrs", 0))
        self._exec.mtime_instr_frac = int(state.get("mtime_instr_frac", 0))
        self._exec.prev_all_exec_cnt = 0
        self._exec.stop_flag.value = 0
        self._exec.stop_reason = RunStopReason.NONE
        self._exec.timeout_deadline = 0.0
        self._exec.last_clock_sync = time.monotonic()
        ext = self._native_ext_irq
        ext.pending = 0
        ext.sources = 0
        ext.max_priority = 0
        ext.host_work = 0
        ext.device_work = 0
        self._wake_event.clear()
        self.bus.invalidate_l2()
        self.bus.note_tlb_flush()
        for hart in self.harts:
            hart.itlb.flush_all()
            hart.dtlb.flush_all()
            hart.pmp.invalidate_cache()
        edge = [int(v) & 0x7F for v in state.get("clint_msip_edge", ())]
        prev = [int(v) & 1 for v in state.get("clint_msip_prev", ())]
        total = len(self.harts)
        if (
            len(edge) == total
            and len(prev) == total
            and len(self._native.clint_msip_edge) == total
        ):
            self._native.clint_msip_edge = edge
            self._native.clint_msip_prev = prev
        elif len(self._native.clint_msip_edge) == total:
            self._native.clint_msip_edge = [0] * total
            self._native.clint_msip_prev = [0] * total
        self._native.pmp_cfg_snapshot = b""
        self._native.pmp_addr_snapshot = b""
        self._native.tlb_flush_cnt_before = self.bus.tlb_flush_cnt.value
        self._native.warned_infinite_virtio = False

    def wake(self) -> None:
        """唤醒处于 WFI 等待的 hart, 不改变停止标志."""
        self._wake_event.set()
        kick_harts()

    def request_host_service(self) -> None:
        """请求引擎退出本轮, 由主循环排空链路到达帧并注入设备."""
        self._native_ext_irq.host_work = 1
        self.wake()

    def request_device_service(self) -> None:
        """请求引擎在指令边界或 WFI 内服务设备宿主数据, 不退出本轮."""
        self._native_ext_irq.device_work = 1
        self.wake()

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

    def remove_breakpoint(self, addr: int) -> None:
        """移除已登记的停止地址; 地址未登记时忽略."""
        while addr in self._bp_addrs:
            self._bp_addrs.remove(addr)

    @property
    def stop_reason(self) -> RunStopReason:
        """最近一次连续执行的停止原因."""
        return self._exec.stop_reason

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

    def close(self) -> None:
        """释放本 Emulator 占用的全部输入输出资源; 重复调用不产生效果.

        调试器退出、测试清理与对象回收时调用. 先停止 TerminalIO, 使残留的
        发送数据在 UART 日志关闭之前完成归档; 再经 stoppable 能力视图停止
        其余设备, 包括看门狗线程、UART 的 hart 日志文件与磁盘映像的文件
        描述符. TerminalIO.stop() 关闭 6 个管道文件描述符; 不释放时每个实例
        占用 6 个, 进程内的描述符编号达到 1024 之后 select() 无法监视.
        """
        if self._closed:
            return
        if self._termio is not None:
            self._termio.stop()
        for ops in self._native.device_ops:
            ops.stop()
        for dev in self.peripherals.stoppable:
            dev.stop()
        self._closed = True

    def dump_memory(self, addr: int, size: int) -> bytes:
        """读取物理内存的 *size* 字节."""
        return self.bus.read(addr, size)

    def mem_hexdump(self, addr: int, size: int) -> str:
        """返回物理内存的十六进制转储字符串; 读取失败返回提示文本."""
        data = self.bus.try_read(addr, size)
        if data is None:
            return "(无法读取该地址)"
        return fmt_hexdump(data, addr)

    @silent_on_err
    def __del__(self) -> None:
        """对象回收时释放资源: 未显式调用 close() 的实例在此释放文件描述符."""
        self.close()
