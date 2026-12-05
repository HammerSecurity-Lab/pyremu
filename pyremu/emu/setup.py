#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""SetupOps — 共享总线、中断控制器、外设、hart 与加速执行引擎的装配.

Emulator 的构造流程先声明共享字段, 再依次调用这里各步骤.
"""

import ctypes
import sys
from typing import Any

from pyremu.core.hart import RatifiedHartAttrs
from pyremu.emu.hart import Hart
from pyremu.memory.bus import Bus
from pyremu.memory.l2cache import L2Cache
from pyremu.nexus import (
    FfiUartCtx,
    HartState,
    InstrToBeExec,
    native_available,
    termio_set_emu_kick,
    termio_set_emu_stop_flag,
)
from pyremu.platform import PlatformConfig
from pyremu.platform.devices import build_peripherals, DeviceBuildContext
from pyremu.termio import TerminalIO


class SetupOps:
    """初始化步骤: 共享总线、中断控制器、外设、hart 与加速执行引擎的
    初始化状态."""

    @staticmethod
    def _create_bus(config: PlatformConfig) -> Bus:
        """创建共享总线, 并按配置注册引导只读存储器."""
        bus = Bus(
            ram_size=config.ram_size,
            ram_base=config.ram_base,
            l2_cache=L2Cache(size=config.l2_size),
        )
        # 基址取 0 时不注册引导只读存储器.
        if config.rom_base:
            bus.add_boot_rom(config.rom_base, config.rom_size)
        return bus

    def _setup_peripherals(self, config: PlatformConfig) -> None:
        """按配置创建并注册外设与看门狗设备.

        构造与注册由平台层完成; 本函数只保存设备集合, 公开属性按名称从中读取.
        基址取 0 的设备不在集合中.
        """
        self._peripherals = build_peripherals(
            DeviceBuildContext(
                config=config,
                bus=self.bus,
                int_ctrl=self._interrupts.wired_router,
                irq_sink=self._irq_sink,
                stop_flag=self._exec.stop_flag,
                wake_event=self._wake_event,
                mem_read=self.bus.main_mem.read,
                mem_write=self.bus.main_mem.write,
            )
        )

    def _create_harts(self, config: PlatformConfig) -> None:
        """按配置创建全部 hart, 注入内存后端与中断控制器,
        并原地填入 ``self.harts``.

        调用本步时 ``self.bus``、设备集合与中断控制器装配均已就绪;
        ``self.harts`` 由构造流程置为空列表, 本函数只向其追加, 不另建列表.
        """
        attrs = RatifiedHartAttrs.from_platform(config.pmp_entries, config.isa)
        console = self._peripherals.console
        for i in range(config.harts_num):
            h = Hart(id=i, ratified_hart_attrs=attrs)
            h.pc = config.prog_cnt
            h.mem_read_phy = self.bus.read
            if console is None:
                h.mem_write_phy = self.bus.write
            else:
                h.mem_write_phy = console.wrap_phy_write(h.id, self.bus.write)
            h.bus = self.bus
            self._interrupts.bind_hart(h)
            self.harts.append(h)

        # 互引用: 每个 hart 持有全 hart 列表, 供 mfence.did 等广播操作使用.
        for h in self.harts:
            h.all_harts = self.harts

    def rebuild_harts(self) -> None:
        """按当前配置重建全部 hart, 逐 hart 接线与构造时一致.

        供调试器的 restart 使用. 重建复用 ``_create_harts``, 以免与构造流程各写
        一份接线, 造成 UART 写包装或 IMSIC 引用只在其中一处生效. 重建之后必须
        重新绑定加速执行引擎的 PMP 缓冲区与各 hart 的状态数组: 这些缓冲区在构造
        时按 hart 切片绑定, 不重新绑定则固件在引擎内写入的条目落在旧对象上,
        Python 侧读到的 PMP 始终为空.
        """
        self.harts = []
        self._create_harts(self._cfg)
        self._bind_pmp_buffers()
        self._native.pmp_cfg_snapshot = bytes(self._native.pmp_cfg_buf)
        self._native.pmp_addr_snapshot = bytes(self._native.pmp_addr_buf)
        if self._native.hart_states is not None:
            for i, hart in enumerate(self.harts):
                hart.marshall_isa_exts(self._native.hart_states[i])

    def reset_internal_state(self) -> None:
        """清除上一轮运行留在模拟器内部的状态, 供调试器的 restart 使用.

        覆盖 L2 缓存的全部条目、TLB 刷新计数与 virtqueue 索引, 以及加速
        执行引擎镜像的 CLINT 边沿与指令计数. 平台装配不受影响.
        """
        l2 = self.bus.l2
        if l2 is not None:
            l2.invalidate_all()
        # 递增全局刷新计数, 使引擎在下一轮丢弃既有翻译条目.
        self.bus.note_tlb_flush()
        for dev in self._peripherals.resettable:
            dev.reset()
        # 设备重置可能拉低中断线, 故控制器放在其后清空.
        self._interrupts.reset()
        # CLINT 边沿镜像只在启用加速执行时建立, 纯 Python 路径没有该数组.
        for i, _ in enumerate(self._native.clint_msip_prev):
            self._native.clint_msip_prev[i] = 0
            self._native.clint_msip_edge[i] = 0
        self._exec.prev_all_exec_cnt = 0
        self._exec.mtime_instr_frac = 0
        self._exec.stop_flag.value = 0

    def _init_termio(self) -> None:
        """初始化终端 I/O 管理器.

        管理器封装 Rust termio 后台线程或 Python 回退实现, 持续把宿主标准输入的
        字节写入 UART 接收路径, 并把 UART 发送的字节输出到宿主标准输出. 调用本步
        时 UART 已构造完毕, 可安全注入.
        """
        console = self._peripherals.console
        if console is None or self._termio is not None:
            return
        try:
            stdin_fd = sys.stdin.fileno()
            stdout_fd = sys.stdout.fileno()
        except OSError, ValueError:
            return
        self._termio = TerminalIO(
            uart=console,
            wake_event=self._wake_event,
            stdio_fds=(stdin_fd, stdout_fd),
            ext_irq=self._native_ext_irq,
            on_irq=self._irq_sink,
            on_stop=self.notify_processor,
        )
        # 运行循环每轮把终端输入搬运到 UART; 输入由 TerminalIO 的后端读取.
        self._stdin_forward_callback = self._termio.drain_rx_feed_uart
        termio_set_emu_stop_flag(ctypes.addressof(self._exec.stop_flag))
        # 只置位停止标志不会唤醒停驻的看门狗、时钟线程与 WFI 中的 hart;
        # 注入引擎的唤醒函数, 使 Ctrl+Q 与设备中断走同一条唤醒路径.
        termio_set_emu_kick()

    def _init_for_speedup_lib(self) -> None:
        """初始化加速执行所需的状态.

        建立与 Rust ``HartState`` / ``InstrToBeExec`` 结构体对应的 ctypes 数组,
        并把总线 RAM 的 bytearray 表示为 FFI 层可读写的 ctypes 指针. Emulator 的
        构造流程在 termio 与 hart 就绪后调用一次.
        """
        # 环境变量未显式设置且没有 TTY termio 时不启用加速执行, 避免后台线程
        # 泄漏与内存膨胀.
        self._native.uart_ffi: Any = None
        if self._termio is None or not native_available():
            return

        self._native.instr_group = InstrToBeExec()

        harts_num = len(self.harts)
        self._native.hart_states = (HartState * harts_num)()
        for i, hart in enumerate(self.harts):
            hart.marshall_isa_exts(self._native.hart_states[i])
        self._interrupts.bind_ffi_states(self._native.hart_states)
        self._native.tlb_flush_cnt_per_hart = (ctypes.c_uint64 * harts_num)()
        self._native.tlb_flush_cnt_before: int = self.bus.tlb_flush_cnt.value

        self._native.clint_msip_edge: list[int] = [0] * harts_num
        self._native.clint_msip_prev: list[int] = [0] * harts_num
        self._native.clint_mtimecmp_arr = (ctypes.c_uint64 * 0)()
        self._native.clint_msip_arr = (ctypes.c_uint8 * 0)()

        self._native.ram_ptr = self.bus.ram_native_ptr

        self._native.pmp_num: int = 0
        self._native.pmp_cfg_buf = (ctypes.c_uint8 * 0)()
        self._native.pmp_addr_buf = (ctypes.c_uint64 * 0)()
        self._native.pmp_cfg_snapshot: bytes = b""
        self._native.pmp_addr_snapshot: bytes = b""
        self._bind_pmp_buffers()

        if self.peripherals.get("uart") is None:
            return
        self._native.uart_ffi = FfiUartCtx()
        self._native.uart_ffi.tx_stdout_fd = -1
        self.peripherals.get("uart")._ffi_ctx = self._native.uart_ffi

    def _bind_pmp_buffers(self) -> None:
        """把全部 hart 的 PMP 条目数组指向同一份共享缓冲区中的各自切片.

        每个 hart 占用连续的 ``n`` 项, ``n`` 为该 hart 的 PMP 条目数: hart h 的
        pmpcfg 位于 ``[h*n, h*n+n)``, pmpaddr 位于 ``[h*n, h*n+n)`` 的 64 位元素
        区间. 加速执行引擎按 hart_id 乘以 ``n`` 定位各自的切片, 两侧读写同一份
        存储, 每轮不再复制条目.
        """
        total = len(self.harts)
        self._native.pmp_num = self.harts[0].pmp.num_entries if total else 0
        n = self._native.pmp_num
        self._native.pmp_cfg_buf = (ctypes.c_uint8 * (n * total))()
        self._native.pmp_addr_buf = (ctypes.c_uint64 * (n * total))()
        if self._native.pmp_num == 0:
            return
        addr_stride = n * ctypes.sizeof(ctypes.c_uint64)
        for hid, hart in enumerate(self.harts):
            hart.pmp.bind_flat_buffers(
                (ctypes.c_uint8 * self._native.pmp_num).from_buffer(
                    self._native.pmp_cfg_buf, hid * self._native.pmp_num
                ),
                (ctypes.c_uint64 * self._native.pmp_num).from_buffer(
                    self._native.pmp_addr_buf, hid * addr_stride
                ),
            )
