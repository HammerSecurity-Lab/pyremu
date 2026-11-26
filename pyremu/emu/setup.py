#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""SetupOps — 共享总线、中断控制器、外设、hart 与加速执行引擎的装配.

Emulator 的构造流程先声明共享字段, 再依次调用这里各步骤.
"""

import ctypes
import sys
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    from pyremu.peripheral import (
        BootAddrReg,
        CRNG,
        GPIO,
        I2C,
        PowerCtrl,
        SPI,
        UART,
        VirtIOBlock,
        VirtIONet,
    )
    from pyremu.peripheral.watchdog import HartWatchdog

from pyremu.core.hart import RatifiedHartAttrs
from pyremu.emu.hart import Hart
from pyremu.interrupt.aplic import APLIC
from pyremu.interrupt.imsic import IID_EXT_MIN, IMSIC
from pyremu.interrupt.plic import PLIC
from pyremu.memory.bus import Bus
from pyremu.memory.l2cache import L2Cache
from pyremu.nexus import (
    AplicEoiTable,
    FfiUartCtx,
    HartState,
    InstrToBeExec,
    kick_harts,
    native_available,
    termio_set_emu_stop_flag,
)
from pyremu.platform import InterruptMode, PlatformConfig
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

    def _setup_interrupt_controllers(self, config: PlatformConfig) -> None:
        """按 interrupt_mode 创建并注册中断控制器.

        ``self.plic`` / ``self.imsic`` / ``self.aplic`` 由 Emulator 的
        构造流程声明, 本函数仅填充当前模式对应的字段.

        - legacy: PLIC, 承担外部中断与外设有线路由
        - AIA:    IMSIC 承担 MSI 中断, APLIC S 域与 APLIC M 域把有线中断
                  转成 MSI; M 域实例登记在设备中断投递目标的中断源表下
        """
        if config.interrupt_mode == InterruptMode.AIA:
            p = config.periph
            if not (p.imsic_m_base and p.imsic_s_base and p.aplic_s_base):
                raise SystemExit(
                    "AIA 模式需要非零的 IMSIC 与 APLIC 基址; 请设置 "
                    "IMSIC_M_BASE, IMSIC_S_BASE 与 APLIC_S_BASE"
                )
            self.imsic = IMSIC(
                harts_num=config.harts_num,
                m_base_addr=p.imsic_m_base,
                s_base_addr=p.imsic_s_base,
                ipi_target=self.clint,  # 路由 IPI 到 CLINT MSIP
                kick=kick_harts,
                wake=self._wake_event.set,
            )
            self.bus.add_device(self.imsic.m_base_addr, self.imsic)

            self.aplic = APLIC(
                imsic=self.imsic,
                base_addr=p.aplic_s_base,
                irqs_num=128,
            )
            self.bus.add_device(self.aplic.base_addr, self.aplic)
            # 未登记的中断源交给 S 域 APLIC.
            self._irq_sink.set_fallback(self.aplic)

            if p.aplic_m_base:
                aplic_m = APLIC(
                    imsic=self.imsic,
                    base_addr=p.aplic_m_base,
                    irqs_num=128,
                    is_mmode=True,
                )
                self.bus.add_device(aplic_m.base_addr, aplic_m)
                # 该域没有软件写 MMIO 配置中断源路由: 中断源停留在 inactive
                # 时 set_irq 直接丢弃, 故在此预置网卡中断源的投递目标与使能.
                # 投递 identity 取外部中断起始值, 不取中断源编号本身: 中断源
                # 编号与 M 文件上的软件中断 identity 取值可能相同, 该
                # identity 的 pending 位由 IPI 快路径不经使能位直接投递,
                # 网卡置位会被当作 IPI 认领. 未注册飞地侧网卡时不占用该
                # 中断源.
                if p.virtio_net_m_base:
                    aplic_m.bind_source(p.virtio_net_m_irq, 0, IID_EXT_MIN)
                    self._irq_sink.bind(p.virtio_net_m_irq, aplic_m)
            return
        self.plic = PLIC(
            base_addr=config.periph.plic_base,
            irqs_num=128,
            num_contexts=2 * config.harts_num,
        )
        self.bus.add_device(self.plic.base_addr, self.plic)
        # legacy 模式下全部中断源交给 PLIC.
        self._irq_sink.set_fallback(self.plic)

    def _declare_device_slots(self) -> None:
        """声明各外设, 由 ``_setup_peripherals`` 按配置填充.

        基址取 0 的设备保持在 None
        """
        self.uart: UART | None = None
        self.spi: SPI | None = None
        self.i2c: I2C | None = None
        self.gpio: GPIO | None = None
        self.virtio_blk: VirtIOBlock | None = None
        self.virtio_net_s: VirtIONet | None = None
        self.virtio_net_m: VirtIONet | None = None
        self.watchdog: HartWatchdog | None = None
        self.crng: CRNG | None = None
        self.power_ctrl: PowerCtrl | None = None
        self.boot_addr_reg: BootAddrReg | None = None

    def _setup_peripherals(self, config: PlatformConfig) -> None:
        """按配置创建并注册外设与看门狗设备.

        构造与注册由平台层完成; 本函数只把设备实例填入公开字段与设备表.
        基址取 0 的设备不在返回的映射中, 对应字段保持 None.
        """
        devices = build_peripherals(
            DeviceBuildContext(
                config=config,
                bus=self.bus,
                int_ctrl=self.plic if self.aplic is None else self.aplic,
                irq_sink=self._irq_sink,
                stop_flag=self._native_stop_flag,
                wake_event=self._wake_event,
                mem_read=self.bus.main_mem.read,
                mem_write=self.bus.main_mem.write,
            )
        )
        self._peripherals = devices
        self.uart = devices.get("uart")
        self.spi = devices.get("spi")
        self.i2c = devices.get("i2c")
        self.gpio = devices.get("gpio")
        self.virtio_blk = devices.get("virtio_blk")
        self.virtio_net_s = devices.get("virtio_net_s")
        self.virtio_net_m = devices.get("virtio_net_m")
        self.watchdog = devices.get("watchdog")
        self.crng = devices.get("crng")
        self.power_ctrl = devices.get("power_ctrl")
        self.boot_addr_reg = devices.get("boot_addr")

    def _create_harts(self, config: PlatformConfig) -> None:
        """按配置创建全部 hart, 注入内存后端与中断控制器,
        并原地填入 ``self.harts``.

        调用本步时 ``self.bus`` / ``self.clint`` / ``self.uart`` 与
        ``_setup_interrupt_controllers`` 填充的控制器字段均已就绪;
        ``self.harts`` 由构造流程置为空列表, 本函数只向其追加, 不另建列表.
        """
        attrs = RatifiedHartAttrs.from_platform(config.pmp_entries, config.isa)
        for i in range(config.harts_num):
            h = Hart(id=i, ratified_hart_attrs=attrs)
            h.pc = config.prog_cnt
            h.mem_read_phy = self.bus.read
            if self.uart is None:
                h.mem_write_phy = self.bus.write
            else:
                h.mem_write_phy = self.uart.wrap_phy_write(h.id, self.bus.write)
            h.bus = self.bus
            h.interrupt_ctrl = self.clint
            h.plic = self.plic
            h.imsic = self.imsic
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
        self._pmp_cfg_snapshot = bytes(self._pmp_cfg_buf)
        self._pmp_addr_snapshot = bytes(self._pmp_addr_buf)
        if self._speedup_hart_states is not None:
            for i, hart in enumerate(self.harts):
                hart.marshall_isa_exts(self._speedup_hart_states[i])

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
        for dev in (self.virtio_blk, self.virtio_net_s, self.virtio_net_m):
            if dev is not None:
                dev.reset()
        # 设备重置可能拉低中断线, 故控制器放在其后清空.
        for ctrl in (self.plic, self.imsic, self.aplic):
            if ctrl is not None:
                ctrl.reset()
        # CLINT 边沿镜像只在启用加速执行时建立, 纯 Python 路径没有该数组.
        for i, _ in enumerate(getattr(self, "_clint_msip_prev", [])):
            self._clint_msip_prev[i] = 0
            self._clint_msip_edge[i] = 0
        self._prev_all_exec_cnt = 0
        self._mtime_instr_frac = 0
        self._native_stop_flag.value = 0

    def _init_termio(self) -> None:
        """初始化终端 I/O 管理器.

        管理器封装 Rust termio 后台线程或 Python 回退实现, 持续把宿主标准输入的
        字节写入 UART 接收路径, 并把 UART 发送的字节输出到宿主标准输出. 调用本步
        时 UART 已构造完毕, 可安全注入.
        """
        if self.uart is None or self._termio is not None:
            return
        try:
            stdin_fd = sys.stdin.fileno()
            stdout_fd = sys.stdout.fileno()
        except OSError, ValueError:
            return
        self._termio = TerminalIO(
            uart=self.uart,
            wake_event=self._wake_event,
            stdio_fds=(stdin_fd, stdout_fd),
            ext_irq=self._native_ext_irq,
            # RX 排空路径经设备中断投递目标同步 PLIC: 设备线程必须把中断写入
            # Rust 正在读取的同一批数组, 否则单轮加速执行内 Rust 处理 PLIC 状态
            # 时看不到新到达的 UART 数据, plic_recompute_mip 覆盖 SEIP, UART
            # 中断丢失, 输入停滞.
            on_irq=self._irq_sink,
        )
        self.uart.termio = self._termio
        # 把 CPU 引擎停止标志的地址注入 termio 线程: Ctrl+Q 时由 termio 直接
        # 置位, 不经 SIGINT 交给 Python 信号处理器再调用 notify_processor.
        # 主线程阻塞于 run_parallel 时信号处理器不执行, 直接置位使加速执行引擎
        # 的看门狗仍能即时感知停止请求.
        termio_set_emu_stop_flag(ctypes.addressof(self._native_stop_flag))

    def _init_for_speedup_lib(self) -> None:
        """初始化加速执行所需的状态.

        建立与 Rust ``HartState`` / ``InstrToBeExec`` 结构体对应的 ctypes 数组,
        并把总线 RAM 的 bytearray 表示为 FFI 层可读写的 ctypes 指针. Emulator 的
        构造流程在 termio 与 hart 就绪后调用一次.
        """
        # 环境变量未显式设置且没有 TTY termio 时不启用加速执行, 避免后台线程
        # 泄漏与内存膨胀.
        self._native_uart_ffi: Any = None
        self._aplic_eoi: AplicEoiTable | None = None
        if self._termio is None or not native_available():
            return

        self._speedup_instr_group = InstrToBeExec()

        harts_num = len(self.harts)
        self._speedup_hart_states = (HartState * harts_num)()
        # 扩展开关是平台的静态属性, 在状态数组分配时写入一次;
        # 逐轮编组不再重复写入.
        for i, hart in enumerate(self.harts):
            hart.marshall_isa_exts(self._speedup_hart_states[i])
        # IMSIC 的中断写入目标取引擎正在读取的这份 hart 状态数组, 与 PLIC
        # 的 pending 与 level 同理: 设备线程经 set_ip_number 注入的 eip
        # 必须落在引擎正在读的这份数组上, 否则 AIA 模式下外部中断要等到
        # 轮边界经 _native_sync_plic_mip 才可见, 输入回显延迟以百毫秒计.
        if self.imsic is not None:
            self.imsic.bind_ffi_states(self._speedup_hart_states)
        # APLIC 的 EOI 由 Python 处理: 内联表未在运行期装配, dev 上下文的
        # aplic_eoi 为空指针, setipnum_le 写入退出到 Python 的 MMIO 路径.
        # TLB 刷新计数的两处存放位置: 全局计数由总线持有, 各 hart 上次见到的
        # 取值由本数组持有. 两者跨 FFI 调用保留, 引擎据此在两次调用之间沿用
        # 既有的翻译条目; 使条目失效的动作无论发生在哪一侧都计入该计数.
        self._tlb_flush_cnt_per_hart = (ctypes.c_uint64 * harts_num)()
        self._tlb_flush_cnt_before: int = self.bus.tlb_flush_cnt.value

        self._clint_msip_edge: list[int] = [0] * harts_num
        self._clint_msip_prev: list[int] = [0] * harts_num
        self._clint_mtimecmp_arr = (ctypes.c_uint64 * 0)()
        self._clint_msip_arr = (ctypes.c_uint8 * 0)()

        self._native_ram_ptr = self.bus.ram_native_ptr

        self._pmp_num: int = 0
        self._pmp_cfg_buf = (ctypes.c_uint8 * 0)()
        self._pmp_addr_buf = (ctypes.c_uint64 * 0)()
        self._pmp_cfg_snapshot: bytes = b""
        self._pmp_addr_snapshot: bytes = b""
        self._bind_pmp_buffers()

        # UART 的 ctypes 上下文跨轮保持同一份, 与 PLIC 的数组同理: Rust 处理受
        # 调试程序对 IP 寄存器的读取时, 数据源必须是设备侧持续更新的那个对象,
        # 而非每轮重新构造的副本, 否则单轮内新到的输入对受调试程序不可见.
        if self.uart is not None:
            self._native_uart_ffi = FfiUartCtx()
            self._native_uart_ffi.tx_stdout_fd = -1
            self.uart._ffi_ctx = self._native_uart_ffi

    def _bind_pmp_buffers(self) -> None:
        """把全部 hart 的 PMP 条目数组指向同一份共享缓冲区中的各自切片.

        每个 hart 占用连续的 ``n`` 项, ``n`` 为该 hart 的 PMP 条目数: hart h 的
        pmpcfg 位于 ``[h*n, h*n+n)``, pmpaddr 位于 ``[h*n, h*n+n)`` 的 64 位元素
        区间. 加速执行引擎按 hart_id 乘以 ``n`` 定位各自的切片, 两侧读写同一份
        存储, 每轮不再复制条目.
        """
        total = len(self.harts)
        self._pmp_num = self.harts[0].pmp.num_entries if total else 0
        self._pmp_cfg_buf = (ctypes.c_uint8 * (self._pmp_num * total))()
        self._pmp_addr_buf = (ctypes.c_uint64 * (self._pmp_num * total))()
        if self._pmp_num == 0:
            return
        addr_stride = self._pmp_num * ctypes.sizeof(ctypes.c_uint64)
        for hid, hart in enumerate(self.harts):
            hart.pmp.bind_flat_buffers(
                (ctypes.c_uint8 * self._pmp_num).from_buffer(
                    self._pmp_cfg_buf, hid * self._pmp_num
                ),
                (ctypes.c_uint64 * self._pmp_num).from_buffer(
                    self._pmp_addr_buf, hid * addr_stride
                ),
            )
