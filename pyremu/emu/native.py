#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""NativeOps: 每轮加速执行前后同步 Python 侧与 Rust 侧的状态,
并处理引擎退回的原因.

hart、PMP、CLINT、PLIC、UART 与 virtio-blk 的状态在每轮加速执行前后于两侧之间
复制.
"""

import ctypes

from pyremu.basic_types.exceptions import MemoryAccessError
from pyremu.configs_aux import cfg_int
from pyremu.core.trap_def import TrapType
from pyremu.emu.hart import Hart
from pyremu.emu.run import RunStopReason
from pyremu.nexus import (
    ClintInfo,
    DevAddrRange,
    DevAddrRanges,
    DeviceRunConfig,
    HartRunConfig,
    InstrToBeExec,
    InterruptRunConfig,
    MemRunConfig,
    PciEcamInfo,
    PlicInfo,
    PmpInfo,
    run_parallel,
    RunConfig,
    SerialPortInfo,
    SpiMasterInfo,
    UartInfo,
    VirtIOInfo,
    VirtIOInfos,
    VirtQueueInfo,
)
from pyremu.nexus.hart_ffi import ExitReason
from pyremu.nexus.mem import RomInfo
from pyremu.nexus.peripheral.virtio import VIRTIO_MAX_QUEUES
from pyremu.peripheral.pci import PciHostBridge
from pyremu.peripheral.spi.master import SpiMaster
from pyremu.peripheral.uart.serial_port import SerialPortUART
from pyremu.peripheral.virtio.blk import VirtIOBlock
from pyremu.peripheral.virtio.net import VirtIONet
from pyremu.utils.mask import mask64


class NativeOps:
    """每轮加速执行前后的状态同步、退出处理与结果写回步骤."""

    @staticmethod
    def _handle_native_sys_exit(hart: Hart, instr: int) -> int:
        """执行加速执行引擎退回 Python 侧的一条指令.

        返回 1 表示该指令计入指令数, 返回 0 表示不计入: instr 为 0, 或 hart 因
        WFI 被唤醒.
        """
        if instr == 0:
            return 0
        saved_pc = hart.pc
        try:
            advance = hart.exec_instr(instr)
        except NotImplementedError, MemoryAccessError:
            hart.deliver_trap(TrapType.IllInstr, tval=instr)
            advance = 0
        if advance != 0 and hart.pc == saved_pc:
            hart.pc = mask64(hart.pc + advance)
        if not hart._halted:
            hart.check_pending_interrupts()
        return 0 if hart._wfi_woken else 1

    def _native_exec_outside_ram_fetch(self, hart: Hart) -> int:
        """取指的目标不属于主存时, 由 Python 取指并执行一条指令.

        加速执行引擎只从主存读取指令字节, 遇到设备内存范围与未定义物理内存范围时
        以EXIT_NOT_MAINRAM 退出本轮. 设备的指令字节经总线读取, 读取不到时由
        取指校验投递访问故障. 返回执行的指令数, 取值为 0 或 1.
        """
        if self._bp_addrs and hart.pc in self._bp_addrs:
            self._exec.stop_reason = RunStopReason.BREAKPOINT
            return 0
        pc = hart.pc
        ok, fetch_pa = hart.check_instruction_fetch(pc)
        if not ok:
            return 0
        if (pc & 0xFFF) >= 0xFFE:
            ok2, fetch_pa2 = hart.check_instruction_fetch(mask64(pc + 2))
            if not ok2:
                return 0
            instr_bytes = self.bus.read(fetch_pa, 2) + self.bus.read(
                fetch_pa2, 2
            )
        else:
            instr_bytes = self.bus.read(fetch_pa, 4)
        instr = int.from_bytes(instr_bytes, "little", signed=False)
        if instr == 0:
            # 全零编码为非法指令, 不能按 0 条指令跳过.
            hart.deliver_trap(TrapType.IllInstr, tval=0)
            return 1
        return self._handle_native_sys_exit(hart, instr)

    def _speedup_for_cmd_step(self, active: list[Hart]) -> int:
        # 将 L2 缓存的脏行写回 bytearray, 使加速执行引擎直接读取 bytearray 中的
        # 指令与数据时, 能看到 Python 侧的全部写入.
        self.bus.flush_l2()
        # 引擎在批次内直接改写 bytearray, 不更新 L2; 残留的行会在本轮之后的
        # Python 侧读取 (设备处理队列、调试器查看内存) 中返回旧值. 回写之后清空
        # 全部行, 使两侧都从 bytearray 取值.
        l2 = self.bus.l2
        if l2 is not None:
            l2.invalidate_all()

        self._native_sync_plic_mip()
        for i, hart in enumerate(self.harts):
            hart.marshall_to(self._native.hart_states[i])

        windows, rom = self._native_marshall_windows()
        pmp_info = self._native_marshall_pmp(active)
        clint_info = self._native_marshall_clint()
        uart_info = self._native_marshall_uart()
        virtio_info = self._native_marshall_virtio()
        plic_info = self._native_marshall_plic()

        # PIE 链接地址区间随本轮回传给加速执行引擎, 引擎按同一换算访问主存.
        pie_ofs_base, pie_ofs_size = self.bus.pie_ofs_pair()

        # 各 hart 由一个线程执行, 统一经 run_parallel 调用.
        virtio_ffi = run_parallel(
            RunConfig(
                hart=HartRunConfig(
                    states=self._native.hart_states,
                    harts_num=len(self.harts),
                    result=self._native.instr_group,
                    stop_flag=self._exec.stop_flag,
                    bp_addrs=self._bp_addrs if self._bp_addrs else None,
                ),
                mem=MemRunConfig(
                    ram_ptr=self._native.ram_ptr,
                    ram_size=self.bus.ram_size,
                    ram_base=self.bus.ram_base,
                    shadow_base=pie_ofs_base,
                    shadow_size=pie_ofs_size,
                    flush_cnt=self.bus.tlb_flush_cnt.cell,
                    flush_cnt_per_hart=self._native.tlb_flush_cnt_per_hart,
                    pmp=pmp_info,
                ),
                device=DeviceRunConfig(
                    windows=windows,
                    rom=rom,
                    uart=uart_info,
                    native_ops=tuple(self._native.device_ops),
                    virtio=virtio_info,
                    plic=plic_info,
                    watchdog_timeout_ns=self._watchdog_timeout_ns(),
                ),
                interrupt=InterruptRunConfig(
                    clint=clint_info,
                    ext_irq=self._native_ext_irq,
                ),
                hook=self._hook_builder,
            )
        )

        self._native_service_devices()
        result = self._native.instr_group
        ring_empty = True
        if self._termio is not None:
            rd = self._termio.rx_rd.value
            wr = self._termio.rx_wr.value
            ring_empty = rd == wr
        uart = self.peripherals.get("uart")
        fifo_empty = uart is not None and len(uart._rx_fifo) == 0
        devices_empty = all(
            not ops.has_pending_event() for ops in self._native.device_ops
        )
        if ring_empty and fifo_empty and devices_empty:
            self._native_ext_irq.pending = 0
        if self._termio is not None:
            self._termio.rx_notify.value = 0
        for hid in range(len(self.harts)):
            self.harts[hid].unmarshall_from(self._native.hart_states[hid])

        flush_cnt_after = self.bus.tlb_flush_cnt.value
        if flush_cnt_after != self._native.tlb_flush_cnt_before:
            for hart in self.harts:
                hart.itlb.flush_all()
                hart.dtlb.flush_all()
        self._native.tlb_flush_cnt_before = flush_cnt_after

        # 加速执行期间可能直接修改了 bytearray; 使 L2 缓存全部失效,
        # 强制 Python 侧后续读取从 bytearray 重新加载.
        self.bus.invalidate_l2()

        self._native_unmarshall_pmp()
        # 发送环形缓冲区的归档由 _tx_archive 守护线程异步处理,
        # 不在此处同步调用; UART 输入输出与单轮加速执行循环完全解耦.
        self._native_unmarshall_clint(clint_info)

        self._advance_mcycle()
        self._native_unmarshall_virtio(virtio_ffi, virtio_info)

        # 退出指令由 Python 执行; 先把本批已执行的指令数计入 minstret, 使
        # 退出指令读取计数器时看到批内进度.
        for hart in self.harts:
            self._sync_hart_instret(hart)
        all_exec_cnt = self._native_handle_exit(result, result.total_instrs)
        if self.peripherals.get("virtio_blk") is not None:
            self.peripherals.get("virtio_blk").clear_notify_served()

        return self._native_finalize(all_exec_cnt)

    def _native_sync_plic_mip(self) -> None:
        """把各 hart 的 PLIC 挂起外部中断合并进其 mip 的 MEIP 位与 SEIP 位.

        加速执行引擎内部只同步 CLINT 的 MSIP 与 MTIP, 不感知 PLIC. 设备的 MMIO
        访问已退出到 Python 侧处理, 故每次进入单轮加速执行前在此从 PLIC 刷新
        MEIP 与 SEIP, 否则 virtio 完成中断无法进入 hart. 这两位完全由 PLIC
        驱动, 同步时直接替换, 其余软件置位保持不变.
        """
        ext_mask = (1 << 9) | (1 << 11)
        for hart in self.harts:
            if hart._imsic is None and hart._plic is None:
                continue
            ext_mip = 0
            if hart._imsic is not None:
                ext_mip = hart._imsic.get_pending_mip(hart.id)
            if ext_mip == 0 and hart._plic is not None:
                ext_mip = hart._plic.get_pending_mip(hart.id)
            hart.mip_raw_val = (hart.mip_raw_val & ~ext_mask) | ext_mip

    def _native_marshall_plic(self) -> PlicInfo | None:
        """构造 PlicInfo, 各数组即 PLIC 对象持有的 ctypes 数组, 不做复制.

        引擎与 Python 侧读写同一份存储: 优先级、使能位、阈值、已认领状态、
        挂起位与电平位均由引擎在单轮内直接修改; 设备线程经 set_irq 写的是同一批
        数组, 单轮内新到达的设备中断因此对引擎直接可见.
        """
        plic = self.interrupts.plic
        if plic is None:
            return None
        return PlicInfo(
            base=plic.base_addr,
            irqs_num=plic.irqs_num,
            num_contexts=plic.num_contexts,
            priority=plic.priority,
            pending=plic.pending,
            level=plic.level,
            enable=plic.enable,
            threshold=plic.threshold,
            claimed=plic.claimed,
        )

    def _native_marshall_windows(
        self,
    ) -> tuple[DevAddrRanges, RomInfo | None]:
        """给出设备 MMIO 地址范围与引导只读存储器的后备字节."""
        windows = tuple(
            DevAddrRange(base=base, end=base + dev.size)
            for base, dev in sorted(self.bus.devices.items())
        )
        rom = self.bus.boot_rom
        if rom is None or len(rom.data) == 0:
            return windows, None
        keep = self._native.rom_view
        if keep is None or keep[1] is not rom.data:
            keep = (
                (ctypes.c_ubyte * len(rom.data)).from_buffer(rom.data),
                rom.data,
            )
            self._native.rom_view = keep
        return windows, RomInfo(
            base=rom.base_addr,
            size=rom.size,
            data=ctypes.addressof(keep[0]),
        )

    def _native_marshall_pmp(self, active: list[Hart]) -> PmpInfo:
        """按 hart 刷新 PMP 条目数组, 并把本轮开始时的数组内容记为快照.

        每个 hart 的 pmpcfg 与 pmpaddr 数组是共享缓冲区中的切片, 长度等于该 hart
        的条目数 n, hart h 的切片从索引 h*n 开始; 引擎按 hart_id 乘以 n 定位各自
        的切片. 数组只在 CSR 写入后标记失效时才按 CSR 重建, 其余轮次不做复制.
        """
        for hart in self.harts:
            if hart.pmp.is_cache_dirty:
                hart.pmp.rebuild_cache()
        self._native.pmp_cfg_snapshot = bytes(self._native.pmp_cfg_buf)
        self._native.pmp_addr_snapshot = bytes(self._native.pmp_addr_buf)
        return PmpInfo.from_buffers(
            cfg=self._native.pmp_cfg_buf,
            addr=self._native.pmp_addr_buf,
            hart_num=len(self.harts),
            pmpsplit=active[0].pmpsplit_val if active else 0,
        )

    def _native_unmarshall_pmp(self) -> None:
        """把引擎改写过的条目切片对应的 CSR 同步为数组中的取值.

        引擎与各 hart 的 PMP 共用同一份数组, 数组内容与本轮开始时的快照相同即
        表示 PMP 无变化, 此时不写 CSR. 某个 hart 的切片发生变化时, 只同步该 hart
        的 pmpcfg 与 pmpaddr.
        """
        if self._native.pmp_num <= 0:
            return
        cfg_now = bytes(self._native.pmp_cfg_buf)
        addr_now = bytes(self._native.pmp_addr_buf)
        if (
            cfg_now == self._native.pmp_cfg_snapshot
            and addr_now == self._native.pmp_addr_snapshot
        ):
            return
        cfg_before = self._native.pmp_cfg_snapshot
        addr_before = self._native.pmp_addr_snapshot
        self._native.pmp_cfg_snapshot = cfg_now
        self._native.pmp_addr_snapshot = addr_now
        addr_stride = self._native.pmp_num * ctypes.sizeof(ctypes.c_uint64)
        for hid, hart in enumerate(self.harts):
            cfg_base = hid * self._native.pmp_num
            addr_base = hid * addr_stride
            if (
                cfg_now[cfg_base : cfg_base + self._native.pmp_num]
                == cfg_before[cfg_base : cfg_base + self._native.pmp_num]
                and addr_now[addr_base : addr_base + addr_stride]
                == addr_before[addr_base : addr_base + addr_stride]
            ):
                continue
            hart.pmp.sync_from_flat()

    def _native_marshall_clint(self) -> ClintInfo:
        """构建 ClintInfo 数组, Rust 侧可直接更新其中的 MSIP 与 MTIMECMP.

        数组按全部 hart 而非仅运行中的 hart 分配: 某个 hart 可能写入已停机 hart
        的 MSIP 或 MTIMECMP, 故每个 hart 在数组中各占一项.

        每个 hart 的 MSIP 编码为 ``level | (edge << 1)``, 第 0 位是电平, 第 1 至
        7 位是电平由 0 变 1 的次数. 电平由 0 变 1 时按 128 取模把该次数加一:

            edge = (edge + 1) mod 128

        Rust 的 sync_msip 比较本次与上次的次数来判定 MSIP 是否被改写; 只比较
        电平会漏掉 0 变 1 再变回 0 的写法.
        """
        clint = self.interrupts.clint
        total = len(self.harts)
        self._native.clint_mtimecmp_arr = (ctypes.c_uint64 * total)()
        self._native.clint_msip_arr = (ctypes.c_uint8 * total)()
        if self._native.clint_edge_at_start is None:
            self._native.clint_edge_at_start = [0] * total
        if clint is None:
            return ClintInfo(
                mtime=0,
                mtimecmp=self._native.clint_mtimecmp_arr,
                msip=self._native.clint_msip_arr,
                base=0,
                timebase_hz=0,
                frac=0,
            )

        # mtime 由 Rust 的 advance_clock_source 在加速执行期间按指令增量推进,
        # Python 侧不在此处按流逝的时间补足 mtime.

        for hid in range(total):
            if hid < len(clint._mtimecmp):
                self._native.clint_mtimecmp_arr[hid] = clint._mtimecmp[hid]
            if hid < len(clint._msip):
                level = clint._msip[hid] & 1
                prev = self._native.clint_msip_prev[hid]
                if level == 1 and prev == 0:
                    edge = self._native.clint_msip_edge[hid] + 1
                    self._native.clint_msip_edge[hid] = edge & 0x7F
                self._native.clint_msip_prev[hid] = level
                edge = self._native.clint_msip_edge[hid]
                self._native.clint_msip_arr[hid] = level | (edge << 1)
                self._native.clint_edge_at_start[hid] = edge
        return ClintInfo(
            mtime=clint.get_mtime(),
            mtimecmp=self._native.clint_mtimecmp_arr,
            msip=self._native.clint_msip_arr,
            base=clint.base_addr,
            timebase_hz=self._cfg.timebase_freq,
            frac=self._exec.mtime_instr_frac,
        )

    def _native_unmarshall_clint(self, clint_info: ClintInfo) -> None:
        """把 Rust 改写的数组同步回 Python 的 CLINT, 并对齐 Sstc 的 stimecmp.

        内核通过 Sstc 写 stimecmp 设定时器, stimecmp 即权威定时器值; 该值始终
        复制到 mtimecmp, 供 SBI_SET_TIMER 与 WFI 空闲优化一致使用.

        MSIP 从 Rust 返回的编码值中提取电平由 0 变 1 的次数, 供下轮写入数组时
        使用; 仅电平位复制到 CLINT 的 msip.
        """
        clint = self.interrupts.clint
        if clint is None:
            return
        for hid in range(len(self.harts)):
            if hid < len(clint._mtimecmp):
                clint._mtimecmp[hid] = self._native.clint_mtimecmp_arr[hid]
            if hid < len(clint._msip):
                raw = self._native.clint_msip_arr[hid]
                raw_edge = (raw >> 1) & 0x7F
                # 本轮边沿未变化且 Python 侧已清电平, 说明清除发生在引擎之外,
                # 不得用引擎中的陈旧电平覆盖它.
                if (
                    raw_edge == self._native.clint_edge_at_start[hid]
                    and clint._msip[hid] == 0
                ):
                    level = 0
                else:
                    level = raw & 1
                self._native.clint_msip_edge[hid] = raw_edge
                clint._msip[hid] = level
                # 下轮进入本步时不重复计数
                self._native.clint_msip_prev[hid] = level
        clint._mtime = clint_info.mtime
        self._exec.mtime_instr_frac = clint_info.frac

    def _init_device_ops(self) -> None:
        """把可加速的串口与 SPI 射频设备接入加速执行引擎.

        逐项检查设备集合, 不依赖平台配置启用了哪些设备. 只有当中断源确实由
        PLIC 承接时才启用: 引擎就地改写 PLIC 的电平与挂起位, 其它中断控制器
        没有对应的就地入口.
        """
        self._native.device_ops = []
        for name in self.peripherals:
            port = self.peripherals[name]
            if isinstance(port, SerialPortUART):
                self._init_serial_ops(port)
            elif isinstance(port, SpiMaster):
                self._init_spi_ops(port)
            elif isinstance(port, PciHostBridge):
                self._init_pci_ops(port)

    def _init_serial_ops(self, port) -> None:
        """登记串行外设串口的发送环形缓冲区与接收入口."""
        plic, _irq = port.irq_route
        if plic is None or plic is not self._interrupts.plic:
            return
        info = SerialPortInfo(port, self._native_ext_irq, self.wake)
        info.attach()
        self._native.device_ops.append(info)

    def _init_spi_ops(self, port) -> None:
        """登记 SPI 主控制器与 AT86RF230 的收发状态与发送帧环形缓冲区."""
        plic, _irq = port.irq_route
        if plic is None or plic is not self._interrupts.plic:
            return
        radio = port.native_radio()
        if radio is None or radio.irq <= 0:
            return
        info = SpiMasterInfo(port, radio, self._native_ext_irq, self.wake)
        info.attach()
        self._native.device_ops.append(info)

    def _init_pci_ops(self, bridge: PciHostBridge) -> None:
        """登记 PCIe ECAM 主机桥的共享配置空间上下文."""
        if bridge.base_addr == 0:
            return
        self._native.device_ops.append(PciEcamInfo(bridge))

    def _native_service_devices(self) -> None:
        """取出引擎写入的发送字节, 并在接收缓冲区有空位时恢复投递."""
        for ops in self._native.device_ops:
            ops.after_run()

    def _native_marshall_uart(self) -> UartInfo:
        """构造 UartInfo, 使 Rust 直接处理 TXDATA 与 IE、IP、TXCTRL 寄存器访问.

        发送环形缓冲区与写索引由 TerminalIO 提供. 引擎每写入一个发送条目后
        增加 tx_notify_fd 与 tx_stdout_fd 的计数: 前者唤醒 Python 的日志归档
        线程, 后者唤醒 Rust 终端线程写入 stdout. no_stdout 取 1, 引擎不直接写
        标准输出; 标准输出由 Rust 终端线程阻塞提交, Python 的 UART 待发送队列
        在此期间只记日志.
        """
        if (
            self._termio is None
            or self.peripherals.get("uart") is None
            or self._native.uart_ffi is None
        ):
            return UartInfo(base=0)

        # 此处刷新 termio 持有的字段与 UART 基址; 寄存器字段由下一行的
        # uart._publish_native_regs() 写入.
        ctx = self._native.uart_ffi
        ctx.base = self.peripherals.get("uart").base_addr
        ctx.tx_buf = ctypes.addressof(self._termio.tx_buf)
        ctx.tx_cap = len(self._termio.tx_buf)
        ctx.tx_wr = ctypes.addressof(self._termio.tx_wr)
        ctx.tx_notify_fd = self._termio.tx_notify_w
        ctx.tx_stdout_fd = self._termio.native_tx_stdout_fd
        ctx.no_stdout = 1
        ctx.rx_notify = ctypes.addressof(self._termio.rx_notify)
        self.peripherals.get("uart")._publish_native_regs()
        return UartInfo(base=self.peripherals.get("uart").base_addr, ffi=ctx)

    def _native_flush_uart(self) -> None:
        """消费发送环形缓冲区: 记入 hart 日志并提交到标准输出.

        每个字节交给 UART 的待发送队列, 由它非阻塞提交; 环形缓冲区随之处
        于空状态, 不会因归档滞后而溢出.
        """
        if self.peripherals.get("uart") is None or self._termio is None:
            return
        self._termio.drain_tx_logs()

    def _native_marshall_virtio(self) -> VirtIOInfos:
        """构造全部 virtio 设备的运行时 MMIO 寄存器状态.

        Rust 在单轮加速执行内处理全部 virtio MMIO 读写, 单轮结束后由
        _native_unmarshall_virtio 把 Rust 改动过的字段同步回对应设备.
        每轮加速执行前把当前 Python 状态完整复制给 Rust, 否则队列描述符、
        中断状态等动态寄存器会在跨轮时归零.
        """
        infos: list[VirtIOInfo] = []
        for name in self.peripherals:
            device = self.peripherals[name]
            if not isinstance(device, (VirtIONet, VirtIOBlock)):
                continue
            if device.base_addr == 0:
                continue
            mmio = device.mmio
            queues = tuple(
                VirtQueueInfo(
                    num=queue.num,
                    ready=queue.ready,
                    desc=queue.desc,
                    driver=queue.driver,
                    device=queue.device,
                    last_avail_idx=queue.last_avail_idx,
                )
                for queue in mmio.queues
            )
            offload = (
                device.native_offload if isinstance(device, VirtIONet) else None
            )
            infos.append(
                VirtIOInfo(
                    base=device.base_addr,
                    name=name,
                    device_id=mmio.dev_id,
                    dev_feats=mmio.dev_feats,
                    cfg_space=bytes(mmio.cfg_space_data),
                    queue_num_max=mmio.max_queue_num,
                    queues=queues,
                    device_features_sel=mmio.device_features_sel,
                    driver_features_sel=mmio.driver_features_sel,
                    driver_features=mmio.driver_features,
                    queue_sel=mmio.queue_sel,
                    status=mmio.status,
                    interrupt_status=mmio.interrupt_status,
                    offload=offload,
                    ram_ptr=self._native.ram_ptr if offload is not None else 0,
                    ram_base=self.bus.ram_base if offload is not None else 0,
                    ram_size=self.bus.ram_size if offload is not None else 0,
                    irq=mmio.irq if offload is not None else 0,
                    ext_irq=(
                        ctypes.addressof(self._native_ext_irq)
                        if offload is not None
                        else 0
                    ),
                )
            )
        return tuple(infos)

    def _native_unmarshall_virtio(
        self,
        virtio_ffis: tuple,
        virtio_infos: VirtIOInfos,
    ) -> None:
        """把 Rust 改动过的 virtio 状态同步回各设备并处理待处理通知."""
        by_base = {ffi.base: ffi for ffi in virtio_ffis or ()}
        for info in virtio_infos:
            ffi = by_base.get(info.base)
            device = self.peripherals.get(info.name)
            if ffi is None or device is None:
                continue
            self._sync_virtio_state(device, ffi, info)

    def _sync_virtio_state(self, device, ffi, info) -> None:
        """复制寄存器与各队列状态, 并在通知挂起时处理块设备队列."""
        mmio = device.mmio
        mmio.device_features_sel = ffi.device_features_sel
        mmio.driver_features_sel = ffi.driver_features_sel
        mmio.driver_features = ffi.driver_features
        mmio.queue_sel = ffi.queue_sel
        for index, queue in enumerate(mmio.queues):
            if index >= VIRTIO_MAX_QUEUES:
                break
            queue.num = ffi.queue_num[index]
            queue.ready = bool(ffi.queue_ready[index])
            queue.desc = ffi.queue_desc[index]
            queue.driver = ffi.queue_driver[index]
            queue.device = ffi.queue_device[index]
        mmio.status = ffi.status
        mmio.interrupt_status = ffi.interrupt_status
        if info.offload is not None:
            for index, queue in enumerate(mmio.queues):
                if index >= VIRTIO_MAX_QUEUES:
                    break
                queue.last_avail_idx = int(ffi.last_avail_idx[index])
            info.offload.sync_from_ffi(ffi)

        # InterruptACK 清空所有中断位时拉低 PLIC 中断线.
        # 必须在 notify_pending 之前处理: 若两者在同一轮加速执行内触发,
        # 先降低中断线电平再处理新队列, 避免 lower_irq_if_idle 看到
        # process_queue 刚写入的 interrupt_status 而跳过降电平,
        # 使 _do_complete 时电平仍为高, 中断线反复置高.
        if ffi.irq_maybe_lower:
            ffi.irq_maybe_lower = 0
            device.lower_irq_if_idle()

        if not ffi.notify_pending:
            return
        ffi.notify_pending = 0
        # 块设备在此分批处理队列; 网卡通知由随后重放的存储指令交给设备处理.
        if isinstance(device, VirtIOBlock):
            self._drain_virtio_blk_notify(device, ffi)

    def _drain_virtio_blk_notify(self, device, ffi) -> None:
        """分批清空块设备队列, 清空后记录本次通知已处理."""
        # 每批 Python 可响应 Ctrl+Q; max_batches 防止异常情况下的死循环.
        batch_guard = 0
        max_batches = 256
        desc_limit = cfg_int("VIRTIO_PROCESS_BATCH")
        is_cleared = False
        while True:
            if not device.process_queue(max_descriptors=desc_limit):
                is_cleared = True
                break
            batch_guard += 1
            if batch_guard >= max_batches:
                if not self._native.warned_infinite_virtio:
                    self._native.warned_infinite_virtio = True
                break
        # 队列已清空时记录本次通知, 使随后重放的该次存储指令不再处理队列.
        # 触及批次上限时不记录, 由重放的这次处理继续清空剩余请求.
        if is_cleared:
            device.mark_notify_served()
        ffi.interrupt_status = device.mmio.interrupt_status

    def _native_handle_exit(
        self,
        result: InstrToBeExec,
        all_exec_cnt: int,
    ) -> int:
        """处理单轮加速执行的退出原因, 返回更新后的累计执行指令数."""
        total_harts = len(self.harts)
        if result.exit_hart_id >= total_harts:
            return all_exec_cnt
        exit_hart = self.harts[result.exit_hart_id]
        if result.exit_reason in (ExitReason.ECALL, ExitReason.MMIO):
            all_exec_cnt += self._handle_native_sys_exit(
                exit_hart, result.exit_instr
            )
            # 退回 Python 执行的指令不计入本 hart 的指令数, 写入 minstret 的
            # 抑制标记不会在同步时被消费.
            exit_hart._instret_suppress = False
        elif result.exit_reason == ExitReason.NOT_MAINRAM:
            all_exec_cnt += self._native_exec_outside_ram_fetch(exit_hart)
        elif result.exit_reason == ExitReason.TRAP:
            all_exec_cnt += 1
        elif result.exit_reason == ExitReason.BREAKPOINT:
            # 断点命中; PC 已核对 bp_addrs. 记录停止原因供 run() 与调试器区分于
            # 设备暂停事件. 若不就此退出, 重入单轮加速执行会立即再命中而空转.
            self._exec.stop_reason = RunStopReason.BREAKPOINT
        elif result.exit_reason == ExitReason.EBREAK:
            # 固件停机序列, 全部 hart 停止.
            self._exec.stop_reason = RunStopReason.EBREAK
        elif result.exit_reason == ExitReason.TIMEOUT:
            # 时钟源超时: 看门狗线程在单轮加速执行内推进 mtime 越过截止时间时
            # 置停止标志; 记录原因供 run() 抛出 TimeoutError.
            self._exec.stop_reason = RunStopReason.TIMEOUT
        return all_exec_cnt

    def _native_finalize(self, all_exec_cnt: int) -> int:
        """同步 CSR 镜像并唤醒 WFI 等待的 hart.

        mtime 由加速执行引擎按指令增量推进, 见 advance_clock_source, 边界处
        不再重复推进; 此处仅同步 mcycle、minstret 与 time 等 CSR 镜像.
        """
        instr_delta = all_exec_cnt - self._exec.prev_all_exec_cnt
        self._exec.prev_all_exec_cnt = all_exec_cnt

        self.sync_counters(max(0, instr_delta))

        # 先清除唤醒事件, 再把接收环形缓冲区的字节搬入 UART FIFO: 搬运过程
        # 置位的唤醒事件必须留到随后的空闲判定, 否则输入已进入 FIFO 而事件
        # 被清除, 全部 hart 会睡到下一个定时器.
        self._wake_event.clear()
        if self._termio is not None:
            # 每次回到 Python 都提交发送环形缓冲区, 使控制台输出不依赖
            # 后台线程的调度; 长时间只执行指令的轮次仍由归档线程负责.
            self._termio.drain_tx_logs()
            self._termio.drain_rx()

        wfi_waiting = 0
        for hart in self.harts:
            if not hart._waiting or hart._halted:
                continue
            hart.sync_pending_interrupts()
            hart.wake_hart_from_wfi()
            if hart._waiting:
                wfi_waiting += 1

        # 停机 hart 不计入等待判定, 否则全部存活 hart 等待时也永远不进入睡眠
        live_harts = [hart for hart in self.harts if not hart._halted]
        self._wfi_sleep_if_idle(live_harts, wfi_waiting, clear_event=False)
        self._native_sync_plic_mip()
        for hart in self.harts:
            if not hart._waiting or hart._halted:
                continue
            hart.sync_pending_interrupts()
            hart.wake_hart_from_wfi()
        return all_exec_cnt
