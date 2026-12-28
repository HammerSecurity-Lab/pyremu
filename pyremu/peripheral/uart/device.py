#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""
SiFive 风格 UART (NS16550A 兼容子集).

寄存器布局 (每寄存器 4 字节宽, 共 0x1C 字节):
  偏移    名称     读写    描述
  ──────────────────────────────────────
  0x00    TXDATA   W      发送数据 (写入后存入 TX buffer)
  0x04    RXDATA   R      接收数据 (从 RX buffer 读取)
  0x08    TXCTRL   R/W    发送控制: bit0=TX 使能, bit16:18=nstop
  0x0C    RXCTRL   R/W    接收控制: bit0=RX 使能
  0x10    IE       R/W    中断使能: bit0=TX 完成, bit1=RX 可用
  0x14    IP       R      中断挂起: bit0=TX 完成, bit1=RX 可用
  0x18    DIV      R/W    波特率除数 (baud = coreclk / DIV)

TX: 固件写入的字节存入有界调试缓冲 (调试时可检查);
    若 TXCTRL.txen=1 则 IP.txwm 置位.
RX: 可通过 preload() 预填入数据; RXDATA 读取返回队首字节;
    RX buffer 为空时返回 UART_RXFIFO_EMPTY (bit31=1), 与 SiFive 硬件一致.

中断线: IP 与 IE 按位与非零时经中断控制器拉高该设备的中断源,
见 _publish_state().
"""

from __future__ import annotations

from collections import deque
from contextlib import suppress
import os
import select
import threading
from typing import Callable, IO

from pyremu.basic_types import Counter
from pyremu.memory.bus import Device
from pyremu.peripheral.consts import (
    UART_IP_RXWM,
    UART_IP_TXWM,
    UART_IRQ,
    UART_REG_DIV,
    UART_REG_IE,
    UART_REG_IP,
    UART_REG_RXCTRL,
    UART_REG_RXDATA,
    UART_REG_TXCTRL,
    UART_REG_TXDATA,
    UART_RX_FIFO_SIZE,
    UART_RXFIFO_EMPTY,
    UART_TX_LOG_LIMIT,
    UART_TX_RETRY_LIMIT,
)
from pyremu.peripheral.model.primitives import (
    Event,
    Events,
    Register,
    RegisterField,
    RegisterFields,
    RegisterFieldState,
    Registers,
    Switch,
    Switches,
)
from pyremu.peripheral.model.semantic import PeripheralModel
from pyremu.utils.file_ops import ACCESS_READ_ONLY, ACCESS_WRITE_ONLY
from pyremu.utils.wrapper import weak_callback

# 只读寄存器偏移到取值函数的映射; IP 在读取时计算, 不在写入时置位.
_READ_REG_FIELDS = {
    UART_REG_TXCTRL: lambda uart: uart._txctrl,
    UART_REG_RXCTRL: lambda uart: uart._rxctrl,
    UART_REG_IE: lambda uart: uart._ie,
    UART_REG_IP: lambda uart: uart._ip_value(),
    UART_REG_DIV: lambda uart: uart._div,
}


class UART(Device):
    """SiFive 风格 UART 外设: 纯被动 MMIO 设备.
    TXDATA 写入即自动输出: 每字节经 _tx_callback (若设置)
    即时输出, 不依赖外部 set_writer / flush_all.
    """

    def __init__(
        self,
        base: int = 0x1000_0000,
        size: int = 0x1000,
        tx_callback=None,
        plic=None,  # PLIC: 用于 RX 中断通知
        irq: int = 0,  # PLIC 中断源编号
    ) -> None:
        self.base_addr = base
        self.size = size
        self._tx_callback = weak_callback(tx_callback)
        self._plic = plic
        self._irq = irq

        # 寄存器状态
        self._txctrl: int = 0  # bit0 = txen
        self._rxctrl: int = 0  # bit0 = rxen
        self._ie: int = 0  # bit0=txwm, bit1=rxwm
        self._div: int = 0

        # 数据 buffer
        self._tx_buf: deque[int] = deque(
            maxlen=UART_TX_LOG_LIMIT
        )  # 最近的发送字节
        # RX FIFO: 固定 8 字节
        self._rx_fifo: list[int] = []  # 待接收字节 (len <= UART_RX_FIFO_SIZE)
        # daemon reader 线程与主线程共享 _rx_fifo
        self._rx_lock = threading.Lock()

        # 当前 MMIO 写者 hart ID: 由 wrap_phy_write 返回的写入口在 hart
        # 写 UART MMIO 地址时标记, 仅用于 hart 日志文件分流归档.
        self._current_writer: int | None = None

        # 加速执行的寄存器上下文 FfiUartCtx, 由 Emulator 注入. 加速执行期间
        # 受调试程序经偏移 0x14 读 IP 寄存器时由 Rust 内联应答, 数据源即本对象,
        # 故设备状态变化时须同步到此上下文.
        self._ffi_ctx: object | None = None

        # 是否为控制台串口: 非控制台串口的发送字节只进入调试缓冲与 hart 日志,
        # 不输出到宿主标准输出.
        self._is_console: bool = True
        # 控制台回显开关: 控制台输出只有一个写入者:
        # 调试器以 _tx_callback 负责回显时该开关为真; 终端桥接运行期间为假,
        # 由 Python 的待发送队列非阻塞提交到 stdout.
        self._console_echo: bool = True
        # 控制台提交开关: 终端线程接管 stdout 时为假, 本对象只记日志,
        # 不把字节写入待发送队列, 避免与终端线程重复输出.
        self._console_submit: bool = True
        # 控制台输出变换: 仅作用于提交到 stdout 的字节,
        # 日志与调试缓冲保存原始字节.
        self._tx_transform: Callable[[bytes], bytes] | None = None
        self._console_input = bytearray()

        # 待发送字节与标准输出提交状态. 标准输出不可写时字节留在队列中,
        # 由执行循环或终端归档线程在下一次可写时继续提交.
        self._tx_pending = bytearray()
        self._tx_retry = Counter()
        self._tx_dropped_bytes = 0
        self._tx_lock = threading.Lock()
        self._stdout_fd = 1

        # 环形缓冲区空出槽位时的通知回调: 由 TermIO 搬运期间绑定.
        self._on_rx_room: Callable[[], None] | None = None

        # 每 hart 日志文件,
        # 可选: 调用 set_hart_log_dir 后各 hart 的输出另存为 hart<N>.log;
        # 多串口平台使用 hart<N>-uart<M>.log.
        self._hart_log_dir: str | None = None
        self._hart_log_is_multiple: bool = False
        self._uart_index: int = 0
        self._hart_log_files: dict[int, IO] = {}

    def set_tx_callback(self, callback: Callable[[str], None] | None) -> None:
        """设置控制台回显回调; 终端会话接管 stdout 期间不会调用."""
        self._tx_callback = weak_callback(callback)

    def set_is_console(self, enabled: bool) -> None:
        """设置本串口是否绑定宿主控制台; 非控制台串口不写标准输出."""
        self._is_console = enabled

    def set_console_submit(self, enabled: bool) -> None:
        """环形缓冲区字节的控制台提交开关.

        终端线程接管 stdout 时关闭, 环形缓冲区内容由终端线程写出; 直接写
        TXDATA 的字节不受该开关影响.
        """
        self._console_submit = enabled

    def set_console_echo(self, enabled: bool) -> None:
        """控制台回显开关.

        调试器以 _tx_callback 回显时为真; 终端桥接运行期间为假, 由 UART 的
        待发送队列提交到标准输出。关闭期间 hart 日志文件仍正常写入。
        """
        self._console_echo = enabled

    def set_tx_transform(
        self,
        transform: Callable[[bytes], bytes] | None,
    ) -> None:
        """设置控制台输出变换; None 恢复逐字节透传."""
        self._tx_transform = transform

    @property
    def irq(self) -> int:
        """本串口使用的中断源编号."""
        return self._irq

    @property
    def uart_index(self) -> int:
        """串口在平台配置中的序号, 首个串口为 0."""
        return self._uart_index

    def set_uart_index(self, index: int) -> None:
        """登记串口在平台配置中的序号, 供多串口 hart 日志命名."""
        self._uart_index = index

    def note_writer(self, hart_id: int) -> None:
        """记录当前 MMIO 写者 hart 编号, 供发送字节写入对应 hart 日志."""
        self._current_writer = hart_id

    @property
    def tx_dropped_bytes(self) -> int:
        """标准输出连续不可写而丢弃的字节数."""
        return self._tx_dropped_bytes

    def consume_tx_byte(
        self,
        hart_id: int,
        val: int,
        flush: bool = True,
    ) -> None:
        """消费加速执行引擎写入发送环形缓冲区的 (hart, 字节) 条目.

        环形缓冲区的字节由 Rust 终端线程负责写 stdout; 终端线程接管期间本路径
        只记日志. 直接写 TXDATA 的路径不经环形缓冲区, 仍由本对象提交.
        flush 为假时只追加待发送字节, 由调用方在批量排空结束后统一提交.
        """
        self._accept_tx_byte(
            hart_id,
            val,
            submit=self._console_submit,
            flush=flush,
        )

    def flush_tx_pending(self) -> None:
        """把待发送字节非阻塞提交到标准输出.

        标准输出不可写时保留剩余字节, 由调用方在可写后再次调用; 连续
        UART_TX_RETRY_LIMIT 次没有进展时丢弃剩余字节并计数, 不阻塞执行线程.
        """
        with self._tx_lock:
            self._flush_tx_locked()

    def write_console_bytes(self, data: bytes) -> None:
        """直接向控制台待发送队列追加宿主侧控制序列."""
        if not data:
            return
        with self._tx_lock:
            self._tx_pending.extend(data)
        self.flush_tx_pending()

    def _flush_tx_locked(self) -> None:
        if self._tx_transform is not None and self._console_input:
            raw = bytes(self._console_input)
            self._console_input.clear()
            self._tx_pending.extend(self._tx_transform(raw))
        while self._tx_pending and self._is_stdout_writable():
            try:
                written = os.write(self._stdout_fd, bytes(self._tx_pending))
            except OSError:
                break
            if written <= 0:
                break
            del self._tx_pending[:written]
        if not self._tx_pending:
            self._tx_retry.reset()
            return
        self._tx_retry()
        if self._tx_retry.value < UART_TX_RETRY_LIMIT:
            return
        self._tx_dropped_bytes += len(self._tx_pending)
        self._tx_pending.clear()
        self._tx_retry.reset()

    def _is_stdout_writable(self) -> bool:
        try:
            poller = select.poll()
            poller.register(self._stdout_fd, select.POLLOUT)
            return bool(poller.poll(0))
        except OSError:
            return False

    def _accept_tx_byte(
        self,
        hart_id: int | None,
        val: int,
        submit: bool = True,
        flush: bool = True,
    ) -> None:
        """记录一个发送字节: 调试缓冲, hart 日志与控制台提交."""
        self._tx_buf.append(val)
        if hart_id is not None:
            log_f = self._hart_log_file(hart_id)
            if log_f is not None:
                log_f.write(chr(val))
        if (
            self._is_console
            and self._tx_callback is not None
            and self._console_echo
        ):
            self._tx_callback(chr(val))
            return
        if not self._is_console or not submit:
            return
        with self._tx_lock:
            if self._tx_transform is not None:
                self._console_input.append(val)
            else:
                self._tx_pending.append(val)
        if flush:
            self.flush_tx_pending()

    def set_hart_log_dir(
        self,
        log_dir: str | None,
        *,
        is_multiple: bool = False,
    ) -> None:
        """启用每 hart 日志文件.

        单串口平台各 hart 输出另存 <log_dir>/hart<N>.log; 多串口平台
        另存 <log_dir>/hart<N>-uart<M>.log, M 为本串口序号.
        None 关闭该功能. 目录不存在则创建; 文件在首次写入时惰性打开.
        """
        self.close_logs()
        self._hart_log_dir = log_dir
        self._hart_log_is_multiple = is_multiple
        if log_dir is not None:
            os.makedirs(log_dir, exist_ok=True)

    def close_logs(self) -> None:
        """关闭所有已打开的 hart 日志文件."""
        for f in self._hart_log_files.values():
            with suppress(OSError):
                f.close()
        self._hart_log_files.clear()

    def snapshot_state(self) -> dict:
        """导出寄存器与接收 FIFO 状态."""
        with self._rx_lock:
            rx_fifo = list(self._rx_fifo)
        return {
            "txctrl": int(self._txctrl),
            "rxctrl": int(self._rxctrl),
            "ie": int(self._ie),
            "div": int(self._div),
            "rx_fifo": rx_fifo,
        }

    def restore_state(self, state: dict) -> None:
        """恢复寄存器与接收 FIFO 状态; 不主动改写 PLIC 挂起状态."""
        self._txctrl = int(state["txctrl"])
        self._rxctrl = int(state["rxctrl"])
        self._ie = int(state["ie"])
        self._div = int(state["div"])
        with self._rx_lock:
            self._rx_fifo = [int(v) & 0xFF for v in state["rx_fifo"]]
        self._publish_native_regs()

    def stop(self) -> None:
        """释放本设备占用的文件资源; 供 stoppable 能力视图调用."""
        self.close_logs()

    def _hart_log_file(self, hart_id: int) -> IO | None:
        """返回 hart_id 的日志文件句柄 (惰性打开); 未启用日志目录时返回 None."""
        if self._hart_log_dir is None:
            return None
        f = self._hart_log_files.get(hart_id)
        if f is not None:
            return f
        if self._hart_log_is_multiple:
            name = f"hart{hart_id}-uart{self._uart_index}.log"
        else:
            name = f"hart{hart_id}.log"
        path = os.path.join(self._hart_log_dir, name)
        f = open(path, "w", buffering=1, encoding="utf-8")  # 每次运行覆写
        self._hart_log_files[hart_id] = f
        return f

    def wrap_phy_write(
        self,
        hart_id: int,
        orig_write: Callable[[int, bytes], None],
    ) -> Callable[[int, bytes], None]:
        """返回该 hart 的物理写入口: 写入落在本设备区间时先记录写者身份.

        记录写者只用于把发送的字节分入该 hart 的日志文件, 不做行缓冲.
        """
        base = self.base_addr
        end = base + self.size

        def _write(pa: int, data: bytes) -> None:
            if base <= pa < end:
                self.note_writer(hart_id)
            return orig_write(pa, data)

        return _write

    def can_rx(self) -> bool:
        """RX FIFO 是否有空闲槽位
        termio 的 ``drain_rx()`` 在 preload 前调用此方法; FIFO 满时不读
        stdin, 数据留在内核 tty 缓冲的流量控制.
        """
        with self._rx_lock:
            return len(self._rx_fifo) < UART_RX_FIFO_SIZE

    def set_rx_room_notifier(self, notifier: Callable[[], None] | None) -> None:
        """绑定 FIFO 空出槽位时的回调, None 解绑.

        由 TermIO 绑定 ``drain_rx``: 从 RXDATA 读出一个字节后 FIFO 出现空位,
        接收环形缓冲区中剩余的字节可以继续写入.
        """
        self._on_rx_room = weak_callback(notifier)

    def _accept_input(self) -> None:
        """RXDATA 读取后调用: 通知上层 FIFO 已空出一个槽位, 可继续写入数据.
        在空位出现后恢复投递. 未绑定回调时为空操作.
        """
        if self._on_rx_room is not None:
            self._on_rx_room()

    def _ip_value(self) -> int:
        """动态计算 IP 寄存器值

        - txwm: TX FIFO 占用 < txctrl.txcnt, txcnt 位于 bits[18:16]. 本模型
          写入 TXDATA 后立即输出, TX FIFO 恒为空, 故 txcnt>0 时条件恒成立.
        - rxwm: RX FIFO 占用 > rxctrl.rxcnt, rxcnt 与 txcnt 同在 bits[18:16].
          默认 rxcnt=0, 故 FIFO 非空时置位.

        TXDATA 写入可能由加速执行引擎在内部处理而绕过 _write_reg, 故 IP 必须在
        读取时按 FIFO 当前占用与比较阈值算出, 不在写入时置位.
        """
        ip = 0
        if ((self._txctrl >> 16) & 0x7) > 0:
            ip |= UART_IP_TXWM
        rxcnt = (self._rxctrl >> 16) & 0x7
        with self._rx_lock:
            if len(self._rx_fifo) > rxcnt:
                ip |= UART_IP_RXWM
        return ip

    def irq_asserted(self) -> bool:
        """返回 UART 中断线当前电平, 由 IP 与 IE 的按位与结果决定.

        供 TermIO 的 RX 读出路径在注入数据后查询真实电平, 用于按电平语义
        同步 PLIC 挂起位, 而不是无条件拉高, 以免 IE 关闭时产生虚假挂起.
        """
        return bool(self._ip_value() & self._ie)

    def _publish_native_regs(self) -> None:
        """把寄存器当前值同步到加速执行的上下文 FfiUartCtx,
        未启用加速执行引擎时为空操作."""
        ctx = self._ffi_ctx
        if ctx is None:
            return
        with self._rx_lock:
            fifo_len = len(self._rx_fifo)
        ctx.ie = self._ie
        ctx.txctrl = self._txctrl
        ctx.rxctrl = self._rxctrl
        ctx.rx_fifo_len = fifo_len

    def _publish_state(self) -> None:
        """单一状态变化入口: 同步加速执行的寄存器值, 并更新 PLIC 中断线电平.

        PLIC 为电平触发, 挂起条件为
            pending = (IP & IE) != 0
        TX 与 RX 任一满足即拉高; RXDATA 读空、IE 关闭、txcnt 清零时拉低. PLIC 的
        claim 操作之后重新拉高, 由各读写路径调用本方法恢复.
        """
        self._publish_native_regs()
        if self._plic is None or self._irq <= 0:
            return
        self._plic.set_irq(self._irq, self.irq_asserted())

    def preload(self, data: bytes) -> int:
        """向接收缓冲区预填入数据.

        按当前空余槽位接受字节, 不要求缓冲区事先为空.

        Returns:
            实际接受的字节数. 接收缓冲区满时可能少于 ``len(data)``;
            调用方保留未接受的字节, 在 :meth:`set_rx_room_notifier` 的回调
            触发时重新投递.
        """
        accepted = 0
        with self._rx_lock:
            for b in data:
                if len(self._rx_fifo) >= UART_RX_FIFO_SIZE:
                    break
                self._rx_fifo.append(b)
                accepted += 1
        if accepted > 0:
            self._publish_state()
        return accepted

    def clear_rx(self) -> None:
        """清空 RX FIFO 并复位 RX 中断标志, 丢弃所有待接收数据.

        用于固件启动完成后、shell 接管终端前丢弃用户误敲入的字符,
        避免预启动输入污染 shell 的 termios 初始化。
        """
        with self._rx_lock:
            self._rx_fifo.clear()
        self._publish_state()

    def tx_data(self) -> bytes:
        """返回最近的发送字节 (调试用, 最多 UART_TX_LOG_LIMIT 个)."""
        return bytes(self._tx_buf)

    def tx_clear(self) -> None:
        """清空 TX buffer."""
        self._tx_buf.clear()

    def read(
        self,
        offset: int,
        size: int,
    ) -> bytes:
        val = self._read_reg(offset)
        mask = (1 << (size * 8)) - 1
        return (val & mask).to_bytes(size, "little", signed=False)

    def write(
        self,
        offset: int,
        data: bytes,
    ) -> None:
        val = int.from_bytes(data, "little", signed=False)
        self._write_reg(offset, val)

    def _read_reg(self, offset: int) -> int:
        if offset == UART_REG_RXDATA:
            return self._read_rxdata()
        if offset == UART_REG_TXDATA:
            # TXDATA 只写; full 位即 bit31, 恒 0: 写入即输出, TX FIFO 恒为空
            return 0
        reader = _READ_REG_FIELDS.get(offset)
        return 0 if reader is None else reader(self)

    def _read_rxdata(self) -> int:
        """读取 RXDATA: 非空时取出队首字节, 随后更新接收状态与中断线."""
        with self._rx_lock:
            if not self._rx_fifo:
                return UART_RXFIFO_EMPTY
            b = self._rx_fifo.pop(0)
        self._accept_input()
        self._publish_state()
        return b

    def _write_reg(self, offset: int, val: int) -> None:
        if offset == UART_REG_TXDATA:
            self._accept_tx_byte(self._current_writer, val & 0xFF)
            return
        if offset == UART_REG_TXCTRL:
            self._txctrl = val
            # txcnt (bits[18:16]) 是 txwm 的比较阈值, 其变化可直接改变中断触发
            # 条件: 若 IE.txwm 已使能, 此处需立即拉高或拉低 PLIC 中断线,
            # 因为驱动 probe 先写 txcnt 后开中断的顺序不可假设.
            self._publish_state()
            return
        if offset == UART_REG_RXCTRL:
            self._rxctrl = val
            # rxcnt (bits[18:16]) 是 IP.rxwm 的比较阈值, 其变化可直接改变
            # 中断触发条件: 与 TXCTRL 路径同理, 写后必须同步 PLIC 中断线.
            self._publish_state()
            return
        if offset == UART_REG_IE:
            self._ie = val & 3
            self._publish_state()
            return
        if offset == UART_REG_IP:
            # SiFive spec: IP 为只读的电平状态寄存器, 写入忽略.
            return
        if offset == UART_REG_DIV:
            self._div = val & 0xFFFF
            return


class UARTModel(PeripheralModel):
    """SiFive 风格串口的模型."""

    name = "uart"
    description = "SiFive 风格串口"

    def __init__(
        self,
        irq_line: int = int(UART_IRQ),
    ) -> None:
        self.irq_line = irq_line

    def registers(self) -> Registers:
        return (
            Register(
                "txdata",
                UART_REG_TXDATA,
                access=ACCESS_WRITE_ONLY,
                description="发送数据",
            ),
            Register(
                "rxdata",
                UART_REG_RXDATA,
                access=ACCESS_READ_ONLY,
                description="接收数据",
            ),
            Register("txctrl", UART_REG_TXCTRL, description="发送控制"),
            Register("rxctrl", UART_REG_RXCTRL, description="接收控制"),
            Register("ie", UART_REG_IE, write_mask=0x3, description="中断使能"),
            Register(
                "ip",
                UART_REG_IP,
                access=ACCESS_READ_ONLY,
                description="中断挂起",
            ),
            Register(
                "div",
                UART_REG_DIV,
                write_mask=0xFFFF,
                description="波特率除数",
            ),
        )

    def fields(self) -> RegisterFields:
        return (
            RegisterField(
                "txdata_data",
                "txdata",
                0,
                8,
                ACCESS_WRITE_ONLY,
                "发送字节",
            ),
            RegisterField(
                "rxdata_data",
                "rxdata",
                0,
                8,
                ACCESS_READ_ONLY,
                "接收字节",
            ),
            RegisterField(
                "rxdata_empty",
                "rxdata",
                31,
                1,
                ACCESS_READ_ONLY,
                "接收队列为空标志",
            ),
            RegisterField(
                "txctrl_txen", "txctrl", 0, 1, description="发送使能"
            ),
            RegisterField(
                "txctrl_nstop", "txctrl", 1, 1, description="停止位数"
            ),
            RegisterField(
                "txctrl_txcnt",
                "txctrl",
                16,
                3,
                description="发送 FIFO 占用量的比较阈值",
            ),
            RegisterField(
                "rxctrl_rxen", "rxctrl", 0, 1, description="接收使能"
            ),
            RegisterField(
                "rxctrl_rxcnt",
                "rxctrl",
                16,
                3,
                description="接收 FIFO 占用量的比较阈值",
            ),
            RegisterField(
                "ie_txwm",
                "ie",
                0,
                1,
                description="发送 FIFO 占用量低于比较阈值的中断使能",
            ),
            RegisterField(
                "ie_rxwm",
                "ie",
                1,
                1,
                description="接收 FIFO 占用量高于比较阈值的中断使能",
            ),
            RegisterField(
                "ip_txwm",
                "ip",
                0,
                1,
                ACCESS_READ_ONLY,
                "发送 FIFO 占用量低于比较阈值的中断状态",
            ),
            RegisterField(
                "ip_rxwm",
                "ip",
                1,
                1,
                ACCESS_READ_ONLY,
                "接收 FIFO 占用量高于比较阈值的中断状态",
            ),
            RegisterField("div_value", "div", 0, 16, description="波特率除数"),
        )

    def switches(self) -> Switches:
        return (
            Switch(
                name="tx_switch",
                enable=RegisterFieldState("txctrl_txen", 1),
                disable=RegisterFieldState("txctrl_txen", 0),
                status=RegisterFieldState("txctrl_txen", 1),
                description="发送功能开关",
            ),
            Switch(
                name="rx_switch",
                enable=RegisterFieldState("rxctrl_rxen", 1),
                disable=RegisterFieldState("rxctrl_rxen", 0),
                status=RegisterFieldState("rxctrl_rxen", 1),
                description="接收功能开关",
            ),
        )

    def events(self) -> Events:
        return (
            Event(
                name="tx_irq",
                happen=RegisterFieldState("ip_txwm", 1),
                active=RegisterFieldState("txctrl_txen", 1),
                enable=RegisterFieldState("ie_txwm", 1),
                disable=RegisterFieldState("ie_txwm", 0),
                clear=RegisterFieldState("ip_txwm", 0),
                irq_line=self.irq_line,
                description="发送 FIFO 占用量低于比较阈值产生的中断",
            ),
            Event(
                name="rx_irq",
                happen=RegisterFieldState("ip_rxwm", 1),
                active=RegisterFieldState("rxctrl_rxen", 1),
                enable=RegisterFieldState("ie_rxwm", 1),
                disable=RegisterFieldState("ie_rxwm", 0),
                clear=RegisterFieldState("ip_rxwm", 0),
                irq_line=self.irq_line,
                description="接收 FIFO 占用量高于比较阈值产生的中断",
            ),
        )
