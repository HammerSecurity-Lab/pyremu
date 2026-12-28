#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""SPI 主控制器与 AT86RF230 的加速执行操作与引擎上下文.

引擎就地处理 SPI 寄存器访问与收发器命令序列; 发送帧写入槽位环形缓冲区,
由本模块的排空线程取出并交给链路; 接收帧在两条加速执行路径之间由
:meth:`SpiMasterInfo.feed` 写入收发器状态并同步中断线.
"""

from __future__ import annotations

from contextlib import suppress
import ctypes
import os
import struct
import threading
from typing import Any
import weakref

from pyremu.basic_types import IntPair
from pyremu.lib import defs_gen, loaded_lib
from pyremu.utils.mask import mask32
from pyremu.utils.wrapper import weak_callback

# 引擎侧的设备类别, 与 Rust 的 FFI_DEV_KIND_* 一致.
FFI_DEV_KIND_SPI = 6

# 每个帧槽位 128 字节: 首字节为 PSDU 长度, 随后为 PSDU 字节.
FRAME_SLOT_BYTES = 128
SPI_TX_SLOTS = 512
SPI_TX_CAP = FRAME_SLOT_BYTES * SPI_TX_SLOTS

# 收发器帧缓冲区容量与接收路径使用的寄存器与常量.
FRAME_BUF_CAP = 256
_RG_TRX_STATUS = 0x01
_RG_TRX_CTRL_1 = 0x04
_RG_PHY_RSSI = 0x06
_RG_IRQ_MASK = 0x0E
_IRQ_TRX_END = 1 << 3
_RX_CRC_VALID = 1 << 7
_RX_LQI = 0xFF
_STATE_BUSY_RX_AACK = 0x11


def _spi_registers(ctx: Any) -> dict[str, int]:
    """读取引擎上下文中的 SPIs 主控制器寄存器."""
    return {
        "sckdiv": int(ctx.sckdiv),
        "sckmode": int(ctx.sckmode),
        "csid": int(ctx.csid),
        "csdef": int(ctx.csdef),
        "csmode": int(ctx.csmode),
        "delay0": int(ctx.delay0),
        "delay1": int(ctx.delay1),
        "fmt": int(ctx.fmt),
        "txmark": int(ctx.txmark),
        "rxmark": int(ctx.rxmark),
        "fctrl": int(ctx.fctrl),
        "ffmt": int(ctx.ffmt),
        "ie": int(ctx.ie),
    }


def _write_spi_registers(ctx: Any, registers: dict) -> None:
    """把 SPIs 主控制器寄存器写入引擎上下文."""
    ctx.sckdiv = int(registers["sckdiv"])
    ctx.sckmode = int(registers["sckmode"])
    ctx.csid = int(registers["csid"])
    ctx.csdef = int(registers["csdef"])
    ctx.csmode = int(registers["csmode"])
    ctx.delay0 = int(registers["delay0"])
    ctx.delay1 = int(registers["delay1"])
    ctx.fmt = int(registers["fmt"])
    ctx.txmark = int(registers["txmark"])
    ctx.rxmark = int(registers["rxmark"])
    ctx.fctrl = int(registers["fctrl"])
    ctx.ffmt = int(registers["ffmt"])
    ctx.ie = int(registers["ie"])


class SpiMasterInfo:
    """SPI 主控制器与 AT86RF230 的上下文、发送帧环形缓冲区与排空线程."""

    kind = FFI_DEV_KIND_SPI

    def __init__(
        self,
        spi,
        radio,
        ext_irq: Any,
        wake,
    ) -> None:
        self._spi_ref = weakref.ref(spi)
        self._radio_ref = weakref.ref(radio)
        self._plic, self._spi_irq = spi.irq_route
        self._ext_irq = ext_irq
        self._wake = weak_callback(wake)
        self._tx_lock = threading.Lock()
        self._running = False
        self._tx_thread: threading.Thread | None = None
        self._tx_notify_fd = os.eventfd(0, os.EFD_CLOEXEC)

        self._tx_buf = (ctypes.c_uint8 * SPI_TX_CAP)()
        self._tx_wr = ctypes.c_uint32(0)
        self._tx_rd = ctypes.c_uint32(0)

        ctx = defs_gen.FfiSpiCtx()
        ctx.base = spi.base_addr
        self._fill_spi_state(ctx, spi)
        self._fill_radio_state(ctx, radio)
        ctx.radio_attached = 1
        ctx.radio_cs = self._radio_chip_select(spi, radio)
        ctx.radio_cmd = -1
        ctx.plic = 0
        ctx.ext_irq = ctypes.addressof(ext_irq)
        ctx.spi_irq = self._spi_irq
        ctx.radio_irq = radio.irq
        ctx.tx_notify_fd = self._tx_notify_fd
        ctx.tx_dropped = 0
        ctx.tx_frames.buf = ctypes.addressof(self._tx_buf)
        ctx.tx_frames.slots = SPI_TX_SLOTS
        ctx.tx_frames.wr = ctypes.addressof(self._tx_wr)
        ctx.tx_frames.rd = ctypes.addressof(self._tx_rd)
        self.ctx = ctx

    @staticmethod
    def _fill_spi_state(ctx: Any, spi) -> None:
        state = spi.register_state()
        _write_spi_registers(ctx, state)
        ctx.active_cs = int(state["active_cs"])
        rx_fifo = bytes(state["rx_fifo"])[:8]
        for index, byte in enumerate(rx_fifo):
            ctx.rx_fifo[index] = byte
        ctx.rx_head = 0
        ctx.rx_len = len(rx_fifo)

    @staticmethod
    def _fill_radio_state(ctx: Any, radio) -> None:
        state = radio.register_state()
        for index, byte in enumerate(state["regs"]):
            ctx.radio_regs[index] = byte
        ctx.radio_state = int(state["state"])
        ctx.radio_irq_status = int(state["irq_status"])
        ctx.radio_trac = int(state["trac"])
        frame = bytes(state["frame"])[:FRAME_BUF_CAP]
        for index, byte in enumerate(frame):
            ctx.radio_frame[index] = byte
        ctx.radio_frame_len = len(frame)
        ctx.radio_frame_pos = int(state["frame_pos"])

    @staticmethod
    def _radio_chip_select(spi, radio) -> int:
        for pin in range(32):
            if spi.slave(pin) is radio:
                return pin
        raise ValueError("收发器未挂接到 SPI 片选")

    @property
    def base(self) -> int:
        return self.ctx.base

    def build_ffi(self, plic_ctx: int) -> IntPair | None:
        """登记到设备表时返回上下文地址与 MMIO 基址, 并绑定 PLIC 上下文."""
        self.ctx.plic = plic_ctx
        if self.ctx.base == 0:
            return None
        return ctypes.addressof(self.ctx), self.ctx.base

    def after_run(self) -> None:
        """一轮加速执行结束后取出发送帧."""
        self.drain_tx_frames()

    def has_pending_event(self) -> bool:
        """接收方向由 Python 注入帧状态, 本设备不报告额外宿主事件."""
        return False

    def attach(self) -> None:
        """把帧注入入口接到收发器, 并启动发送帧排空线程."""
        radio = self._radio_ref()
        if radio is not None:
            radio.set_native_rx(self.feed)
        spi = self._spi_ref()
        if spi is not None:
            spi.set_state_backend(self)
        if self._running:
            return
        self._running = True
        self._tx_thread = threading.Thread(
            target=self._drain_tx_loop,
            name="spi-tx",
            daemon=True,
        )
        self._tx_thread.start()

    def stop(self) -> None:
        """停止发送排空线程并关闭通知文件描述符."""
        radio = self._radio_ref()
        if radio is not None:
            radio.set_native_rx(None)
        spi = self._spi_ref()
        if spi is not None:
            spi.set_state_backend(None)
        is_running = self._running
        self._running = False
        if is_running:
            with suppress(OSError):
                os.write(self._tx_notify_fd, struct.pack("Q", 1))
        if self._tx_thread is not None:
            self._tx_thread.join(timeout=2.0)
            self._tx_thread = None
        if self._tx_notify_fd >= 0:
            with suppress(OSError):
                os.close(self._tx_notify_fd)
            self._tx_notify_fd = -1
            self.ctx.tx_notify_fd = -1

    def _drain_tx_loop(self) -> None:
        """等待引擎的发送通知并成批取出发送帧."""
        while self._running:
            with suppress(OSError):
                os.read(self._tx_notify_fd, 8)
            while self._running and self._tx_pending():
                self.drain_tx_frames()

    def _tx_pending(self) -> bool:
        """发送帧环形缓冲区中是否还有待取出的帧."""
        return mask32(self._tx_wr.value - self._tx_rd.value) != 0

    def drain_tx_frames(self) -> int:
        """取出引擎写入的发送帧并交给收发器的发送出口."""
        frames: list[bytes] = []
        buf = self._tx_buf
        with self._tx_lock:
            rd = self._tx_rd.value
            pending = mask32(self._tx_wr.value - rd)
            if pending:
                take = min(pending, SPI_TX_SLOTS)
                for _ in range(take):
                    base = (rd % SPI_TX_SLOTS) * FRAME_SLOT_BYTES
                    length = min(int(buf[base]), FRAME_SLOT_BYTES - 1)
                    frames.append(bytes(buf[base + 1 : base + 1 + length]))
                    rd = mask32(rd + 1)
                self._tx_rd.value = rd
        radio = self._radio_ref()
        if radio is not None:
            for frame in frames:
                radio.send_frame(frame)
        return len(frames)

    def snapshot_master_state(self) -> dict:
        """导出引擎上下文中的控制器寄存器、接收 FIFO 与收发器状态."""
        ctx = self.ctx
        registers: dict[str, int | list[int]] = _spi_registers(ctx)
        registers["active_cs"] = int(ctx.active_cs)
        depth = len(ctx.rx_fifo)
        head = int(ctx.rx_head)
        count = min(int(ctx.rx_len), depth)
        registers["rx_fifo"] = [
            int(ctx.rx_fifo[(head + index) % depth]) for index in range(count)
        ]
        radio = self._radio_ref()
        slaves: list[dict] = []
        if radio is not None:
            frame_len = min(int(ctx.radio_frame_len), FRAME_BUF_CAP)
            frame = bytes(ctx.radio_frame[index] for index in range(frame_len))
            slaves.append(
                {
                    "cs": int(ctx.radio_cs),
                    "kind": type(radio).__name__,
                    "state": {
                        "regs": bytes(ctx.radio_regs).hex(),
                        "state": int(ctx.radio_state),
                        "irq_status": int(ctx.radio_irq_status),
                        "trac": int(ctx.radio_trac),
                        "frame": frame.hex(),
                        "frame_pos": int(ctx.radio_frame_pos),
                        "cmd": int(ctx.radio_cmd),
                    },
                }
            )
        return {"registers": registers, "slaves": slaves}

    def restore_master_state(self, state: dict) -> None:
        """恢复引擎上下文中的控制器寄存器、接收 FIFO 与收发器状态."""
        ctx = self.ctx
        registers = state["registers"]
        _write_spi_registers(ctx, registers)
        ctx.active_cs = int(registers["active_cs"])
        rx_fifo = [int(value) & 0xFF for value in registers["rx_fifo"]]
        depth = len(ctx.rx_fifo)
        count = min(len(rx_fifo), depth)
        for index in range(depth):
            ctx.rx_fifo[index] = 0
        for index, byte in enumerate(rx_fifo[:count]):
            ctx.rx_fifo[index] = byte
        ctx.rx_head = 0
        ctx.rx_len = count
        saved_slaves = state.get("slaves", [])
        radio = self._radio_ref()
        if radio is None:
            if saved_slaves:
                raise ValueError("SPI 主控制器没有与快照一致的从设备")
            return
        if len(saved_slaves) != 1:
            raise ValueError("SPI 从设备数量与快照不一致")
        saved = saved_slaves[0]
        if (
            int(saved["cs"]) != int(ctx.radio_cs)
            or saved["kind"] != type(radio).__name__
        ):
            raise ValueError("SPI 片选与从设备类型与快照不一致")
        radio_state = saved["state"]
        regs = bytes.fromhex(str(radio_state["regs"]))
        if len(regs) != len(ctx.radio_regs):
            raise ValueError("AT86RF230 寄存器数量与快照不一致")
        for index, byte in enumerate(regs):
            ctx.radio_regs[index] = byte
        ctx.radio_state = int(radio_state["state"])
        ctx.radio_irq_status = int(radio_state["irq_status"])
        ctx.radio_trac = int(radio_state["trac"])
        frame = bytes.fromhex(str(radio_state["frame"]))
        frame_len = min(len(frame), FRAME_BUF_CAP)
        for index in range(frame_len):
            ctx.radio_frame[index] = frame[index]
        ctx.radio_frame_len = frame_len
        ctx.radio_frame_pos = int(radio_state["frame_pos"])
        ctx.radio_cmd = int(radio_state.get("cmd", -1))

    def feed(self, frame: bytes) -> None:
        """把链路到达的帧写入引擎内的收发器状态并同步中断线."""
        total = len(frame) + 2
        if total > FRAME_BUF_CAP:
            return
        ctx = self.ctx
        ctx.radio_frame[0] = total
        for index, byte in enumerate(frame):
            ctx.radio_frame[1 + index] = byte
        ctx.radio_frame[1 + len(frame)] = _RX_LQI
        ctx.radio_frame_len = total
        ctx.radio_frame_pos = 0
        ctx.radio_regs[_RG_PHY_RSSI] |= _RX_CRC_VALID
        ctx.radio_regs[_RG_TRX_STATUS] = _STATE_BUSY_RX_AACK
        ctx.radio_irq_status |= _IRQ_TRX_END
        self._publish_radio_irq()

    def _publish_radio_irq(self) -> None:
        """按中断状态、屏蔽位与极性同步 PLIC 与宿主事件."""
        ctx = self.ctx
        is_asserted = bool(ctx.radio_irq_status & ctx.radio_regs[_RG_IRQ_MASK])
        if ctx.radio_regs[_RG_TRX_CTRL_1] & 0x01:
            is_asserted = not is_asserted
        if self._plic is not None and ctx.radio_irq > 0:
            self._plic.set_irq(ctx.radio_irq, is_asserted)
        if not is_asserted:
            return
        self._ext_irq.pending = 1
        lib = loaded_lib()
        if lib is not None:
            lib.native_kick_harts()
        if self._wake is not None:
            self._wake()
