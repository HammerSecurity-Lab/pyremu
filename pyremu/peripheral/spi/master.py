#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""带片选与收发 FIFO 的 SPI 主模式控制器.

寄存器偏移与 Linux 的 SPI 控制器驱动一致. 一次片选保持期间写入的字节属于
同一次传输; 每个字节经从设备的 :meth:`SpiSlave.transfer` 全双工交换.

寄存器布局 (每寄存器 4 字节宽):
  偏移   名称     描述
  0x00   SCKDIV   时钟除数
  0x04   SCKMODE  时钟相位与极性
  0x10   CSID     当前片选编号
  0x14   CSDEF    片选空闲电平
  0x18   CSMODE   片选模式: 0=AUTO, 2=HOLD, 3=OFF
  0x28   DELAY0   片选与时钟延迟
  0x2C   DELAY1   传输间延迟
  0x40   FMT      帧格式
  0x48   TXDATA   发送 FIFO 入口
  0x4C   RXDATA   接收 FIFO 出口
  0x50   TXMARK   发送水位
  0x54   RXMARK   接收水位
  0x60   FCTRL    闪存接口控制
  0x64   FFMT     闪存指令格式
  0x70   IE       中断使能
  0x74   IP       中断挂起

发送 FIFO 的字节在写入时立即完成移位, 接收字节进入接收 FIFO; TXWM 在发送
FIFO 占用小于 TXMARK 时置位, RXWM 在接收 FIFO 占用大于 RXMARK 时置位.
"""

from __future__ import annotations

from collections import deque
from typing import Protocol

from pyremu.memory.bus import Device
from pyremu.peripheral.consts.spi import (
    SPI_IRQ,
    SPI_MASTER_CSMODE_AUTO,
    SPI_MASTER_CSMODE_HOLD,
    SPI_MASTER_FIFO_DEPTH,
    SPI_MASTER_IP_RXWM,
    SPI_MASTER_IP_TXWM,
    SPI_MASTER_REG_CSDEF,
    SPI_MASTER_REG_CSID,
    SPI_MASTER_REG_CSMODE,
    SPI_MASTER_REG_DELAY0,
    SPI_MASTER_REG_DELAY1,
    SPI_MASTER_REG_FCTRL,
    SPI_MASTER_REG_FFMT,
    SPI_MASTER_REG_FMT,
    SPI_MASTER_REG_IE,
    SPI_MASTER_REG_IP,
    SPI_MASTER_REG_RXDATA,
    SPI_MASTER_REG_RXMARK,
    SPI_MASTER_REG_SCKDIV,
    SPI_MASTER_REG_SCKMODE,
    SPI_MASTER_REG_TXDATA,
    SPI_MASTER_REG_TXMARK,
    SPI_MASTER_RXDATA_EMPTY,
)
from pyremu.peripheral.model.primitives import (
    Event,
    Register,
    RegisterField,
    RegisterFieldState,
)
from pyremu.peripheral.model.semantic import PeripheralModel
from pyremu.utils.file_ops import ACCESS_READ_ONLY, ACCESS_WRITE_ONLY

# 寄存器到实例字段的映射; 特殊语义的寄存器单独处理.
_READ_FIELDS = {
    SPI_MASTER_REG_SCKDIV: "_sckdiv",
    SPI_MASTER_REG_SCKMODE: "_sckmode",
    SPI_MASTER_REG_CSID: "_csid",
    SPI_MASTER_REG_CSDEF: "_csdef",
    SPI_MASTER_REG_CSMODE: "_csmode",
    SPI_MASTER_REG_DELAY0: "_delay0",
    SPI_MASTER_REG_DELAY1: "_delay1",
    SPI_MASTER_REG_FMT: "_fmt",
    SPI_MASTER_REG_TXMARK: "_txmark",
    SPI_MASTER_REG_RXMARK: "_rxmark",
    SPI_MASTER_REG_FCTRL: "_fctrl",
    SPI_MASTER_REG_FFMT: "_ffmt",
    SPI_MASTER_REG_IE: "_ie",
}

_WRITE_FIELDS = {
    SPI_MASTER_REG_SCKDIV: ("_sckdiv", 0xFFF),
    SPI_MASTER_REG_SCKMODE: ("_sckmode", 0x3),
    SPI_MASTER_REG_CSDEF: ("_csdef", 0xFFFF_FFFF),
    SPI_MASTER_REG_DELAY0: ("_delay0", 0xFFFF_FFFF),
    SPI_MASTER_REG_DELAY1: ("_delay1", 0xFFFF_FFFF),
    SPI_MASTER_REG_FMT: ("_fmt", 0xFFFF_FFFF),
    SPI_MASTER_REG_TXMARK: ("_txmark", 0xF),
    SPI_MASTER_REG_RXMARK: ("_rxmark", 0xF),
    SPI_MASTER_REG_FCTRL: ("_fctrl", 0xFFFF_FFFF),
    SPI_MASTER_REG_FFMT: ("_ffmt", 0xFFFF_FFFF),
    SPI_MASTER_REG_IE: ("_ie", 0x3),
}


class SpiSlave(Protocol):
    """挂在 SPI 主控制器片选上的从设备."""

    def select(self) -> None:
        """片选有效, 开始一次传输."""
        ...

    def transfer(self, mosi: int) -> int:
        """交换一个字节, 返回从设备在 MISO 上输出的字节."""
        ...

    def deselect(self) -> None:
        """片选无效, 本次传输结束."""
        ...


class LinkPollable(Protocol):
    """由执行循环排空到达帧的链路后端."""

    def drain_rx(self, max_frames: int = 0) -> int: ...


class SpiMasterStateBackend(Protocol):
    """SPI 主控制器与其从设备的状态存储."""

    def snapshot_master_state(self) -> dict: ...

    def restore_master_state(self, state: dict) -> None: ...


class SpiMaster(Device):
    """带片选与收发 FIFO 的 SPI 主模式控制器."""

    def __init__(
        self,
        base: int = 0x1000_1000,
        size: int = 0x1000,
        plic=None,
        irq: int = 0,
        fifo_depth: int = SPI_MASTER_FIFO_DEPTH,
    ) -> None:
        self.base_addr = base
        self.size = size
        self._plic = plic
        self._irq = irq
        self._fifo_depth = fifo_depth

        self._sckdiv = 0
        self._sckmode = 0
        self._csid = 0
        self._csdef = 0
        self._csmode = SPI_MASTER_CSMODE_AUTO
        self._delay0 = 0
        self._delay1 = 0
        self._fmt = 0
        self._txmark = 0
        self._rxmark = 0
        self._fctrl = 0
        self._ffmt = 0
        self._ie = 0

        self._rx_fifo: deque[int] = deque()
        self._slaves: dict[int, SpiSlave] = {}
        self._active_cs: int | None = None
        self._link_backend: LinkPollable | None = None
        self._state_backend: SpiMasterStateBackend | None = None

    def set_link_backend(
        self,
        backend: LinkPollable | None,
    ) -> None:
        """设置由执行循环排空的链路后端; 取 None 解除绑定."""
        self._link_backend = backend

    def set_state_backend(
        self,
        backend: SpiMasterStateBackend | None,
    ) -> None:
        """设置寄存器与从设备的状态存储; 取 None 使用 Python 侧状态."""
        self._state_backend = backend

    def drain_link_rx(self, max_frames: int = 0) -> int:
        """把链路到达帧投递到从设备."""
        backend = self._link_backend
        if backend is None:
            return 0
        return backend.drain_rx(max_frames)

    # ---- 从设备挂接 ----

    def attach_slave(
        self,
        cs: int,
        slave: SpiSlave,
    ) -> None:
        """把从设备挂到片选 *cs* 上."""
        if not 0 <= cs < 32:
            raise ValueError(f"片选编号超出范围: {cs}")
        self._slaves[cs] = slave

    def slave(self, cs: int) -> SpiSlave | None:
        """返回挂在片选 *cs* 上的从设备; 未挂接时返回 None."""
        return self._slaves.get(cs)

    def native_radio(self) -> object | None:
        """返回可接入加速执行引擎的从设备; 没有或不止一个时返回 None."""
        matches = [
            slave
            for slave in self._slaves.values()
            if hasattr(slave, "set_native_rx")
        ]
        if len(matches) != 1:
            return None
        return matches[0]

    @property
    def irq_route(self) -> tuple[object | None, int]:
        """中断控制器与中断源编号."""
        return self._plic, self._irq

    def register_state(self) -> dict[str, int | bytes]:
        """寄存器、片选状态与接收 FIFO 的当前快照."""
        return {
            "sckdiv": self._sckdiv,
            "sckmode": self._sckmode,
            "csid": self._csid,
            "csdef": self._csdef,
            "csmode": self._csmode,
            "delay0": self._delay0,
            "delay1": self._delay1,
            "fmt": self._fmt,
            "txmark": self._txmark,
            "rxmark": self._rxmark,
            "fctrl": self._fctrl,
            "ffmt": self._ffmt,
            "ie": self._ie,
            "active_cs": -1 if self._active_cs is None else self._active_cs,
            "rx_fifo": bytes(self._rx_fifo),
        }

    def snapshot_state(self) -> dict:
        """导出控制器寄存器、接收 FIFO 与全部从设备状态."""
        backend = self._state_backend
        if backend is not None:
            return backend.snapshot_master_state()
        state = self.register_state()
        slaves: list[dict] = []
        for cs, slave in sorted(self._slaves.items()):
            save = getattr(slave, "snapshot_state", None)
            if save is None:
                raise ValueError(
                    f"SPI 从设备 {type(slave).__name__} 未实现状态快照"
                )
            slaves.append(
                {
                    "cs": cs,
                    "kind": type(slave).__name__,
                    "state": save(),
                }
            )
        return {
            "registers": {
                key: (list(value) if isinstance(value, bytes) else int(value))
                for key, value in state.items()
            },
            "slaves": slaves,
        }

    def restore_state(self, state: dict) -> None:
        """恢复控制器寄存器、接收 FIFO 与全部从设备状态."""
        backend = self._state_backend
        if backend is not None:
            backend.restore_master_state(state)
            return
        registers = state["registers"]
        self._sckdiv = int(registers["sckdiv"])
        self._sckmode = int(registers["sckmode"])
        self._csid = int(registers["csid"])
        self._csdef = int(registers["csdef"])
        self._csmode = int(registers["csmode"])
        self._delay0 = int(registers["delay0"])
        self._delay1 = int(registers["delay1"])
        self._fmt = int(registers["fmt"])
        self._txmark = int(registers["txmark"])
        self._rxmark = int(registers["rxmark"])
        self._fctrl = int(registers["fctrl"])
        self._ffmt = int(registers["ffmt"])
        self._ie = int(registers["ie"])
        active_cs = int(registers["active_cs"])
        self._active_cs = None if active_cs < 0 else active_cs
        self._rx_fifo = deque(int(value) for value in registers["rx_fifo"])
        saved_slaves = state.get("slaves", [])
        if len(saved_slaves) != len(self._slaves):
            raise ValueError("SPI 从设备数量与快照不一致")
        for item in saved_slaves:
            cs = int(item["cs"])
            slave = self._slaves.get(cs)
            if slave is None or type(slave).__name__ != item["kind"]:
                raise ValueError(f"SPI 片选 {cs} 从设备与快照不一致")
            restore = getattr(slave, "restore_state", None)
            if restore is None:
                raise ValueError(
                    f"SPI 从设备 {type(slave).__name__} 未实现状态恢复"
                )
            restore(item["state"])
        self._publish_state()

    # ---- Device 接口 ----

    def read(
        self,
        offset: int,
        size: int,
    ) -> bytes:
        val = self._read_reg(offset)
        if offset == SPI_MASTER_REG_RXDATA:
            self._publish_state()
        mask = (1 << (size * 8)) - 1
        return (val & mask).to_bytes(size, "little", signed=False)

    def write(
        self,
        offset: int,
        data: bytes,
    ) -> None:
        val = int.from_bytes(data, "little", signed=False)
        self._write_reg(offset, val)
        self._publish_state()

    def _read_reg(self, offset: int) -> int:
        if offset == SPI_MASTER_REG_RXDATA:
            return self._pop_rx()
        if offset == SPI_MASTER_REG_IP:
            return self._ip_value()
        attr = _READ_FIELDS.get(offset)
        return 0 if attr is None else getattr(self, attr)

    def _write_reg(self, offset: int, val: int) -> None:
        if offset == SPI_MASTER_REG_CSID:
            self._set_csid(val & 0x1F)
            return
        if offset == SPI_MASTER_REG_CSMODE:
            self._set_csmode(val & 0x3)
            return
        if offset == SPI_MASTER_REG_TXDATA:
            self._push_tx(val & 0xFF)
            return
        field = _WRITE_FIELDS.get(offset)
        if field is None:
            return
        attr, mask = field
        setattr(self, attr, val & mask)

    # ---- 片选与传输 ----

    def _set_csid(self, cs: int) -> None:
        if self._active_cs is not None:
            self._deselect()
        self._csid = cs
        if self._csmode == SPI_MASTER_CSMODE_HOLD:
            self._select(cs)

    def _set_csmode(self, mode: int) -> None:
        self._csmode = mode
        if mode == SPI_MASTER_CSMODE_HOLD:
            self._select(self._csid)
        else:
            self._deselect()

    def _select(self, cs: int) -> None:
        if self._active_cs is not None:
            return
        self._active_cs = cs
        slave = self._slaves.get(cs)
        if slave is not None:
            slave.select()

    def _deselect(self) -> None:
        if self._active_cs is None:
            return
        slave = self._slaves.get(self._active_cs)
        self._active_cs = None
        if slave is not None:
            slave.deselect()

    def _push_tx(self, mosi: int) -> None:
        if self._active_cs is None:
            self._select(self._csid)
        slave = self._slaves.get(self._active_cs)
        miso = 0
        if slave is not None:
            miso = slave.transfer(mosi) & 0xFF
        if self._csmode != SPI_MASTER_CSMODE_HOLD:
            self._deselect()
        if len(self._rx_fifo) < self._fifo_depth:
            self._rx_fifo.append(miso)

    def _pop_rx(self) -> int:
        if not self._rx_fifo:
            return SPI_MASTER_RXDATA_EMPTY
        return self._rx_fifo.popleft()

    # ---- 中断 ----

    def _ip_value(self) -> int:
        ip = 0
        if self._txmark > 0:
            ip |= SPI_MASTER_IP_TXWM
        if len(self._rx_fifo) > self._rxmark:
            ip |= SPI_MASTER_IP_RXWM
        return ip

    def irq_asserted(self) -> bool:
        """返回中断线当前电平."""
        return bool(self._ip_value() & self._ie)

    def _publish_state(self) -> None:
        if self._plic is None or self._irq <= 0:
            return
        self._plic.set_irq(self._irq, self.irq_asserted())


class SPIMasterModel(PeripheralModel):
    """带片选与收发队列的 SPI 主模式控制器的模型."""

    name = "spi_master"
    description = "带片选与收发队列的 SPI 主模式控制器"

    def registers(self) -> tuple[Register, ...]:
        return (
            Register("sckdiv", SPI_MASTER_REG_SCKDIV, write_mask=0xFFF),
            Register("sckmode", SPI_MASTER_REG_SCKMODE, write_mask=0x3),
            Register("csid", SPI_MASTER_REG_CSID, write_mask=0x1F),
            Register("csdef", SPI_MASTER_REG_CSDEF),
            Register("csmode", SPI_MASTER_REG_CSMODE, write_mask=0x3),
            Register("delay0", SPI_MASTER_REG_DELAY0),
            Register("delay1", SPI_MASTER_REG_DELAY1),
            Register("fmt", SPI_MASTER_REG_FMT),
            Register(
                "txdata",
                SPI_MASTER_REG_TXDATA,
                access=ACCESS_WRITE_ONLY,
            ),
            Register(
                "rxdata",
                SPI_MASTER_REG_RXDATA,
                access=ACCESS_READ_ONLY,
            ),
            Register("txmark", SPI_MASTER_REG_TXMARK, write_mask=0xF),
            Register("rxmark", SPI_MASTER_REG_RXMARK, write_mask=0xF),
            Register("fctrl", SPI_MASTER_REG_FCTRL),
            Register("ffmt", SPI_MASTER_REG_FFMT),
            Register("ie", SPI_MASTER_REG_IE, write_mask=0x3),
            Register(
                "ip",
                SPI_MASTER_REG_IP,
                access=ACCESS_READ_ONLY,
            ),
        )

    def fields(self) -> tuple[RegisterField, ...]:
        return (
            RegisterField(
                "sckdiv_div", "sckdiv", 0, 12, description="时钟除数"
            ),
            RegisterField(
                "sckmode_pha", "sckmode", 0, 1, description="时钟相位"
            ),
            RegisterField(
                "sckmode_pol", "sckmode", 1, 1, description="时钟极性"
            ),
            RegisterField("csid_value", "csid", 0, 5, description="当前片选"),
            RegisterField(
                "csdef_value", "csdef", 0, 32, description="片选空闲电平"
            ),
            RegisterField(
                "csmode_value", "csmode", 0, 2, description="片选模式"
            ),
            RegisterField(
                "delay0_value", "delay0", 0, 32, description="延迟参数 0"
            ),
            RegisterField(
                "delay1_value", "delay1", 0, 32, description="延迟参数 1"
            ),
            RegisterField("fmt_proto", "fmt", 0, 2, description="传输协议"),
            RegisterField("fmt_endian", "fmt", 2, 1, description="字节序"),
            RegisterField("fmt_dir", "fmt", 3, 1, description="传输方向"),
            RegisterField("fmt_len", "fmt", 16, 4, description="帧长度编码"),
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
                "txmark_value",
                "txmark",
                0,
                4,
                description="发送 FIFO 占用量的比较阈值",
            ),
            RegisterField(
                "rxmark_value",
                "rxmark",
                0,
                4,
                description="接收 FIFO 占用量的比较阈值",
            ),
            RegisterField(
                "fctrl_en", "fctrl", 0, 1, description="闪存接口使能"
            ),
            RegisterField(
                "ffmt_value", "ffmt", 0, 32, description="闪存指令格式"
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
        )

    def events(self) -> tuple[Event, ...]:
        return (
            self._irq_event(
                "spi_tx_irq",
                "ip_txwm",
                "ie_txwm",
                "发送 FIFO 占用量低于比较阈值产生的中断",
            ),
            self._irq_event(
                "spi_rx_irq",
                "ip_rxwm",
                "ie_rxwm",
                "接收 FIFO 占用量高于比较阈值产生的中断",
            ),
        )

    @staticmethod
    def _irq_event(
        name: str,
        ip_field: str,
        ie_field: str,
        description: str,
    ) -> Event:
        return Event(
            name=name,
            happen=RegisterFieldState(ip_field, 1),
            active=RegisterFieldState(ie_field, 1),
            enable=RegisterFieldState(ie_field, 1),
            disable=RegisterFieldState(ie_field, 0),
            clear=RegisterFieldState(ip_field, 0),
            irq_line=int(SPI_IRQ),
            description=description,
        )
