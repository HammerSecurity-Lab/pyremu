#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""外设的运行时配置."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class DevAddrBase:
    """设备在 MMIO 空间中的基址."""

    base: int = 0


@dataclass(slots=True)
class UartInfo(DevAddrBase):
    # 持久 ctypes FfiUartCtx: 由 Emulator 持有并注入 UART 设备, 设备侧
    # 状态变化时直接改写其寄存器字段; 提供时不再每轮重建快照.
    ffi: Any = None


@dataclass(slots=True)
class VirtQueueInfo:
    """单条 virtio 队列的寄存器状态."""

    num: int = 0
    ready: bool = False
    desc: int = 0
    driver: int = 0
    device: int = 0
    last_avail_idx: int = 0


VirtQueueInfos = tuple["VirtQueueInfo", ...]


@dataclass(slots=True)
class VirtIOInfo(DevAddrBase):
    """一个 virtio 设备的身份、配置空间与队列寄存器状态."""

    name: str = ""
    device_id: int = 0
    dev_feats: int = 0
    cfg_space: bytes = b""
    queue_num_max: int = 256
    queues: VirtQueueInfos = ()
    device_features_sel: int = 0
    driver_features_sel: int = 0
    driver_features: int = 0
    queue_sel: int = 0
    status: int = 0
    interrupt_status: int = 0
    # 网卡内联队列处理: 收发环形缓冲区的宿主上下文与主存信息.
    offload: Any = None
    ram_ptr: int = 0
    ram_base: int = 0
    ram_size: int = 0
    irq: int = 0
    ext_irq: int = 0
