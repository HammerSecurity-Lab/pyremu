#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""模拟硬件随机数生成器 (CRNG): ``pyremu,crng``.

为受调试程序提供运行期熵源, 与 ``/chosen/rng-seed`` 的引导期种子互补:
前者只在开机时初始化内核 CRNG, 本设备则可在任意时刻被固件/内核读取,
持续获得随机字节。

寄存器布局:
  偏移    名称     读写    描述
  ──────────────────────────────────────
  0x00    DATA     R      读取返回 ``size`` 字节随机数 (1/2/4/8)
  0x04    STATUS   R      bit0 = ready
  0x08    (reserved)
  0x0C    ID       R      只读 设备 ID, 取0x43524E47表示"CRNG"

熵源: 默认使用宿主 ``os.urandom`` 提供真随机字节; 传入 ``seed`` 则切换为
确定性的 ``random.Random`` 流。

DTB 绑定:
  compatible = "pyremu,crng"
  reg = <base size>
"""

from __future__ import annotations

import random
import struct

from pyremu.crypto import secure_bytes
from pyremu.memory.bus import Device
from pyremu.peripheral.consts import (
    CRNG_DEVICE_ID,
    CRNG_REG_DATA,
    CRNG_REG_ID,
    CRNG_REG_STATUS,
    CRNG_STATUS_READY,
)
from pyremu.peripheral.model.primitives import (
    Register,
    RegisterField,
    RegisterFields,
    Registers,
)
from pyremu.peripheral.model.semantic import PeripheralModel
from pyremu.utils.file_ops import ACCESS_READ_ONLY


class CRNG(Device):
    """模拟硬件随机数生成器: 纯被动 MMIO 设备."""

    def __init__(
        self,
        base: int = 0x1000_6000,
        size: int = 0x1000,
        seed: int | None = None,
    ) -> None:
        self.base_addr = base
        self.size = size
        self._rand: random.Random | None = None
        # 未给出 seed 时走 os.urandom 路径, 给出 seed 时使用确定性的随机流
        if seed is not None:
            self._rand = random.Random(seed)

    def _entropy(
        self,
        n: int,
    ) -> bytes:
        """返回 ``n`` 字节随机数."""
        if self._rand is None:
            return secure_bytes(n)
        return self._rand.getrandbits(n * 8).to_bytes(n, "little")

    def read(
        self,
        offset: int,
        size: int,
    ) -> bytes:
        if offset == CRNG_REG_DATA:
            return self._entropy(size)
        if offset == CRNG_REG_STATUS:
            return struct.pack("<I", CRNG_STATUS_READY)
        if offset == CRNG_REG_ID:
            return struct.pack("<I", CRNG_DEVICE_ID)
        return b"\x00" * size

    def write(
        self,
        offset: int,
        data: bytes,
    ) -> None:
        return None


class CRNGModel(PeripheralModel):
    """硬件随机数生成器的模型."""

    name = "crng"
    description = "硬件随机数生成器"

    def registers(self) -> Registers:
        return (
            Register(
                "data",
                CRNG_REG_DATA,
                access=ACCESS_READ_ONLY,
                description="随机数数据",
            ),
            Register(
                "status",
                CRNG_REG_STATUS,
                access=ACCESS_READ_ONLY,
                reset=CRNG_STATUS_READY,
                description="状态",
            ),
            Register(
                "id",
                CRNG_REG_ID,
                access=ACCESS_READ_ONLY,
                reset=CRNG_DEVICE_ID,
                description="设备标识",
            ),
        )

    def fields(self) -> RegisterFields:
        return (
            RegisterField(
                "status_ready",
                "status",
                0,
                1,
                ACCESS_READ_ONLY,
                "随机数就绪标志",
            ),
            RegisterField(
                "id_value",
                "id",
                0,
                32,
                ACCESS_READ_ONLY,
                "设备标识取值",
            ),
        )
