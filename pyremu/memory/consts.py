#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""内存子系统的固定定义: 页表布局、PMP 位域与缓存几何.

这些量不随配置调整; 可调整的默认值见 ``pyremu.defaults``.
"""

# ---- Sv39 页与 PTE 布局 ----

PAGE_SHIFT = 12
PAGE_SIZE = 1 << PAGE_SHIFT

# PTE 标志位: V R W X U G A D 依次占 bit 0..7, RSW 占 bit 9:8.
PTE_V = 1 << 0
PTE_R = 1 << 1
PTE_W = 1 << 2
PTE_X = 1 << 3
PTE_U = 1 << 4
PTE_G = 1 << 5
PTE_A = 1 << 6
PTE_D = 1 << 7

PTE_RSW = 0b11 << 8
PTE_PPN0 = 0x3FF << 10
PTE_PPN1 = 0x1FF << 20
PTE_PPN2 = 0x1FFFFFFF << 29

PTE_PPN_MASK = (1 << 44) - 1

SATP_MODE_BARE = 0
SATP_MODE_SV39 = 8
SATP_MODE_SV48 = 9

# PMP 配置位
PMP_R = 0b0000_0001
PMP_W = 0b0000_0010
PMP_X = 0b0000_0100
PMP_A_MASK = 0b0001_1000
PMP_A_OFF = 0b0000_0000
PMP_A_TOR = 0b0000_1000
PMP_A_NA4 = 0b0001_0000
PMP_A_NAPOT = 0b0001_1000
PMP_L = 0b1000_0000

# RiscvMode 的 M 模式取值: 有效特权级为 M 时只有锁定条目参与检查.
PMP_MODE_M = 3

# L2 缓存默认配置
DEFAULT_L2_SIZE = 256 * 1024
DEFAULT_LINE_SIZE = 64
DEFAULT_WAYS = 4
