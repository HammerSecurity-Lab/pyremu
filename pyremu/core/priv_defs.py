#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""特权级与 mstatus 位字段定义.

hart 的操作类与 hart.py 都依赖这些定义, 单独成模块以避免相互导入.
"""

from __future__ import annotations

from enum import Enum

#  mstatus / sstatus 位字段定义 (RV64)
# 这些常量用于按位读写 mstatus CSR 中的关键控制位。
MSTATUS_SIE = 1 << 1  # Supervisor 中断使能
MSTATUS_MIE = 1 << 3  # Machine 中断使能
MSTATUS_SPIE = 1 << 5  # Supervisor 先前中断使能 (进入 trap 前)
MSTATUS_UBE = 1 << 6  # 用户模式大端 (通常为 0)
MSTATUS_MPIE = 1 << 7  # Machine 先前中断使能 (进入 trap 前)
MSTATUS_SPP = 1 << 8  # Supervisor 先前特权级 (0=U, 1=S)
MSTATUS_VS = 0b11 << 9  # 虚拟化状态 (H 扩展)
MSTATUS_MPP = 0b11 << 11  # Machine 先前特权级 (0=U, 1=S, 3=M)
MSTATUS_FS = 0b11 << 13  # 浮点单元状态
MSTATUS_XS = 0b11 << 15  # 用户扩展状态
MSTATUS_MPRV = 1 << 17  # 修改特权级下的内存访问特权
MSTATUS_SUM = 1 << 18  # 允许 S 模式访问 U 模式页
MSTATUS_MXR = 1 << 19  # 使能可执行内存的可读
MSTATUS_TVM = 1 << 20  # 陷入 S 模式访问 satp
MSTATUS_TW = 1 << 21  # 陷入 WFI
MSTATUS_TSR = 1 << 22  # 陷入 SRET
MSTATUS_UXL = 0b11 << 32  # 用户级 XLEN 字段, RV64 上只读
MSTATUS_UXL_64 = 0b10 << 32  # mstatus.UXL 的读出值, 表示 U 模式为 64 位
MSTATUS_SXL = 0b11 << 34  # 监管级 XLEN 字段, RV64 上只读
MSTATUS_SXL_64 = 0b10 << 34
MSTATUS_GVA = 1 << 38  # 陷入 M 模式时保存的 guest virtual address 标志
MSTATUS_MPV = 1 << 39  # 陷入 M 模式前是否处于虚拟化模式
MSTATUS_SD = 1 << 63  # 状态脏位, 由 FS、VS、XS 是否为 3 算出

# hstatus 位字段 (RV64).
HSTATUS_VSXL = 0b11 << 32
HSTATUS_VSXL_64 = 0b10 << 32
HSTATUS_VTSR = 1 << 22  # VS/VU 执行 SRET 陷入 HS
HSTATUS_VTW = 1 << 21  # VS/VU 执行 WFI 陷入 HS
HSTATUS_VTVM = 1 << 20  # VS 访问 satp 陷入 HS
HSTATUS_VGEIN = 0x3F << 12  # 当前 guest external interrupt 编号
HSTATUS_HU = 1 << 9  # 允许 HS 执行 HLV/HSV
HSTATUS_SPVP = 1 << 8  # 陷入 HS 前的 VS/VU 特权级
HSTATUS_SPV = 1 << 7  # 陷入 HS 前的虚拟化模式
HSTATUS_GVA = 1 << 6  # 陷入 HS 时保存的 guest virtual address 标志
HSTATUS_VSBE = 1 << 5  # VS 大端模式, 未实现大端时只读零
HSTATUS_WRITABLE_MASK = (
    HSTATUS_VTSR
    | HSTATUS_VTW
    | HSTATUS_VTVM
    | HSTATUS_VGEIN
    | HSTATUS_HU
    | HSTATUS_SPVP
    | HSTATUS_SPV
    | HSTATUS_GVA
)

# 虚拟中断位与委托掩码.
MIP_VSSIP = 1 << 2
MIP_VSTIP = 1 << 6
MIP_VSEIP = 1 << 10
MIP_SGEIP = 1 << 12
HVIP_MASK = MIP_VSSIP | MIP_VSTIP | MIP_VSEIP
HIE_MASK = HVIP_MASK | MIP_SGEIP
HIDELEG_MASK = HVIP_MASK
HEDELEG_MASK = 0xB1FF  # 异常 0..8, 12, 13, 15
VSIP_SSIP = 1 << 1
VSIP_STIP = 1 << 5
VSIP_SEIP = 1 << 9
VSIP_VALID_MASK = VSIP_SSIP | VSIP_STIP | VSIP_SEIP
VSIP_TO_HVIP_SHIFT = 1


class RiscvMode(Enum):
    """RISC-V 特权级模式。

    数值按标准 RISC-V 特权级编码:
        U=0 (用户), S=1 (监管), H=2 ( hypervisor ),
        M=3 (机器), D=8 (调试).
    """

    U = 0
    S = 1
    H = 2
    M = 3
    D = 8
