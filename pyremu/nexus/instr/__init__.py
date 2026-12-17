# SPDX-LICENSE-IDENTIFIER: MIT
"""指令处理: 字段解码、算术与浮点计算、压缩指令处理.

- alu: 算术指令的入口
- decode: 32 位与 16 位指令的字段解码
- fpu: 浮点计算
- compressed: 16 位压缩指令的象限处理
"""

from __future__ import annotations

from pyremu.nexus.instr.alu import (
    exec_alu,
    exec_op32,
    exec_op_imm,
    exec_op_imm32,
)
from pyremu.nexus.instr.compressed import CompressedInstrOps
from pyremu.nexus.instr.decode import decode_compressed, decode_fields
from pyremu.nexus.instr.fpu import fp_exec_fma, fp_exec_op

__all__ = [
    "CompressedInstrOps",
    "decode_compressed",
    "decode_fields",
    "exec_alu",
    "exec_op_imm",
    "exec_op_imm32",
    "exec_op32",
    "fp_exec_fma",
    "fp_exec_op",
]
