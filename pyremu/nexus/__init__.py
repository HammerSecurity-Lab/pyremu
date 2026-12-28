# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026
"""加速执行 Ops: 调用方唯一入口, 不区分后端是动态库还是纯 Python.

各子模块按功能域组织:
- instr: 指令字段解码、整数与浮点计算、压缩指令处理
- ext_isa: 扩展判定
- mem: 主存直接读写、Sv39 页表项操作与 PMP 访问检查
- engine: 连续执行的配置与 run_parallel 调用
- hart_ffi: hart 与加速执行引擎之间的状态编组
- interrupt / peripheral: 中断控制器与外设的加速执行上下文与编组

依赖方向: 本包只导入实现后端 (``pyremu.lib`` 与 ``pyremu.decoder``)、
``pyremu.core.priv_defs`` 的枚举与公共工具; 消费方 (``pyremu.emu``、调试器与
用例) 导入本包, 实现后端不导入本包.
"""

from __future__ import annotations

from pyremu.lib import (
    CompressedFields,
    DecodedFields,
    FfiExtIrqCtx,
    FfiUartCtx,
    HartState,
    InstrToBeExec,
    native_available,
    PteFields,
    Sv39Vpn,
    termio_attach,
    termio_available,
    termio_is_running,
    termio_set_emu_kick,
    termio_set_emu_stop_flag,
    termio_stop,
    TermIoHandle,
)
from pyremu.nexus import (
    engine,
    ext_isa,
    instr,
    mem,
)
from pyremu.nexus.config import (
    DevAddrRange,
    DevAddrRanges,
    DeviceRunConfig,
    VirtIOInfos,
)
from pyremu.nexus.engine import (
    HartRunConfig,
    kick_harts,
    run_parallel,
    RunConfig,
)
from pyremu.nexus.ext_isa import check_ext_isa
from pyremu.nexus.hart_ffi import HartFfiOps
from pyremu.nexus.hook import FFI_HOOK_KIND_TRACE, HookContextBuilder
from pyremu.nexus.instr import (
    alu,
    compressed,
    decode,
    fpu,
)
from pyremu.nexus.instr.alu import (
    exec_alu,
    exec_op32,
    exec_op_imm,
    exec_op_imm32,
)
from pyremu.nexus.instr.compressed import CompressedInstrOps
from pyremu.nexus.instr.decode import decode_compressed, decode_fields
from pyremu.nexus.instr.fpu import fp_exec_fma, fp_exec_op
from pyremu.nexus.interrupt import (
    ClintInfo,
    ImsicFfiOps,
    InterruptRunConfig,
    PlicInfo,
)
from pyremu.nexus.mem import (
    MemRunConfig,
    mmu,
    pmp,
    PmpInfo,
    pte_assemble_pa,
    pte_parse,
    RamView,
    read_ram,
    sv39_decompose_va,
    sv39_page_size,
    TlbFlushCounter,
)
from pyremu.nexus.peripheral import (
    PciEcamInfo,
    SerialPortInfo,
    SpiMasterInfo,
    UartInfo,
    VirtIOInfo,
    VirtQueueInfo,
)

__all__ = [
    "alu",
    "check_ext_isa",
    "ClintInfo",
    "compressed",
    "CompressedFields",
    "CompressedInstrOps",
    "decode",
    "decode_compressed",
    "decode_fields",
    "DecodedFields",
    "DevAddrRange",
    "DevAddrRanges",
    "DeviceRunConfig",
    "HartRunConfig",
    "InterruptRunConfig",
    "MemRunConfig",
    "engine",
    "exec_alu",
    "exec_op_imm",
    "exec_op_imm32",
    "exec_op32",
    "ext_isa",
    "FfiExtIrqCtx",
    "FfiUartCtx",
    "FFI_HOOK_KIND_TRACE",
    "fp_exec_fma",
    "fp_exec_op",
    "fpu",
    "HartFfiOps",
    "HartState",
    "ImsicFfiOps",
    "HookContextBuilder",
    "instr",
    "InstrToBeExec",
    "mem",
    "mmu",
    "native_available",
    "pmp",
    "PciEcamInfo",
    "PmpInfo",
    "pte_assemble_pa",
    "PteFields",
    "pte_parse",
    "PlicInfo",
    "RamView",
    "read_ram",
    "run_parallel",
    "RunConfig",
    "SerialPortInfo",
    "SpiMasterInfo",
    "sv39_decompose_va",
    "sv39_page_size",
    "Sv39Vpn",
    "TermIoHandle",
    "kick_harts",
    "termio_attach",
    "termio_available",
    "termio_is_running",
    "termio_set_emu_kick",
    "termio_set_emu_stop_flag",
    "termio_stop",
    "TlbFlushCounter",
    "UartInfo",
    "VirtIOInfo",
    "VirtIOInfos",
    "VirtQueueInfo",
]


def __dir__() -> list[str]:
    return sorted(__all__)
