# SPDX-LICENSE-IDENTIFIER: MIT
"""PMP 访问检查: 有动态链接库时经加速执行引擎, 否则走 Pmp 的纯 Python 实现."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from typing import Any

from pyremu.lib import (
    defs_gen,
    loaded_lib,
    native_available,
    PmpAccess,
    PmpEnv,
)
from pyremu.nexus.parts import FfiParts


@dataclass(slots=True)
class PmpInfo:
    """各 hart 共用的 PMP 条目缓冲区.

    cfg 每项 1 字节, addr 每项 1 个 u64, 两者按 hart 依次拼接;
    hart h 的切片自索引 h * num 起, num 为每个 hart 的条目数.
    """

    cfg: Any
    addr: Any
    num: int
    pmpsplit: int = 0

    @classmethod
    def from_buffers(
        cls,
        cfg: Any,
        addr: Any,
        hart_num: int,
        pmpsplit: int = 0,
    ) -> PmpInfo:
        """按共享缓冲区与 hart 数量给出每 hart 的条目数."""
        if len(cfg) != len(addr):
            raise ValueError(
                f"PMP 缓冲区长度不一致: cfg {len(cfg)}, addr {len(addr)}"
            )
        if hart_num <= 0 or len(cfg) % hart_num != 0:
            raise ValueError(
                f"PMP 缓冲区长度 {len(cfg)} 无法被 hart 的数量 {hart_num} 整除"
            )
        num = len(cfg) // hart_num
        if num > 0xFF:
            raise ValueError(
                f"per-hart PMP num={num} 超出 FfiPmpCtx.num (u8) 范围"
            )
        return cls(cfg=cfg, addr=addr, num=num, pmpsplit=pmpsplit)


def build_pmp_ffi(pmp: PmpInfo | None) -> FfiParts:
    ffi = defs_gen.FfiPmpCtx()
    if pmp is None:
        return FfiParts(ffi)
    ffi.num = pmp.num
    ffi.pmpsplit = pmp.pmpsplit
    if pmp.num <= 0:
        return FfiParts(ffi)
    ffi.cfg = ctypes.addressof(pmp.cfg)
    ffi.addr = ctypes.addressof(pmp.addr)
    return FfiParts(ffi, (pmp.cfg, pmp.addr))


def check(pmp, info) -> bool:
    """检查物理地址访问是否允许.

    *pmp* 为 ``pyremu.memory.pmp.Pmp`` 实例, 本模块只读取它的平面快照,
    不直接访问其私有字段; *info* 给出本次访问的物理地址、宽度与属性.
    """
    if not native_available():
        return pmp.check_py(info)
    pmp.ensure_cache()
    ptrs = pmp.flat_buffer_ptrs()
    if ptrs is None:
        # 缓冲区无法直接共享时退回逐次复制.
        cfg_bytes = pmp.flat_cfg_bytes()
        addr_array = pmp.flat_addr_array()
        cfg_buf = (ctypes.c_uint8 * len(cfg_bytes)).from_buffer_copy(cfg_bytes)
        addr_buf = (ctypes.c_uint64 * len(addr_array))(*addr_array)
        ptrs = (ctypes.addressof(cfg_buf), ctypes.addressof(addr_buf))
    cfg_ptr, addr_ptr = ptrs
    access = PmpAccess(
        info.pa,
        info.size,
        (1 if info.is_write else 0) | (2 if info.is_execute else 0),
    )
    env = PmpEnv(
        info.mode_val,
        info.pmpsplit,
        info.mstatus_val,
        info.mdid,
    )
    return bool(
        loaded_lib().pmp_check(
            cfg_ptr,
            addr_ptr,
            pmp.num_entries,
            ctypes.byref(access),
            ctypes.byref(env),
        )
    )


__all__ = ["check"]
