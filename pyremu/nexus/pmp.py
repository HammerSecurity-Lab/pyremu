# SPDX-LICENSE-IDENTIFIER: MIT
"""PMP 访问检查 — 有动态链接库时经加速执行引擎, 否则走 Pmp 的纯 Python 实现."""

from __future__ import annotations

import ctypes

from pyremu.lib import (
    loaded_lib,
    native_available,
    PmpAccess,
    PmpEnv,
)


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
