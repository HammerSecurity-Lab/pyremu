# SPDX-LICENSE-IDENTIFIER: MIT
"""IMSIC 状态在 hart 与加速执行引擎之间的编组."""

from __future__ import annotations

import ctypes
import struct

from pyremu.basic_types import IntValues
from pyremu.lib import HartState

# IMSIC 的 eip 与 eie 各为 64 个 u32 字
# 两处列表按小端序整体设置到 HartState.
_IMSIC_PACK_FORMAT = "<64I"
_IMSIC_PACK_BYTES = 64 * 4
# 第 0 个字中对应 S 模式与 M 模式软件中断的位, 不属于外部中断.
_IMSIC_IPI_WORD0_MASK = (1 << 1) | (1 << 3)


def _has_ext_interrupt(eip: list[int]) -> int:
    """判定 eip 中是否有中断编号不小于 6 的位."""
    if eip[0] & ~_IMSIC_IPI_WORD0_MASK:
        return 1
    return int(any(eip[1:]))


def _merge_eip(
    engine_words: IntValues,
    before: bytes | None,
    current: list[int],
) -> list[int]:
    """合并引擎写回的 eip 与设备线程在单轮执行期间置位的位.

    ``before`` 为编组时刻的 eip; ``current`` 中不在 ``before`` 里的位由设备线程
    在编组之后置位, 合并结果必须保留. ``before`` 为 ``None`` 时没有可保留的位.
    """
    if before is None:
        return list(engine_words)
    before_words = struct.unpack(_IMSIC_PACK_FORMAT, before)
    return [
        e | (c & ~p) for e, c, p in zip(engine_words, current, before_words)
    ]


class ImsicFfiOps:
    """把本 hart 的 IMSIC 状态与 Rust ``HartState`` 互相拷贝."""

    def _marshall_imsic(self, state: HartState) -> None:
        """把本 hart 的 IMSIC 状态写入 ``HartState`` 的 IMSIC 字段."""
        imsic = self._imsic
        if imsic is None or self.id >= imsic.harts_num:
            # 该 hart 未接 IMSIC 时清 present, 使引擎的 MEIP/SEIP 清理不产生
            # 作用; ImsicFile::empty() 默认 present=1, 不清除时该步骤会在每条
            # 指令上执行, 外部中断无法排空, 守护线程置位的 eip 位会反复触发中断
            state.imsic.m.present = 0
            state.imsic.s.present = 0
            self._imsic_pre_m_eip = None
            self._imsic_pre_s_eip = None
            return
        # 持锁: 读取 eip/eie 快照与接收线程的置位互斥, 避免读到只改了一半的状态
        with imsic._lock:
            mf, sf = imsic._files[self.id]
            # 保存 eip 快照, 供 _unmarshall_imsic 识别加速期间由接收线程置位的位
            eip_m = struct.pack(_IMSIC_PACK_FORMAT, *mf.eip)
            eip_s = struct.pack(_IMSIC_PACK_FORMAT, *sf.eip)
            self._imsic_pre_m_eip = eip_m
            self._imsic_pre_s_eip = eip_s
            ctypes.memmove(state.imsic.m.eip, eip_m, _IMSIC_PACK_BYTES)
            ctypes.memmove(
                state.imsic.m.eie,
                struct.pack(_IMSIC_PACK_FORMAT, *mf.eie),
                _IMSIC_PACK_BYTES,
            )
            ctypes.memmove(state.imsic.s.eip, eip_s, _IMSIC_PACK_BYTES)
            ctypes.memmove(
                state.imsic.s.eie,
                struct.pack(_IMSIC_PACK_FORMAT, *sf.eie),
                _IMSIC_PACK_BYTES,
            )
            state.imsic.m.eidelivery = mf.eidelivery
            state.imsic.m.eithreshold = mf.eithreshold
            state.imsic.m.select = self._imsic_select_m
            state.imsic.m.present = 1
            state.imsic.m.eip_ext_any = _has_ext_interrupt(mf.eip)
            state.imsic.m.pending_words = mf._pending_words
            state.imsic.m.eip_dirty_words = 0
            state.imsic.s.eidelivery = sf.eidelivery
            state.imsic.s.eithreshold = sf.eithreshold
            state.imsic.s.select = self._imsic_select_s
            state.imsic.s.present = 1
            state.imsic.s.eip_ext_any = _has_ext_interrupt(sf.eip)
            state.imsic.s.pending_words = sf._pending_words
            state.imsic.s.eip_dirty_words = 0

    def _unmarshall_imsic(self, state: HartState) -> None:
        """把 ``HartState`` 的 IMSIC 字段写回本 hart 的 IMSIC.

        加速期间由接收线程置位的 eip 位保留: 这些位由 UART 接收经 APLIC 进入
        IMSIC, 引擎并不知道, 直接以引擎的取值覆盖会丢失.
        """
        imsic = self._imsic
        if imsic is None or self.id >= imsic.harts_num:
            self._imsic_select_m = state.imsic.m.select
            self._imsic_select_s = state.imsic.s.select
            return
        # 持锁: 写回 eip/eie 与接收线程的置位互斥; 不持锁时接收线程在编组到写回
        # 之间置位的位会被引擎写回的旧值覆盖, 或在计算时读到只改了一半的状态
        with imsic._lock:
            mf, sf = imsic._files[self.id]
            mf.eip[:] = _merge_eip(
                struct.unpack_from(_IMSIC_PACK_FORMAT, state.imsic.m.eip),
                self._imsic_pre_m_eip,
                mf.eip,
            )
            sf.eip[:] = _merge_eip(
                struct.unpack_from(_IMSIC_PACK_FORMAT, state.imsic.s.eip),
                self._imsic_pre_s_eip,
                sf.eip,
            )
            mf.eie[:] = struct.unpack_from(
                _IMSIC_PACK_FORMAT, state.imsic.m.eie
            )
            sf.eie[:] = struct.unpack_from(
                _IMSIC_PACK_FORMAT, state.imsic.s.eie
            )
            mf.eidelivery = state.imsic.m.eidelivery
            mf.eithreshold = state.imsic.m.eithreshold
            sf.eidelivery = state.imsic.s.eidelivery
            sf.eithreshold = state.imsic.s.eithreshold
            self._imsic_select_m = state.imsic.m.select
            self._imsic_select_s = state.imsic.s.select
            # 重新计算缓存, 接收线程可能置位了外部中断
            mf._update_any_ext()
            sf._update_any_ext()
            state.imsic.m.pending_words = mf._pending_words
            state.imsic.m.eip_dirty_words = 0
            state.imsic.s.pending_words = sf._pending_words
            state.imsic.s.eip_dirty_words = 0
