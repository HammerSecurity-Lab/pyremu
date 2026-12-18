#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026
# Created at 2026/06/06 星期六 17:07:42
# Last modified at 2026/06/09 星期二

"""
翻译后备缓冲器 (Translation Lookaside Buffer, TLB).

TLB 缓存最近使用的虚拟页号 (VPN) 与物理页号 (PPN) 的对应关系,
加速虚拟地址到物理地址的转换, 避免每次内存访问都遍历页表。

继承 CacheBase 抽象基类, 复用统一的缓存管理框架。
"""

from dataclasses import dataclass

from pyremu.configs_aux import cfg_bool
from pyremu.memory.cache_base import CacheBase, CacheLineBase, ReplacementPolicy


@dataclass(frozen=True)
class TlbAttrs:
    """TLB 条目的附属属性."""

    level: int = 0
    mdid: int = 0
    asid: int = 0
    vmid: int = 0
    is_virtual: bool = False


@dataclass
class TLBLine(CacheLineBase):
    """TLB 缓存行: 在 CacheLineBase 基础上增加地址翻译专用字段.

    tag  = VPN (虚拟页号)
    ppn  = 物理页号
    perm = 权限位 (R|W|X|U 的组合)
    level = 页表级数 (0=4 KiB, 1=2 MiB, 2=1 GiB)
    asid = 地址空间 ID (0=全局/Bare, 非零时 lookup 需匹配)
    gen  = 插入时的 tlb_gen; lookup 时与 TLB._tlb_gen 比较,
           不匹配表示该条目已被 SFENCE.VMA 失效
    """

    valid: bool = False
    ppn: int = 0
    perm: int = 0
    level: int = 0
    asid: int = 0
    gen: int = 0
    vmid: int = 0
    is_virtual: bool = False


class TLB(CacheBase):
    """全相联 TLB, 继承 CacheBase 提供 VPN 到 PPN 的映射缓存.

    默认 FIFO 替换策略, 支持按 VPN 查找/插入/刷新。
    对外提供 lookup/insert/flush 接口。

    Usage:
        tlb = TLB(size=256)
        hit, ppn, perm = tlb.lookup(vpn)
        if not hit:
            # ... 页表遍历 ...
            tlb.insert(vpn, ppn, perm)
    """

    def __init__(
        self,
        size: int = 256,
        policy: ReplacementPolicy = ReplacementPolicy.FIFO,
    ) -> None:
        # CacheBase 需要 name 参数; 这里用 "TLB" 作为默认名称
        super().__init__(name="TLB", num_entries=size, policy=policy)

    def _make_line(self) -> TLBLine:
        """创建空的 TLB 缓存行."""
        return TLBLine()

    def _match(self, entry: CacheLineBase, key) -> bool:
        """标签匹配: 兼容 CacheBase 的键比较."""
        if isinstance(key, tuple):
            return entry.tag == key[0]
        return entry.tag == key

    def _on_evict(self, entry: CacheLineBase) -> None:
        """TLB 逐出时无需回写, 无额外操作."""
        pass

    def lookup(
        self,
        vpn: int,
        asid: int = 0,
        vmid: int = 0,
        is_virtual: bool = False,
    ) -> tuple:
        """在 TLB 中查找 vpn.

        ASID 非零时仅匹配相同 ASID 的条目; 虚拟化模式下同时匹配 VMID 与
        翻译体制, 使 HS 与 VS-stage/G-stage 的翻译互不覆盖. 设置
        PYREMU_NO_TLB 时恒返回未命中.
        """
        if cfg_bool("PYREMU_NO_TLB"):
            return False, 0, 0
        is_virtual = bool(is_virtual)
        self._clock += 1
        key = (vpn, is_virtual, vmid)
        idx = self._tag_to_idx.get(key)
        if idx is not None:
            entry = self._entries[idx]
            if (
                entry.valid
                and entry.tag == vpn
                and entry.vmid == vmid
                and entry.is_virtual is is_virtual
            ):
                if asid != 0 and entry.asid not in (0, asid):
                    self._misses += 1
                    return False, 0, 0
                entry.last_access = self._clock
                self._hits += 1
                return True, entry.ppn, entry.perm
            del self._tag_to_idx[key]
        self._misses += 1
        return False, 0, 0

    def insert(
        self,
        vpn: int,
        ppn: int,
        perm: int,
        attrs: TlbAttrs | None = None,
    ) -> None:
        """将一条映射插入 TLB; 同一 VPN 与翻译体制已有条目时原地更新."""
        attrs = attrs or TlbAttrs()
        if cfg_bool("PYREMU_NO_TLB"):
            return
        self._clock += 1
        is_virtual = bool(attrs.is_virtual)
        key = (vpn, is_virtual, attrs.vmid)
        existing_idx = self._tag_to_idx.get(key)
        if existing_idx is not None:
            entry = self._entries[existing_idx]
            if entry.valid and entry.tag == vpn:
                entry.ppn = ppn
                entry.perm = perm
                entry.level = attrs.level
                entry.mdid = attrs.mdid
                entry.asid = attrs.asid
                entry.vmid = attrs.vmid
                entry.is_virtual = is_virtual
                entry.last_access = self._clock
                return
        idx = self._pick_victim()
        victim: TLBLine = self._entries[idx]
        if victim.valid:
            old_key = (victim.tag, victim.is_virtual, victim.vmid)
            if self._tag_to_idx.get(old_key) == idx:
                del self._tag_to_idx[old_key]
            self._on_evict(victim)
        victim.tag = vpn
        victim.ppn = ppn
        victim.perm = perm
        victim.level = attrs.level
        victim.mdid = attrs.mdid
        victim.asid = attrs.asid
        victim.vmid = attrs.vmid
        victim.is_virtual = is_virtual
        victim.valid = True
        victim.last_access = self._clock
        self._tag_to_idx[key] = idx

    def flush(
        self,
        vpn: int = 0,
        asid: int = 0,
        vmid: int | None = None,
        is_virtual: bool | None = None,
    ) -> None:
        """刷新 TLB; vpn 为 0 时刷新全部条目.

        给出 vmid 或 is_virtual 时只失效匹配的条目; asid 非零时只失效
        ASID 相同或全局的条目.
        """
        if vpn == 0:
            self.flush_all()
            return
        if cfg_bool("PYREMU_NO_TLB"):
            return
        for idx, entry in enumerate(self._entries):
            if not self._matches_flush(entry, vpn, asid, vmid, is_virtual):
                continue
            key = (entry.tag, entry.is_virtual, entry.vmid)
            if self._tag_to_idx.get(key) == idx:
                del self._tag_to_idx[key]
            self._invalidate(entry)
            entry.tag = 0
            entry.ppn = 0
            entry.perm = 0
            entry.level = 0
            entry.asid = 0
            entry.vmid = 0
            entry.is_virtual = False

    @staticmethod
    def _matches_flush(
        entry: TLBLine,
        vpn: int,
        asid: int,
        vmid: int | None,
        is_virtual: bool | None,
    ) -> bool:
        """判断条目是否命中按 VPN 刷新条件."""
        if not entry.valid or entry.tag != vpn:
            return False
        if vmid is not None and entry.vmid != vmid:
            return False
        if is_virtual is not None and entry.is_virtual != bool(is_virtual):
            return False
        return asid == 0 or entry.asid in (0, asid)

    def flush_all(self) -> None:
        """刷新全部条目; 基类实现扫描全部槽位.

        PYREMU_NO_TLB 下条目恒为空, 直接返回, 省去每次 csrw satp 与
        SFENCE.VMA 引发的整表扫描.
        """
        if cfg_bool("PYREMU_NO_TLB"):
            return
        super().flush_all()

    def flush_by_mdid(self, mdid: int) -> int:
        """按内存域 ID 刷新条目; PYREMU_NO_TLB 下返回 0."""
        if cfg_bool("PYREMU_NO_TLB"):
            return 0
        count = 0
        for idx, entry in enumerate(self._entries):
            if not entry.valid or entry.mdid != mdid:
                continue
            key = (entry.tag, entry.is_virtual, entry.vmid)
            if self._tag_to_idx.get(key) == idx:
                del self._tag_to_idx[key]
            self._invalidate(entry)
            entry.tag = 0
            entry.ppn = 0
            entry.perm = 0
            entry.level = 0
            entry.asid = 0
            entry.vmid = 0
            entry.is_virtual = False
            count += 1
        return count

    @property
    def entries(self) -> "list[TLBLine]":
        """返回所有 TLBLine 条目 (含无效条目)."""
        return self._entries  # type: ignore[return-type]

    @property
    def size(self) -> int:
        """返回 TLB 容量."""
        return self._num_entries


def decode_tlb_perm(perm: int) -> str:
    """把 TLB 权限位转换为可读字符串, 如 0b1111 得到 'RWXU'."""
    r = "R" if perm & 1 else "-"
    w = "W" if perm & 2 else "-"
    x = "X" if perm & 4 else "-"
    u = "U" if perm & 8 else "S"
    return f"{r}{w}{x}{u}"
