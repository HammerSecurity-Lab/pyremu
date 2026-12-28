#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT

"""SnapshotOps: 保存与恢复完整模拟器状态."""

from __future__ import annotations

from pathlib import Path

from rich.markup import escape
from rich.table import Table

from pyremu.debug.attrs import SharedAttrs
from pyremu.snapshot import (
    PlatformDifference,
    SnapshotArchive,
    SnapshotError,
    SnapshotPlatformMismatchError,
)
from pyremu.utils.type_aux.string import fmt_size

PlatformDifferences = tuple[PlatformDifference, ...]

SNAPSHOT_USAGE = (
    "用法: snapshot <绝对路径> [lzma|zlib]  或  snapshot load <绝对路径>\n"
    "  例: snapshot /tmp/vm.snap\n"
    "  例: snapshot /tmp/vm.snap zlib\n"
    "  例: snapshot load /tmp/vm.snap"
)
SNAPSHOT_ABSOLUTE_HINT = "快照路径须写成绝对路径, 以 / 开头"


class SnapshotOps(SharedAttrs):
    """保存当前模拟器状态, 或从文件恢复模拟器状态."""

    def cmd_snapshot(self, rest: str) -> None:
        """处理 snapshot 命令."""
        parts = rest.split()
        if not parts:
            self._warn(SNAPSHOT_USAGE)
            return
        if parts[0].lower() == "load":
            self._load_snapshot_command(parts)
        else:
            self._save_snapshot_command(parts)

    def _load_snapshot_command(self, parts: list[str]) -> None:
        if len(parts) != 2:
            self._warn(SNAPSHOT_USAGE)
            return
        path = self._snapshot_path(parts[1])
        if path is None:
            return
        try:
            archive = SnapshotArchive(path)
            archive.load(self._emu)
        except SnapshotPlatformMismatchError as exc:
            self._err("快照恢复失败: 快照平台配置与当前模拟器不一致")
            self._print_platform_differences(exc.differences)
            return
        except (OSError, SnapshotError) as exc:
            self._err(f"快照恢复失败: {exc}")
            return
        self._snapshot = None
        self._mem_changes = []
        self._console.print(f"[green]已恢复快照:[/] {archive.path}")

    def _save_snapshot_command(self, parts: list[str]) -> None:
        if len(parts) > 2:
            self._warn(SNAPSHOT_USAGE)
            return
        path = self._snapshot_path(parts[0])
        if path is None:
            return
        codec = parts[1].lower() if len(parts) > 1 else "lzma"
        if codec not in ("lzma", "zlib"):
            self._err(f"未知压缩算法: {codec}")
            return
        try:
            archive = SnapshotArchive(path)
            archive.save(self._emu, codec=codec)
        except (OSError, SnapshotError, ValueError) as exc:
            self._err(f"快照保存失败: {exc}")
            return
        size = fmt_size(archive.path.stat().st_size)
        self._console.print(f"[green]已保存快照:[/] {archive.path} ({size})")

    def _print_platform_differences(
        self,
        differences: PlatformDifferences,
    ) -> None:
        tbl = Table(title="平台差异", border_style="blue")
        tbl.add_column("字段", style="cyan")
        tbl.add_column("快照")
        tbl.add_column("当前模拟器")
        for diff in differences:
            tbl.add_row(
                escape(diff.path),
                escape(diff.saved),
                escape(diff.current),
            )
        self._console.print(tbl)

    def _snapshot_path(self, raw: str) -> Path | None:
        """校验快照路径为绝对路径."""
        path = Path(raw).expanduser()
        if path.is_absolute():
            return path
        self._err(escape(f"{SNAPSHOT_ABSOLUTE_HINT}: {raw}; {SNAPSHOT_USAGE}"))
        return None


__all__ = ["SnapshotOps"]
