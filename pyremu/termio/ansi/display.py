# SPDX-LICENSE-IDENTIFIER: MIT
"""ANSI 终端显示状态与宿主渲染的组合入口."""

from __future__ import annotations

from pyremu.termio.ansi.parser import AnsiParser
from pyremu.termio.ansi.renderer import ScreenRenderer
from pyremu.termio.ansi.screen import (
    DEFAULT_COLUMNS,
    DEFAULT_LINES,
    TerminalScreen,
)


class TerminalDisplay:
    """维护虚拟终端屏幕并把输出渲染为宿主终端更新."""

    def __init__(
        self,
        host_columns: int,
        host_lines: int,
        columns: int = DEFAULT_COLUMNS,
        lines: int = DEFAULT_LINES,
    ) -> None:
        self.screen = TerminalScreen(columns, lines)
        self.parser = AnsiParser(self.screen)
        self.renderer = ScreenRenderer(host_columns, host_lines)
        self._is_entered = False

    def start(self) -> bytes:
        self._is_entered = True
        return self.renderer.enter(self.screen.lines) + self.renderer.render(
            self.screen,
            is_forced=True,
        )

    def leave(self) -> bytes:
        if not self._is_entered:
            return b""
        self._is_entered = False
        return self.renderer.leave()

    def feed(self, data: bytes) -> bytes:
        if not data:
            return b""
        self.parser.feed(data)
        return self.renderer.render(self.screen)

    def resize(self, host_columns: int, host_lines: int) -> bytes:
        self.renderer.resize(host_columns, host_lines)
        return self.renderer.render(self.screen, is_forced=True)

    def refresh(self) -> bytes:
        return self.renderer.render(self.screen)


__all__ = ["TerminalDisplay"]
