# SPDX-LICENSE-IDENTIFIER: MIT
"""虚拟终端屏幕到宿主终端的 ANSI 渲染器."""

from __future__ import annotations

from pyremu.basic_types import IntPair
from pyremu.termio.ansi.screen import Cell, TerminalMode, TerminalScreen


class ScreenRenderer:
    """把固定尺寸虚拟屏幕的脏行渲染到宿主终端.

    宿主终端使用备用屏幕, 屏幕超出宿主行列时维护跟随光标的视口; 宿主尺寸
    变化后清屏并按新视口重绘.
    """

    def __init__(self, host_columns: int, host_lines: int) -> None:
        if host_columns <= 0 or host_lines <= 0:
            raise ValueError("宿主终端行列数必须为正数")
        self._host_columns = host_columns
        self._host_lines = host_lines
        self._offset_x = 0
        self._offset_y = 0
        self._needs_clear = True
        self._needs_paint_all = True
        self._has_cursor_state = False
        self._cursor_state: IntPair | None = None
        self._is_host_alt = False
        self._is_app_cursor = False

    def enter(self, screen_lines: int) -> bytes:
        """进入宿主主屏幕的显示区域并重置渲染状态.

        先向宿主主屏幕滚入至多 screen_lines 行, 为虚拟屏幕腾出底部空间;
        原主屏幕内容保留在宿主回滚缓冲区与上方可见区域.
        """
        self._offset_x = 0
        self._offset_y = 0
        self._needs_clear = False
        self._needs_paint_all = True
        self._has_cursor_state = False
        self._is_host_alt = False
        self._is_app_cursor = False
        scrolls = min(max(screen_lines, 1), self._host_lines)
        output = bytearray(b"\x1b[0m\x1b[?25l\x1b[?1l")
        output.extend(f"\x1b[{self._host_lines};1H".encode())
        output.extend(b"\x1bD" * scrolls)
        return bytes(output)

    def leave(self) -> bytes:
        """恢复宿主光标、字符属性与按键模式, 保留主屏幕显示内容."""
        self._has_cursor_state = False
        self._is_app_cursor = False
        output = bytearray()
        if self._is_host_alt:
            output.extend(b"\x1b[?1049l")
            self._is_host_alt = False
        output.extend(b"\x1b[0m\x1b[?25h\x1b[?1l")
        return bytes(output)

    def resize(self, columns: int, lines: int) -> None:
        """更新宿主终端尺寸; 下一次渲染将清屏并重绘."""
        if columns <= 0 or lines <= 0:
            raise ValueError("宿主终端行列数必须为正数")
        if columns == self._host_columns and lines == self._host_lines:
            return
        self._host_columns = columns
        self._host_lines = lines
        self._needs_clear = True
        self._needs_paint_all = True
        self._has_cursor_state = False

    def render(
        self,
        screen: TerminalScreen,
        is_forced: bool = False,
    ) -> bytes:
        """生成当前屏幕的宿主终端更新字节."""
        output = bytearray()
        scrolls = screen.take_host_scrolls()
        if (
            scrolls
            and not self._is_host_alt
            and self._host_lines >= screen.lines
        ):
            output.extend(f"\x1b[{self._host_lines};1H".encode())
            output.extend(b"\x1bD" * scrolls)
        self._sync_host_modes(screen, output)
        old_offset = (self._offset_x, self._offset_y)
        self._follow_cursor(screen)
        offset_changed = old_offset != (self._offset_x, self._offset_y)
        top, bottom = self._visible_bounds(screen)
        is_full = (
            is_forced
            or self._needs_clear
            or offset_changed
            or self._needs_paint_all
        )
        if self._needs_clear or offset_changed:
            output.extend(b"\x1b[2J")
        if is_full:
            rows = list(range(top, bottom))
            self._needs_clear = False
            self._needs_paint_all = False
        else:
            rows = [row for row in sorted(screen.dirty) if top <= row < bottom]
        for row in rows:
            self._paint_row(screen, row, output)
        screen.dirty.clear()
        desired = self._cursor_host_position(screen)
        if rows or not self._has_cursor_state or desired != self._cursor_state:
            self._append_cursor(output, desired)
        return bytes(output)

    def _sync_host_modes(
        self,
        screen: TerminalScreen,
        output: bytearray,
    ) -> None:
        """同步宿主备用屏幕与按键光标模式."""
        app_cursor = bool(screen.mode & TerminalMode.APPLICATION_CURSOR)
        if app_cursor != self._is_app_cursor:
            output.extend(b"\x1b[?1h" if app_cursor else b"\x1b[?1l")
            self._is_app_cursor = app_cursor
        guest_alt = bool(screen.mode & TerminalMode.ALT_SCREEN)
        if guest_alt == self._is_host_alt:
            return
        output.extend(b"\x1b[?1049h" if guest_alt else b"\x1b[?1049l")
        self._is_host_alt = guest_alt
        self._has_cursor_state = False
        self._needs_paint_all = True

    def _follow_cursor(self, screen: TerminalScreen) -> None:
        max_x = max(0, screen.columns - self._host_columns)
        max_y = max(0, screen.lines - self._host_lines)
        self._offset_x = self._follow_axis(
            self._offset_x,
            screen.cursor_x,
            self._host_columns,
            max_x,
        )
        self._offset_y = self._follow_axis(
            self._offset_y,
            screen.cursor_y,
            self._host_lines,
            max_y,
        )

    @staticmethod
    def _follow_axis(
        offset: int,
        cursor: int,
        host_size: int,
        maximum: int,
    ) -> int:
        if maximum == 0:
            return 0
        offset = min(offset, cursor)
        if cursor >= offset + host_size:
            offset = cursor - host_size + 1
        return min(maximum, max(0, offset))

    def _visible_bounds(self, screen: TerminalScreen) -> IntPair:
        top = self._offset_y
        return top, min(screen.lines, top + self._host_lines)

    def _host_row(self, screen: TerminalScreen, row: int) -> int:
        """把虚拟屏幕行号映射为宿主终端的 1 基行号."""
        if self._is_host_alt or self._host_lines < screen.lines:
            return row - self._offset_y + 1
        return self._host_lines - screen.lines + row + 1

    def _paint_row(
        self,
        screen: TerminalScreen,
        row: int,
        output: bytearray,
    ) -> None:
        host_row = self._host_row(screen, row)
        output.extend(f"\x1b[{host_row};1H\x1b[0m\x1b[2K".encode())
        current = Cell().attribute_key()
        end = min(screen.columns, self._offset_x + self._host_columns)
        for column in range(self._offset_x, end):
            cell = screen.cell_at(row, column)
            token = cell.token(column, self._offset_x, end)
            if token is None:
                continue
            key = cell.attribute_key()
            if key != current:
                output.extend(cell.sgr_sequence().encode())
                current = key
            output.extend(token.encode("utf-8"))

    def _cursor_host_position(
        self,
        screen: TerminalScreen,
    ) -> IntPair | None:
        if not screen.mode & TerminalMode.CURSOR_VISIBLE:
            return None
        x = screen.cursor_x - self._offset_x
        y = screen.cursor_y - self._offset_y
        if not 0 <= x < self._host_columns:
            return None
        if not 0 <= y < self._host_lines:
            return None
        host_y = self._host_row(screen, screen.cursor_y)
        if not 1 <= host_y <= self._host_lines:
            return None
        return (host_y, x + 1)

    def _append_cursor(
        self,
        output: bytearray,
        position: IntPair | None,
    ) -> None:
        if position is None:
            output.extend(b"\x1b[?25l")
        else:
            row, column = position
            output.extend(f"\x1b[{row};{column}H\x1b[?25h".encode())
        self._cursor_state = position
        self._has_cursor_state = True


__all__ = ["ScreenRenderer"]
