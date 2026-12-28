# SPDX-LICENSE-IDENTIFIER: MIT
"""固定尺寸 ANSI 虚拟终端屏幕模型."""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import IntEnum, IntFlag
import unicodedata

from pyremu.basic_types import IntValues, StrValues

Color = IntValues
SgrParams = IntValues
DEFAULT_COLUMNS = 80
DEFAULT_LINES = 24


class SgrCode(IntEnum):
    """选择图形属性 (Select Graphic Rendition, SGR) 参数编码."""

    RESET = 0
    BOLD = 1
    DIM = 2
    ITALIC = 3
    UNDERLINE = 4
    BLINK = 5
    REVERSE = 7
    HIDDEN = 8
    STRIKE = 9
    NORMAL_INTENSITY = 22
    NOT_ITALIC = 23
    NOT_UNDERLINE = 24
    NOT_BLINK = 25
    NOT_REVERSE = 27
    NOT_HIDDEN = 28
    NOT_STRIKE = 29
    FG_BLACK = 30
    FG_RED = 31
    FG_GREEN = 32
    FG_YELLOW = 33
    FG_BLUE = 34
    FG_MAGENTA = 35
    FG_CYAN = 36
    FG_WHITE = 37
    FG_EXTENDED = 38
    DEFAULT_FG = 39
    BG_BLACK = 40
    BG_RED = 41
    BG_GREEN = 42
    BG_YELLOW = 43
    BG_BLUE = 44
    BG_MAGENTA = 45
    BG_CYAN = 46
    BG_WHITE = 47
    BG_EXTENDED = 48
    DEFAULT_BG = 49
    BRIGHT_FG_BLACK = 90
    BRIGHT_FG_RED = 91
    BRIGHT_FG_GREEN = 92
    BRIGHT_FG_YELLOW = 93
    BRIGHT_FG_BLUE = 94
    BRIGHT_FG_MAGENTA = 95
    BRIGHT_FG_CYAN = 96
    BRIGHT_FG_WHITE = 97
    BRIGHT_BG_BLACK = 100
    BRIGHT_BG_RED = 101
    BRIGHT_BG_GREEN = 102
    BRIGHT_BG_YELLOW = 103
    BRIGHT_BG_BLUE = 104
    BRIGHT_BG_MAGENTA = 105
    BRIGHT_BG_CYAN = 106
    BRIGHT_BG_WHITE = 107


class SgrColorMode(IntEnum):
    """扩展 SGR 颜色模式."""

    INDEXED = 5
    RGB = 2


class TextStyle(IntFlag):
    """单元格文本样式位."""

    NONE = 0
    BOLD = 1 << 0
    DIM = 1 << 1
    ITALIC = 1 << 2
    UNDERLINE = 1 << 3
    BLINK = 1 << 4
    REVERSE = 1 << 5
    HIDDEN = 1 << 6
    STRIKE = 1 << 7


CellAttributeKey = tuple[Color, Color, TextStyle]

_STYLE_CODES = (
    (TextStyle.BOLD, SgrCode.BOLD, SgrCode.NORMAL_INTENSITY),
    (TextStyle.DIM, SgrCode.DIM, SgrCode.NORMAL_INTENSITY),
    (TextStyle.ITALIC, SgrCode.ITALIC, SgrCode.NOT_ITALIC),
    (TextStyle.UNDERLINE, SgrCode.UNDERLINE, SgrCode.NOT_UNDERLINE),
    (TextStyle.BLINK, SgrCode.BLINK, SgrCode.NOT_BLINK),
    (TextStyle.REVERSE, SgrCode.REVERSE, SgrCode.NOT_REVERSE),
    (TextStyle.HIDDEN, SgrCode.HIDDEN, SgrCode.NOT_HIDDEN),
    (TextStyle.STRIKE, SgrCode.STRIKE, SgrCode.NOT_STRIKE),
)


class TerminalMode(IntFlag):
    """终端控制模式位."""

    NONE = 0
    AUTOWRAP = 1 << 0
    ORIGIN = 1 << 1
    INSERT = 1 << 2
    NEWLINE = 1 << 3
    ALT_SCREEN = 1 << 4
    CURSOR_VISIBLE = 1 << 5
    APPLICATION_CURSOR = 1 << 6


@dataclass(frozen=True, slots=True)
class Cell:
    """虚拟屏幕的一个字符单元格."""

    char: str = " "
    fg: Color = ()
    bg: Color = ()
    style: TextStyle = TextStyle.NONE

    def token(self, column: int, start: int, end: int) -> str | None:
        """返回该单元格在可见区间内的显示文本."""
        if self.char == "":
            return " " if column == start else None
        if char_width(self.char) == 2 and column + 1 >= end:
            return " "
        return self.char

    def attribute_key(self) -> CellAttributeKey:
        return (self.fg, self.bg, self.style)

    def sgr_sequence(self) -> str:
        """返回该单元格的 SGR 序列."""
        codes = [
            str(code.value)
            for style, code, _reset in _STYLE_CODES
            if self.style & style
        ]
        codes.extend(str(part) for part in (*self.fg, *self.bg))
        if not codes:
            return "\x1b[0m"
        return f"\x1b[0;{';'.join(codes)}m"


CellRow = tuple[Cell, ...]
CellGrid = list[list[Cell]]
CursorSnapshot = tuple[int, int, Color, Color, TextStyle]


class TerminalScreen:
    """固定行列数的虚拟终端屏幕与光标状态."""

    def __init__(
        self,
        columns: int = DEFAULT_COLUMNS,
        lines: int = DEFAULT_LINES,
    ) -> None:
        if columns <= 0 or lines <= 0:
            raise ValueError("终端行列数必须为正数")
        self.columns = columns
        self.lines = lines
        self._main_grid = self._new_grid()
        self._alt_grid = self._new_grid()
        self._grid = self._main_grid
        self.cursor_x = 0
        self.cursor_y = 0
        self.is_wrap_pending = False
        self._scroll_top = 0
        self._scroll_bottom = lines - 1
        self.mode = TerminalMode.AUTOWRAP | TerminalMode.CURSOR_VISIBLE
        self._fg: Color = ()
        self._bg: Color = ()
        self._style = TextStyle.NONE
        self._saved_cursor = self._snapshot_cursor()
        self._last_char: str | None = None
        self.dirty: set[int] = set()
        self._pending_host_scrolls = 0

    @property
    def display(self) -> StrValues:
        """返回当前屏幕每行的文本."""
        return tuple("".join(cell.char for cell in row) for row in self._grid)

    def cell_at(self, row: int, column: int) -> Cell:
        return self._grid[row][column]

    def row(self, index: int) -> CellRow:
        return tuple(self._grid[index])

    def reset(self) -> None:
        """复位屏幕、光标、模式与字符属性."""
        self._main_grid = self._new_grid()
        self._alt_grid = self._new_grid()
        self._grid = self._main_grid
        self.mode = TerminalMode.AUTOWRAP | TerminalMode.CURSOR_VISIBLE
        self._fg = ()
        self._bg = ()
        self._style = TextStyle.NONE
        self._scroll_top = 0
        self._scroll_bottom = self.lines - 1
        self.cursor_x = 0
        self.cursor_y = 0
        self.is_wrap_pending = False
        self._last_char = None
        self._pending_host_scrolls = 0
        self._saved_cursor = self._snapshot_cursor()
        self._mark_all()

    def clear(self) -> None:
        """清空当前屏幕缓冲区并回到左上角."""
        self._fill_grid(self._grid, self._erase_cell())
        self.cursor_x = 0
        self.cursor_y = 0
        self.is_wrap_pending = False
        self._mark_all()

    def put_char(self, char: str) -> None:
        """在当前光标位置写入一个字符."""
        width = char_width(char)
        if width == 0:
            self._append_combining(char)
            return
        if self.is_wrap_pending:
            self._handle_pending_wrap()
        if width == 2 and self.cursor_x == self.columns - 1:
            if self.mode & TerminalMode.AUTOWRAP:
                self.cursor_x = 0
                self.line_feed()
        self._write_cell(char, width)
        self._last_char = char

    def repeat_last(self, count: int) -> None:
        """重复写入最近写入的字符."""
        if self._last_char is None:
            return
        for _ in range(max(count, 1)):
            self.put_char(self._last_char)

    def carriage_return(self) -> None:
        self.cursor_x = 0
        self.is_wrap_pending = False

    def line_feed(self) -> None:
        self.is_wrap_pending = False
        if self.cursor_y == self._scroll_bottom:
            self.scroll_up(1)
        else:
            self.cursor_y = min(self.lines - 1, self.cursor_y + 1)

    def index(self) -> None:
        self.line_feed()

    def next_line(self) -> None:
        self.line_feed()
        self.cursor_x = 0

    def reverse_index(self) -> None:
        self.is_wrap_pending = False
        if self.cursor_y == self._scroll_top:
            self.scroll_down(1)
        else:
            self.cursor_y = max(0, self.cursor_y - 1)

    def backspace(self) -> None:
        self.cursor_x = max(0, self.cursor_x - 1)
        self.is_wrap_pending = False

    def tab(self) -> None:
        self.cursor_x = min(
            self.columns - 1,
            ((self.cursor_x // 8) + 1) * 8,
        )
        self.is_wrap_pending = False

    def forward_tab(self, count: int = 1) -> None:
        for _ in range(max(count, 1)):
            self.tab()

    def back_tab(self, count: int = 1) -> None:
        for _ in range(max(count, 1)):
            if self.cursor_x == 0:
                break
            self.cursor_x = max(0, ((self.cursor_x - 1) // 8) * 8)
        self.is_wrap_pending = False

    def move_cursor(self, row: int, column: int) -> None:
        """按 0 基行列移动光标, 受原点模式约束."""
        if self.mode & TerminalMode.ORIGIN:
            row += self._scroll_top
            row = min(self._scroll_bottom, max(self._scroll_top, row))
        else:
            row = min(self.lines - 1, max(0, row))
        column = min(self.columns - 1, max(0, column))
        self.cursor_y = row
        self.cursor_x = column
        self.is_wrap_pending = False

    def cursor_up(self, count: int = 1) -> None:
        low = self._scroll_top if self.mode & TerminalMode.ORIGIN else 0
        self.cursor_y = max(low, self.cursor_y - max(count, 1))
        self.is_wrap_pending = False

    def cursor_down(self, count: int = 1) -> None:
        high = (
            self._scroll_bottom
            if self.mode & TerminalMode.ORIGIN
            else self.lines - 1
        )
        self.cursor_y = min(high, self.cursor_y + max(count, 1))
        self.is_wrap_pending = False

    def cursor_forward(self, count: int = 1) -> None:
        self.cursor_x = min(
            self.columns - 1,
            self.cursor_x + max(count, 1),
        )
        self.is_wrap_pending = False

    def cursor_back(self, count: int = 1) -> None:
        self.cursor_x = max(0, self.cursor_x - max(count, 1))
        self.is_wrap_pending = False

    def cursor_to_column(self, column: int) -> None:
        self.cursor_x = min(self.columns - 1, max(0, column - 1))
        self.is_wrap_pending = False

    def cursor_to_line(self, line: int) -> None:
        self.move_cursor(line - 1, self.cursor_x)

    def cursor_down1(self, count: int = 1) -> None:
        self.cursor_down(count)
        self.cursor_x = 0

    def cursor_up1(self, count: int = 1) -> None:
        self.cursor_up(count)
        self.cursor_x = 0

    def erase_in_display(self, mode: int = 0) -> None:
        if mode == 0:
            self._erase_range(self.cursor_y, self.cursor_x, self.columns)
            for row in range(self.cursor_y + 1, self.lines):
                self._erase_range(row, 0, self.columns)
        elif mode == 1:
            for row in range(0, self.cursor_y):
                self._erase_range(row, 0, self.columns)
            self._erase_range(self.cursor_y, 0, self.cursor_x + 1)
        else:
            for row in range(self.lines):
                self._erase_range(row, 0, self.columns)
        self.is_wrap_pending = False

    def erase_in_line(self, mode: int = 0) -> None:
        if mode == 0:
            self._erase_range(self.cursor_y, self.cursor_x, self.columns)
        elif mode == 1:
            self._erase_range(self.cursor_y, 0, self.cursor_x + 1)
        else:
            self._erase_range(self.cursor_y, 0, self.columns)
        self.is_wrap_pending = False

    def erase_characters(self, count: int = 1) -> None:
        end = min(self.columns, self.cursor_x + max(count, 1))
        self._erase_range(self.cursor_y, self.cursor_x, end)
        self.is_wrap_pending = False

    def insert_characters(self, count: int = 1) -> None:
        row = self._grid[self.cursor_y]
        count = max(count, 1)
        row[self.cursor_x : self.cursor_x] = [self._erase_cell()] * count
        del row[self.columns :]
        self._mark_dirty(self.cursor_y)
        self.is_wrap_pending = False

    def delete_characters(self, count: int = 1) -> None:
        row = self._grid[self.cursor_y]
        count = max(count, 1)
        del row[self.cursor_x : self.cursor_x + count]
        row.extend([self._erase_cell() for _ in range(self.columns - len(row))])
        self._mark_dirty(self.cursor_y)
        self.is_wrap_pending = False

    def insert_lines(self, count: int = 1) -> None:
        if not self._scroll_top <= self.cursor_y <= self._scroll_bottom:
            return
        self._shift_lines(
            self.cursor_y,
            self._scroll_bottom,
            max(count, 1),
            1,
        )
        self.is_wrap_pending = False

    def delete_lines(self, count: int = 1) -> None:
        if not self._scroll_top <= self.cursor_y <= self._scroll_bottom:
            return
        self._shift_lines(
            self.cursor_y,
            self._scroll_bottom,
            max(count, 1),
            -1,
        )
        self.is_wrap_pending = False

    def scroll_up(self, count: int = 1) -> None:
        if (
            not self.mode & TerminalMode.ALT_SCREEN
            and self._scroll_top == 0
            and self._scroll_bottom == self.lines - 1
        ):
            self._pending_host_scrolls += min(max(count, 1), self.lines)
        self._shift_lines(self._scroll_top, self._scroll_bottom, count, -1)

    def take_host_scrolls(self) -> int:
        """取走待同步到宿主主屏幕的整屏上滚行数并清零."""
        count = self._pending_host_scrolls
        self._pending_host_scrolls = 0
        return count

    def scroll_down(self, count: int = 1) -> None:
        self._shift_lines(self._scroll_top, self._scroll_bottom, count, 1)

    def set_scroll_region(self, top: int, bottom: int) -> None:
        if 0 <= top < bottom < self.lines:
            self._scroll_top = top
            self._scroll_bottom = bottom
        else:
            self._scroll_top = 0
            self._scroll_bottom = self.lines - 1
        self.cursor_x = 0
        self.cursor_y = (
            self._scroll_top if self.mode & TerminalMode.ORIGIN else 0
        )
        self.is_wrap_pending = False

    def set_mode(self, mode: TerminalMode, enabled: bool) -> None:
        if enabled:
            self.mode |= mode
        else:
            self.mode &= ~mode

    def set_alt_screen(self, enabled: bool) -> None:
        if enabled:
            if self.mode & TerminalMode.ALT_SCREEN:
                return
            self._grid = self._alt_grid
            self._fill_grid(self._grid, self._erase_cell())
            self.mode |= TerminalMode.ALT_SCREEN
        elif self.mode & TerminalMode.ALT_SCREEN:
            self._grid = self._main_grid
            self.mode &= ~TerminalMode.ALT_SCREEN
        self._mark_all()

    def set_cursor_visible(self, visible: bool) -> None:
        self.set_mode(TerminalMode.CURSOR_VISIBLE, visible)

    def save_cursor(self) -> None:
        self._saved_cursor = self._snapshot_cursor()

    def restore_cursor(self) -> None:
        self.cursor_x = self._saved_cursor[0]
        self.cursor_y = self._saved_cursor[1]
        self._fg = self._saved_cursor[2]
        self._bg = self._saved_cursor[3]
        self._style = self._saved_cursor[4]
        self.is_wrap_pending = False

    def apply_sgr(self, params: SgrParams) -> None:
        """应用 SGR 参数并更新后续字符的显示属性."""
        if not params:
            params = (SgrCode.RESET,)
        index = 0
        while index < len(params):
            code = params[index]
            index = self._apply_sgr_code(code, params, index + 1)

    def _apply_sgr_code(
        self,
        code: int,
        params: SgrParams,
        index: int,
    ) -> int:
        if code == SgrCode.RESET:
            self._fg = ()
            self._bg = ()
            self._style = TextStyle.NONE
        elif code == SgrCode.NORMAL_INTENSITY:
            self._style &= ~(TextStyle.BOLD | TextStyle.DIM)
        elif not self._apply_style_code(code):
            index = self._apply_color_code(code, params, index)
        return index

    def _apply_style_code(self, code: int) -> bool:
        for style, set_code, reset_code in _STYLE_CODES:
            if code == set_code:
                self._style |= style
                return True
            if code == reset_code:
                self._style &= ~style
                return True
        return False

    def _apply_color_code(
        self,
        code: int,
        params: SgrParams,
        index: int,
    ) -> int:
        if (
            SgrCode.FG_BLACK <= code <= SgrCode.FG_WHITE
            or SgrCode.BRIGHT_FG_BLACK <= code <= SgrCode.BRIGHT_FG_WHITE
        ):
            self._fg = (code,)
        elif code == SgrCode.DEFAULT_FG:
            self._fg = ()
        elif (
            SgrCode.BG_BLACK <= code <= SgrCode.BG_WHITE
            or SgrCode.BRIGHT_BG_BLACK <= code <= SgrCode.BRIGHT_BG_WHITE
        ):
            self._bg = (code,)
        elif code == SgrCode.DEFAULT_BG:
            self._bg = ()
        elif code in (SgrCode.FG_EXTENDED, SgrCode.BG_EXTENDED):
            index = self._apply_extended_color(code, params, index)
        return index

    def _apply_extended_color(
        self,
        code: int,
        params: SgrParams,
        index: int,
    ) -> int:
        if index >= len(params):
            return index
        mode = params[index]
        index += 1
        color: Color = ()
        if mode == SgrColorMode.INDEXED and index < len(params):
            color = (code, mode, params[index])
            index += 1
        elif mode == SgrColorMode.RGB and index + 2 < len(params):
            color = (
                code,
                mode,
                params[index],
                params[index + 1],
                params[index + 2],
            )
            index += 3
        if color:
            if code == SgrCode.FG_EXTENDED:
                self._fg = color
            else:
                self._bg = color
        return index

    def _new_grid(self) -> CellGrid:
        return [
            [Cell() for _ in range(self.columns)] for _ in range(self.lines)
        ]

    def _fill_grid(self, grid: list[list[Cell]], cell: Cell) -> None:
        for row in grid:
            row[:] = [cell] * self.columns

    def _erase_cell(self) -> Cell:
        return Cell(bg=self._bg)

    def _erase_range(self, row: int, start: int, end: int) -> None:
        if start >= end:
            return
        erase = self._erase_cell()
        self._grid[row][start:end] = [erase] * (end - start)
        self._mark_dirty(row)

    def _mark_dirty(self, row: int) -> None:
        self.dirty.add(row)

    def _mark_all(self) -> None:
        self.dirty.update(range(self.lines))

    def _snapshot_cursor(
        self,
    ) -> CursorSnapshot:
        return (
            self.cursor_x,
            self.cursor_y,
            self._fg,
            self._bg,
            self._style,
        )

    def _handle_pending_wrap(self) -> None:
        self.is_wrap_pending = False
        if not self.mode & TerminalMode.AUTOWRAP:
            return
        self.cursor_x = 0
        self.line_feed()

    def _write_cell(self, char: str, width: int) -> None:
        if self.mode & TerminalMode.INSERT:
            self.insert_characters(width)
        x = self.cursor_x
        y = self.cursor_y
        self._clear_wide_at(y, x)
        cell = Cell(
            char=char,
            fg=self._fg,
            bg=self._bg,
            style=self._style,
        )
        self._grid[y][x] = cell
        self._mark_dirty(y)
        if width == 2 and x + 1 < self.columns:
            self._clear_wide_at(y, x + 1)
            self._grid[y][x + 1] = replace(cell, char="")
            x += 1
        if x + 1 >= self.columns:
            self.cursor_x = self.columns - 1
            self.is_wrap_pending = bool(self.mode & TerminalMode.AUTOWRAP)
        else:
            self.cursor_x = x + 1

    def _clear_wide_at(self, row: int, column: int) -> None:
        cell = self._grid[row][column]
        if cell.char:
            return
        if column > 0:
            self._grid[row][column - 1] = self._erase_cell()
            self._mark_dirty(row)

    def _append_combining(self, char: str) -> None:
        x = self.cursor_x
        y = self.cursor_y
        if x > 0:
            x -= 1
        cell = self._grid[y][x]
        while x > 0 and cell.char == "":
            x -= 1
            cell = self._grid[y][x]
        self._grid[y][x] = replace(cell, char=cell.char + char)
        self._mark_dirty(y)

    def _shift_lines(
        self,
        top: int,
        bottom: int,
        count: int,
        direction: int,
    ) -> None:
        if top > bottom or count <= 0:
            return
        erase = self._erase_cell()
        rows = bottom - top + 1
        count = min(count, rows)
        if direction < 0:
            for row in range(top, bottom - count + 1):
                self._grid[row] = self._grid[row + count]
            for row in range(bottom - count + 1, bottom + 1):
                self._grid[row] = [erase] * self.columns
        else:
            for row in range(bottom, top + count - 1, -1):
                self._grid[row] = self._grid[row - count]
            for row in range(top, top + count):
                self._grid[row] = [erase] * self.columns
        for row in range(top, bottom + 1):
            self._mark_dirty(row)


def char_width(char: str) -> int:
    if unicodedata.combining(char):
        return 0
    if unicodedata.east_asian_width(char) in ("W", "F"):
        return 2
    return 1


__all__ = [
    "Cell",
    "Color",
    "DEFAULT_COLUMNS",
    "DEFAULT_LINES",
    "SgrCode",
    "SgrColorMode",
    "TerminalMode",
    "TerminalScreen",
    "TextStyle",
    "char_width",
]
