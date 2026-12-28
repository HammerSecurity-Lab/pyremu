# SPDX-LICENSE-IDENTIFIER: MIT
"""ANSI/VT 字节流到终端屏幕状态的解析器."""

from __future__ import annotations

import codecs

from pyremu.basic_types import IntValues
from pyremu.termio.ansi.screen import TerminalMode, TerminalScreen

_ONE_PARAM_ACTIONS = {
    "A": (TerminalScreen.cursor_up, 1),
    "B": (TerminalScreen.cursor_down, 1),
    "C": (TerminalScreen.cursor_forward, 1),
    "D": (TerminalScreen.cursor_back, 1),
    "E": (TerminalScreen.cursor_down1, 1),
    "F": (TerminalScreen.cursor_up1, 1),
    "G": (TerminalScreen.cursor_to_column, 1),
    "I": (TerminalScreen.forward_tab, 1),
    "J": (TerminalScreen.erase_in_display, 0),
    "K": (TerminalScreen.erase_in_line, 0),
    "L": (TerminalScreen.insert_lines, 1),
    "M": (TerminalScreen.delete_lines, 1),
    "P": (TerminalScreen.delete_characters, 1),
    "S": (TerminalScreen.scroll_up, 1),
    "T": (TerminalScreen.scroll_down, 1),
    "X": (TerminalScreen.erase_characters, 1),
    "Z": (TerminalScreen.back_tab, 1),
    "@": (TerminalScreen.insert_characters, 1),
    "a": (TerminalScreen.cursor_forward, 1),
    "b": (TerminalScreen.repeat_last, 1),
    "d": (TerminalScreen.cursor_to_line, 1),
    "e": (TerminalScreen.cursor_down, 1),
}
_NO_PARAM_ACTIONS = {
    "s": TerminalScreen.save_cursor,
    "u": TerminalScreen.restore_cursor,
}


class AnsiParser:
    """把字节流解析为 TerminalScreen 状态更新的 ANSI/VT 解析器."""

    def __init__(self, screen: TerminalScreen) -> None:
        self.screen = screen
        self._state = "normal"
        self._csi: list[str] = []
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def feed(self, data: bytes) -> None:
        text = self._decoder.decode(data, final=False)
        for char in text:
            self._feed_char(char)

    def _feed_char(self, char: str) -> None:
        if self._state == "normal":
            self._feed_normal(char)
        elif self._state == "esc":
            self._feed_esc(char)
        elif self._state == "csi":
            self._feed_csi(char)
        elif self._state == "osc":
            if char == "\x07":
                self._state = "normal"
            elif char == "\x1b":
                self._state = "osc_esc"
        elif self._state == "osc_esc":
            self._state = "normal" if char == "\\" else "osc"
        elif self._state == "charset":
            self._state = "normal"

    def _feed_normal(self, char: str) -> None:
        value = ord(char)
        if char == "\x1b":
            self._state = "esc"
        elif char == "\r":
            self.screen.carriage_return()
        elif char in ("\n", "\x0b", "\x0c"):
            self.screen.line_feed()
            if self.screen.mode & TerminalMode.NEWLINE:
                self.screen.carriage_return()
        elif char == "\x08":
            self.screen.backspace()
        elif char == "\t":
            self.screen.tab()
        elif value >= 0x20 and value != 0x7F:
            self.screen.put_char(char)

    def _feed_esc(self, char: str) -> None:
        if char == "[":
            self._state = "csi"
            self._csi.clear()
        elif char in ("]", "P", "X", "^", "_"):
            self._state = "osc"
        elif char in ("(", ")", "*", "+", "#", "%"):
            self._state = "charset"
        elif char == "7":
            self.screen.save_cursor()
            self._state = "normal"
        elif char == "8":
            self.screen.restore_cursor()
            self._state = "normal"
        elif char == "D":
            self.screen.index()
            self._state = "normal"
        elif char == "E":
            self.screen.next_line()
            self._state = "normal"
        elif char == "M":
            self.screen.reverse_index()
            self._state = "normal"
        elif char == "c":
            self.screen.reset()
            self._state = "normal"
        else:
            self._state = "normal"

    def _feed_csi(self, char: str) -> None:
        if char == "\x1b":
            self._csi.clear()
            self._state = "esc"
            return
        value = ord(char)
        if not 0x40 <= value <= 0x7E:
            if len(self._csi) < 128:
                self._csi.append(char)
            return
        raw = "".join(self._csi)
        self._csi.clear()
        self._state = "normal"
        self._dispatch_csi(char, raw)

    def _dispatch_csi(self, final: str, raw: str) -> None:
        is_private = raw[:1] in ("?", ">", "!", "=")
        params = self._parse_params(raw[1:] if is_private else raw)
        if final in ("h", "l"):
            if is_private:
                for mode in params:
                    self._apply_private_mode(mode, final == "h")
            else:
                for mode in params:
                    self._apply_mode(mode, final == "h")
            return
        if is_private:
            return
        if final in ("H", "f"):
            row = self._first(params, 0, 1) - 1
            column = self._first(params, 1, 1) - 1
            self.screen.move_cursor(row, column)
        elif final == "r":
            top = self._first(params, 0, 1) - 1
            bottom = self._first(params, 1, self.screen.lines) - 1
            self.screen.set_scroll_region(top, bottom)
        elif final == "m":
            self.screen.apply_sgr(params)
        elif final in _ONE_PARAM_ACTIONS:
            action, default = _ONE_PARAM_ACTIONS[final]
            action(self.screen, self._first(params, 0, default))
        elif final in _NO_PARAM_ACTIONS:
            _NO_PARAM_ACTIONS[final](self.screen)

    def _apply_private_mode(self, mode: int, enabled: bool) -> None:
        if mode == 1:
            self.screen.set_mode(TerminalMode.APPLICATION_CURSOR, enabled)
        elif mode == 7:
            self.screen.set_mode(TerminalMode.AUTOWRAP, enabled)
        elif mode == 6:
            self.screen.set_mode(TerminalMode.ORIGIN, enabled)
            self.screen.move_cursor(0, 0)
        elif mode == 25:
            self.screen.set_cursor_visible(enabled)
        elif mode in (47, 1047, 1049):
            self._set_alternate_screen(mode, enabled)

    def _set_alternate_screen(self, mode: int, enabled: bool) -> None:
        if enabled:
            if mode == 1049:
                self.screen.save_cursor()
            self.screen.set_alt_screen(True)
            self.screen.clear()
            return
        self.screen.set_alt_screen(False)
        if mode == 1049:
            self.screen.restore_cursor()

    def _apply_mode(self, mode: int, enabled: bool) -> None:
        if mode == 4:
            self.screen.set_mode(TerminalMode.INSERT, enabled)
        elif mode == 20:
            self.screen.set_mode(TerminalMode.NEWLINE, enabled)

    @staticmethod
    def _parse_params(raw: str) -> IntValues:
        if not raw:
            return ()
        result: list[int] = []
        for item in raw.split(";"):
            try:
                result.append(int(item) if item else 0)
            except ValueError:
                result.append(0)
        return tuple(result)

    @staticmethod
    def _first(params: IntValues, index: int, default: int) -> int:
        if index >= len(params):
            return default
        value = params[index]
        return default if value == 0 else value


__all__ = ["AnsiParser"]
