#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""ANSI/VT 虚拟终端屏幕与解析器测试."""

from __future__ import annotations

from pyremu.termio.ansi import (
    AnsiParser,
    TerminalMode,
    TerminalScreen,
    TextStyle,
)


def _parser(columns: int = 80, lines: int = 24):
    screen = TerminalScreen(columns, lines)
    return screen, AnsiParser(screen)


def test_basic_text_wrap_and_carriage_return() -> None:
    screen, parser = _parser()
    parser.feed(b"a" * 80)
    assert screen.display[0] == "a" * 80
    assert screen.cursor_x == 79
    assert screen.is_wrap_pending
    parser.feed(b"b")
    assert screen.cursor_y == 1
    assert screen.display[1].startswith("b")
    assert screen.cursor_x == 1

    screen, parser = _parser()
    parser.feed(b"a" * 80 + b"\rb")
    assert screen.cursor_y == 0
    assert screen.display[0].startswith("b" + "a" * 79)


def test_control_characters() -> None:
    screen, parser = _parser()
    parser.feed(b"ab\bX\ry\r\nz")
    assert screen.display[0].startswith("yX")
    assert screen.display[1].startswith("z")
    assert screen.cursor_y == 1

    screen, parser = _parser()
    parser.feed(b"a\tb")
    assert screen.display[0].startswith("a       b")


def test_cursor_position_and_erase() -> None:
    screen, parser = _parser()
    parser.feed(b"\x1b[2;3HX")
    assert screen.cell_at(1, 2).char == "X"
    assert (screen.cursor_x, screen.cursor_y) == (3, 1)
    parser.feed(b"\x1b[1;1Habc\x1b[1;2H\x1b[K")
    assert screen.display[0].rstrip() == "a"
    parser.feed(b"\x1b[2J")
    assert all(line.strip() == "" for line in screen.display)
    assert (screen.cursor_x, screen.cursor_y) == (1, 0)


def test_insert_delete_characters_and_lines() -> None:
    screen, parser = _parser(10, 5)
    parser.feed(b"abcd\x1b[1;2H\x1b[2@")
    assert screen.display[0].rstrip() == "a  bcd"
    parser.feed(b"\x1b[1;2H\x1b[2P")
    assert screen.display[0].rstrip() == "abcd"

    screen, parser = _parser(10, 5)
    parser.feed(b"l0\r\nl1\r\nl2")
    parser.feed(b"\x1b[2;3r\x1b[2;1H\x1b[L")
    assert screen.display[0].rstrip() == "l0"
    assert screen.display[1].strip() == ""
    assert screen.display[2].rstrip() == "l1"
    parser.feed(b"\x1b[M")
    assert screen.display[1].rstrip() == "l1"


def test_scroll_region_and_scroll_commands() -> None:
    screen, parser = _parser(10, 4)
    parser.feed(b"r0\r\nr1\r\nr2\r\nr3")
    parser.feed(b"\x1b[2;3r\x1b[S")
    assert screen.display[0].rstrip() == "r0"
    assert screen.display[1].rstrip() == "r2"
    assert screen.display[2].strip() == ""
    assert screen.display[3].rstrip() == "r3"
    assert TerminalMode.AUTOWRAP & screen.mode


def test_sgr_attributes_and_colors() -> None:
    screen, parser = _parser()
    parser.feed(b"\x1b[1;31;44mA")
    cell = screen.cell_at(0, 0)
    assert cell.char == "A"
    assert cell.fg == (31,)
    assert cell.bg == (44,)
    assert cell.style & TextStyle.BOLD
    parser.feed(b"\x1b[38;5;200mB")
    assert screen.cell_at(0, 1).fg == (38, 5, 200)
    parser.feed(b"\x1b[38;2;1;2;3mC")
    assert screen.cell_at(0, 2).fg == (38, 2, 1, 2, 3)
    parser.feed(b"\x1b[0mD")
    cell = screen.cell_at(0, 3)
    assert cell.fg == () and cell.bg == ()
    assert cell.style == TextStyle.NONE


def test_save_restore_and_alternate_screen() -> None:
    screen, parser = _parser(10, 3)
    parser.feed(b"A\x1b7\x1b[1;3HB\x1b8C")
    assert screen.display[0].rstrip() == "ACB"

    screen, parser = _parser(10, 3)
    parser.feed(b"main\x1b[?1049h\x1b[1;1Halt")
    assert screen.display[0].startswith("alt")
    assert screen.mode & TerminalMode.ALT_SCREEN
    parser.feed(b"\x1b[?1049l")
    assert screen.display[0].startswith("main")
    assert not screen.mode & TerminalMode.ALT_SCREEN
    assert screen.cursor_x == 4


def test_utf8_wide_combining_and_split_input() -> None:
    screen, parser = _parser(80, 24)
    parser.feed("早安a".encode())
    assert screen.display[0].startswith("早安a")
    assert screen.cursor_x == 5
    assert screen.cell_at(0, 0).char == "早"
    assert screen.cell_at(0, 1).char == ""

    screen, parser = _parser(80, 24)
    raw = "早".encode()
    parser.feed(raw[:1])
    parser.feed(raw[1:])
    assert screen.cell_at(0, 0).char == "早"

    screen, parser = _parser(80, 24)
    parser.feed(b"e\xcc\x81")
    assert screen.cell_at(0, 0).char == "e\u0301"
    assert screen.cursor_x == 1

    screen, parser = _parser(10, 2)
    parser.feed(b"a" * 9 + "早".encode())
    assert screen.cursor_y == 1
    assert screen.cell_at(1, 0).char == "早"


def test_split_sequence_osc_repeat_and_malformed_input() -> None:
    screen, parser = _parser()
    parser.feed(b"\x1b[38;5")
    parser.feed(b";200mX")
    assert screen.cell_at(0, 0).fg == (38, 5, 200)

    screen, parser = _parser()
    parser.feed(b"\x1b]0;title\x07Y")
    assert screen.cell_at(0, 0).char == "Y"

    screen, parser = _parser()
    parser.feed(b"ab\x1b[2b")
    assert screen.display[0].startswith("abbb")

    screen, parser = _parser()
    parser.feed(b"\x1b[")
    parser.feed(b"\x1b[1;bm\x1b\x12\x00\x1b]0;title")
    screen, parser = _parser()
    parser.feed(b"\xff")
    assert screen.display[0].startswith("\ufffd")
