#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""虚拟终端屏幕到宿主终端的 ANSI 渲染器测试."""

from __future__ import annotations

from pyremu.termio.ansi import (
    AnsiParser,
    ScreenRenderer,
    TerminalDisplay,
    TerminalScreen,
)


def _screen(columns: int = 10, lines: int = 3):
    screen = TerminalScreen(columns, lines)
    return screen, AnsiParser(screen)


def test_render_uses_main_screen_and_paints_all_rows() -> None:
    screen, parser = _screen()
    parser.feed(b"hi")
    renderer = ScreenRenderer(10, 3)
    entered = renderer.enter(screen.lines)
    assert b"\x1b[?1049h" not in entered
    assert b"\x1bD" in entered
    output = renderer.render(screen, is_forced=True)
    assert b"\x1b[1;1H" in output
    assert b"hi" in output
    assert b"\x1b[2;1H" in output
    assert b"\x1b[3;1H" in output
    assert b"\x1b[1;3H\x1b[?25h" in output
    left = renderer.leave()
    assert b"\x1b[?1049l" not in left
    assert b"\x1b[?25h" in left
    assert b"\x1b[?1l" in left


def test_render_switches_host_alt_screen_only_for_guest_alt() -> None:
    screen, parser = _screen()
    renderer = ScreenRenderer(10, 3)
    renderer.enter(screen.lines)
    renderer.render(screen, is_forced=True)
    parser.feed(b"\x1b[?1049h")
    output = renderer.render(screen)
    assert b"\x1b[?1049h" in output
    parser.feed(b"\x1b[?1049l")
    output = renderer.render(screen)
    assert b"\x1b[?1049l" in output
    assert b"\x1b[?1049l" not in renderer.leave()


def test_render_propagates_application_cursor_mode() -> None:
    screen, parser = _screen()
    renderer = ScreenRenderer(10, 3)
    renderer.enter(screen.lines)
    parser.feed(b"\x1b[?1h")
    assert b"\x1b[?1h" in renderer.render(screen)
    parser.feed(b"\x1b[?1l")
    assert b"\x1b[?1l" in renderer.render(screen)


def test_render_scrolls_host_main_screen_for_history() -> None:
    screen, parser = _screen(10, 2)
    renderer = ScreenRenderer(10, 4)
    renderer.enter(screen.lines)
    renderer.render(screen, is_forced=True)
    parser.feed(b"a\r\nb\r\nc")
    output = renderer.render(screen)
    assert b"\x1b[4;1H\x1bD" in output


def test_render_only_paints_dirty_rows_after_initial_draw() -> None:
    screen, parser = _screen()
    parser.feed(b"one")
    renderer = ScreenRenderer(10, 3)
    renderer.render(screen, is_forced=True)
    screen.dirty.clear()
    parser.feed(b"\x1b[2;1Htwo")
    output = renderer.render(screen)
    assert b"\x1b[1;1H" not in output
    assert b"\x1b[2;1H" in output
    assert b"two" in output
    assert b"\x1b[3;1H" not in output


def test_render_hides_cursor_when_screen_cursor_is_hidden() -> None:
    screen, parser = _screen()
    renderer = ScreenRenderer(10, 3)
    renderer.render(screen, is_forced=True)
    screen.dirty.clear()
    parser.feed(b"\x1b[?25l")
    output = renderer.render(screen)
    assert output == b"\x1b[?25l"


def test_render_applies_sgr_and_resets_attributes() -> None:
    screen, parser = _screen()
    parser.feed(b"\x1b[1;31;44mA\x1b[0mB")
    renderer = ScreenRenderer(10, 3)
    output = renderer.render(screen, is_forced=True)
    assert b"\x1b[0;1;31;44mA" in output
    assert b"\x1b[0mB" in output


def test_render_viewport_follows_cursor_for_small_host() -> None:
    screen, parser = _screen(10, 4)
    renderer = ScreenRenderer(4, 2)
    renderer.render(screen, is_forced=True)
    screen.dirty.clear()
    parser.feed(b"\x1b[4;9HZ")
    output = renderer.render(screen)
    assert b"\x1b[2J" in output
    assert b"Z" in output
    assert b"\x1b[2;4H\x1b[?25h" in output


def test_render_resize_clears_and_repaints_new_viewport() -> None:
    screen, parser = _screen()
    parser.feed(b"abc")
    renderer = ScreenRenderer(10, 3)
    renderer.render(screen, is_forced=True)
    screen.dirty.clear()
    renderer.resize(5, 2)
    output = renderer.render(screen)
    assert b"\x1b[2J" in output
    assert b"\x1b[1;1H" in output
    assert b"\x1b[2;1H" in output
    assert b"\x1b[3;1H" not in output


def test_terminal_display_lifecycle_and_resize() -> None:
    display = TerminalDisplay(20, 10)
    started = display.start()
    assert b"\x1b[?1049h" not in started
    assert b"\x1bD" in started
    output = display.feed(b"hello")
    assert b"hello" in output
    resized = display.resize(12, 8)
    assert b"\x1b[2J" in resized
    output = display.feed(b"\x1b[?1049h")
    assert b"\x1b[?1049h" in output
    output = display.feed(b"\x1b[?1049l")
    assert b"\x1b[?1049l" in output
    assert b"\x1b[?1049l" not in display.leave()
