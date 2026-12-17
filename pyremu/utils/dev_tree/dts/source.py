# SPDX-LICENSE-IDENTIFIER: MIT
"""DTS 源文本规范化与解析入口."""

from __future__ import annotations

from pathlib import Path

from pyremu.utils.dev_tree.dts.syntax import DT

_DTS_HEADER = "/dts-v1/;"


def _trivia_end(text: str, start: int) -> int:
    """返回从 start 起跳过空白与注释后的位置."""
    pos = start
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
        elif text.startswith("/*", pos):
            end = text.find("*/", pos + 2)
            if end < 0:
                return len(text)
            pos = end + 2
        elif text.startswith("//", pos):
            end = text.find("\n", pos + 2)
            if end < 0:
                return len(text)
            pos = end + 1
        else:
            return pos
    return pos


def _root_start(text: str) -> int:
    """返回文件头之后根节点的位置; 文本没有文件头时返回 -1."""
    pos = _trivia_end(text, 0)
    if not text.startswith(_DTS_HEADER, pos):
        return -1
    return _trivia_end(text, pos + len(_DTS_HEADER))


def _normalize_source(text: str) -> str:
    """补齐 DTS 源文本的文件头与根节点名称.

    要求源文本必须以 /dts-v1/; 开头, 且根节点写作 `/ { ... };`.
    由 DTB 导出的文本两者都没有: 文件头缺失, 根节点是裸的 `{`.
    """
    root = _root_start(text)
    if root < 0:
        return _normalize_source(_DTS_HEADER + "\n" + text)
    if text.startswith("{", root):
        return text[:root] + "/ " + text[root:]
    return text


def parse_dts_file(path: str | Path) -> DT:
    """读取并解析 DTS 源文件."""
    text = Path(path).read_text(encoding="utf-8")
    return DT.from_text(_normalize_source(text), filename=str(path))


def parse_dts_text(text: str) -> DT:
    """解析 DTS 源文本."""
    return DT.from_text(_normalize_source(text))
