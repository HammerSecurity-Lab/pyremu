# SPDX-LICENSE-IDENTIFIER: MIT
"""CLI 测试共用的夹具."""

from __future__ import annotations

from loguru import logger
import pytest

from pyremu.debug import Debugger
from pyremu.utils import dev_tree


@pytest.fixture
def chip_dtb_calls(monkeypatch) -> list[dev_tree.DeliveredTree]:
    """把 chip_dt_to_dtb 换成记录交付内容的替身."""
    calls: list[dev_tree.DeliveredTree] = []

    def fake_chip_dt_to_dtb(chip, delivered=None, report=None):
        calls.append(delivered)
        return b"CHIP"

    monkeypatch.setattr(dev_tree, "chip_dt_to_dtb", fake_chip_dt_to_dtb)
    return calls


@pytest.fixture
def repl_capture(monkeypatch):
    """把 Debugger.repl 换成记录实例的替身, 使入口用例不进入交互循环."""
    captured: dict = {}

    def fake_repl(self) -> None:
        captured["dbg"] = self

    monkeypatch.setattr(Debugger, "repl", fake_repl)
    return captured


@pytest.fixture(autouse=True)
def _restore_logger():
    """用例结束后清除本文件配置的 loguru 处理器, 避免影响其它用例."""
    yield
    logger.remove()
