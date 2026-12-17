#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""测试 pyremu.utils.tick 的本地时间格式化."""

import re

from pyremu.utils import tick


class TestMonotonicMs:
    def test_returns_whole_milliseconds(self, monkeypatch):
        monkeypatch.setattr(tick.time, "monotonic_ns", lambda: 1_234_567_890)
        assert tick.monotonic_ms() == 1234


class TestFmtNowMs:
    def test_format_matches_layout(self):
        """取值为 YYYY/MM/DD/HH:MM:SS.mmm."""
        assert re.fullmatch(
            r"\d{4}/\d{2}/\d{2}/\d{2}:\d{2}:\d{2}\.\d{3}", tick.fmt_curr_ms()
        )

    def test_millisecond_field_is_three_digits(self, monkeypatch):
        """微秒不足一毫秒的整数倍时, 毫秒字段补前导零."""

        class FakeDatetime:
            microsecond = 7000

            def __format__(self, spec: str) -> str:
                return "2026/10/15-00:00:00"

        class FakeDatetimeModule:
            @staticmethod
            def now() -> FakeDatetime:
                return FakeDatetime()

        monkeypatch.setattr(tick, "datetime", FakeDatetimeModule)
        assert tick.fmt_curr_ms() == "2026/10/15-00:00:00.007"
