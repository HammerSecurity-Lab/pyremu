#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""Broker 事件日志导出 xlsx 的工具用例."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

from openpyxl import load_workbook

from tools.parse import parse_proto_log

HEADER = {
    "type": "header",
    "v": 1,
    "run_id": "run-test",
    "capture": "meta",
    "endpoints": {"tx": {"name": "tx"}, "rx": {"name": "rx"}},
}
FRAMES = [
    {
        "type": "frame",
        "seq": 1,
        "direction": "tx->rx",
        "frame": 1,
        "action": "pass",
        "input": {"hci": {"packet_type": 2}, "length": 6, "status": "ok"},
        "output": {"hci": {"packet_type": 2}, "length": 6, "status": "ok"},
        "received_ms": 10,
        "released_ms": 11,
    },
    {
        "type": "frame",
        "seq": 2,
        "direction": "tx->rx",
        "frame": 2,
        "action": "drop",
        "input": {"hci": {"packet_type": 2}, "length": 517, "status": "ok"},
        "output": None,
        "received_ms": 20,
        "released_ms": 20,
    },
]
FOOTER = {
    "type": "footer",
    "actions": {"drop": 1, "pass": 1},
    "records": 2,
    "stop_reason": "done",
}


def _write_log(path: Path) -> None:
    with gzip.open(path, "wt", encoding="utf-8") as stream:
        for record in (HEADER, *FRAMES, FOOTER):
            stream.write(json.dumps(record) + "\n")
    with path.open("ab") as stream:
        stream.write(b"trailing-garbage")


def test_log_records_are_loaded_with_trailing_garbage(tmp_path: Path) -> None:
    """尾部带非 gzip 字节的日志仍能读出帧记录."""
    path = tmp_path / "broker.jsonl.gz"
    _write_log(path)
    header, frames, footer = parse_proto_log.load_records(path)
    assert header["run_id"] == "run-test"
    assert [frame.action for frame in frames] == ["pass", "drop"]
    assert footer["records"] == 2


def test_xlsx_contains_frames_actions_and_faults(tmp_path: Path) -> None:
    """工作簿包含摘要、帧表、动作统计与故障帧四个工作表."""
    path = tmp_path / "broker.jsonl.gz"
    _write_log(path)
    header, frames, footer = parse_proto_log.load_records(path)
    output = tmp_path / "broker.xlsx"
    parse_proto_log.write_xlsx(header, frames, footer, output)

    workbook = load_workbook(output)
    assert workbook.sheetnames == ["摘要", "帧表", "动作统计", "故障帧"]
    frame_sheet = workbook["帧表"]
    assert frame_sheet.cell(row=1, column=4).value == "action"
    assert frame_sheet.cell(row=2, column=4).value == "pass"
    assert frame_sheet.cell(row=3, column=4).value == "drop"
    fault_sheet = workbook["故障帧"]
    assert fault_sheet.cell(row=2, column=4).value == "drop"
    action_sheet = workbook["动作统计"]
    rows = list(action_sheet.iter_rows(min_row=2, values_only=True))
    assert ("tx->rx", "drop", 1) in rows


def test_main_writes_default_output(tmp_path: Path) -> None:
    """命令行入口默认在日志同目录生成同名 xlsx."""
    path = tmp_path / "broker.jsonl.gz"
    _write_log(path)
    assert parse_proto_log.main([str(path)]) == 0
    assert (tmp_path / "broker.xlsx").is_file()
