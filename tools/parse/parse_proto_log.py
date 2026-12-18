#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 Broker 事件日志导出为人类可读的 xlsx.

输入为 output/test-proto/broker.jsonl.gz. 输出工作簿包含:

  - 摘要: 运行标识、端点、动作计数、结束原因与相邻 summary.json 的关键字段;
  - 帧表: 每帧的方向、序号、动作、长度、解析字段、补丁与重放来源;
  - 动作统计: 按方向与动作汇总;
  - 故障帧: 只保留 drop、corrupt、delay、duplicate 等注入动作.

日志被截断或尾部带有非 gzip 字节时仍尽量解析已有记录.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import zlib

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter

from pyremu.proto_diff.event_log import FrameRecord


def _read_text(path: Path) -> str:
    """解压 gzip 日志; 尾部垃圾或截断的压缩流不阻止读取已有内容."""
    data = path.read_bytes()
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    raw = decompressor.decompress(data)
    return raw.decode("utf-8", errors="replace")


def load_records(path: Path) -> tuple[dict, list[FrameRecord], dict]:
    """读取头记录、帧记录与尾记录; 尾部缺失时按帧记录补出统计."""
    header: dict = {}
    footer: dict = {}
    frames: list[FrameRecord] = []
    for number, line in enumerate(_read_text(path).splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"第 {number} 行不是 JSON: {exc}") from exc
        kind = record.get("type")
        if kind == "header":
            header = record
        elif kind == "footer":
            footer = record
        elif kind == "frame":
            frames.append(FrameRecord.from_json(record))
    if not footer:
        counts: dict[str, int] = {}
        for frame in frames:
            counts[frame.action] = counts.get(frame.action, 0) + 1
        footer = {
            "actions": dict(sorted(counts.items())),
            "records": len(frames),
            "stop_reason": "truncated",
        }
    return header, frames, footer


def _flatten(prefix: str, value: object, out: dict) -> None:
    """把嵌套字典展开为列名, 列表与标量保留为 JSON 文本."""
    if isinstance(value, dict):
        for key, item in value.items():
            _flatten(f"{prefix}.{key}" if prefix else key, item, out)
        return
    if isinstance(value, (list, tuple)):
        out[prefix] = json.dumps(value, ensure_ascii=False)
        return
    out[prefix] = value


def _frame_row(frame: FrameRecord) -> dict:
    row: dict = {
        "seq": frame.seq,
        "direction": frame.direction,
        "frame": frame.frame,
        "action": frame.action,
        "delay_ms": frame.delay_ms,
        "replay": (
            json.dumps(
                {
                    "direction": frame.replay.direction,
                    "frame": frame.replay.frame,
                },
                ensure_ascii=False,
            )
            if frame.replay is not None
            else ""
        ),
        "patches": json.dumps(
            [patch.to_json() for patch in frame.patches],
            ensure_ascii=False,
        )
        if frame.patches
        else "",
        "received_ms": frame.received_ms,
        "released_ms": frame.released_ms,
    }
    if frame.input is not None:
        _flatten("in", frame.input, row)
    if frame.output is not None:
        _flatten("out", frame.output, row)
    return row


def _ordered_columns(rows: list[dict]) -> list[str]:
    columns: list[str] = []
    for row in rows:
        for key in row:
            if key not in columns:
                columns.append(key)
    return columns


def _style_sheet(sheet, columns: list[str]) -> None:
    header_fill = PatternFill("solid", fgColor="D9E1F2")
    for cell in sheet[1]:
        cell.font = Font(bold=True)
        cell.fill = header_fill
    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = sheet.dimensions
    for index, name in enumerate(columns, start=1):
        width = max(12, min(40, len(str(name)) + 4))
        sheet.column_dimensions[get_column_letter(index)].width = width


def _write_table(sheet, rows: list[dict], columns: list[str]) -> None:
    sheet.append(columns)
    for row in rows:
        sheet.append([row.get(column, "") for column in columns])
    _style_sheet(sheet, columns)


def _summary_rows(
    header: dict,
    frames: list[FrameRecord],
    footer: dict,
    summary: dict | None,
) -> list[tuple[str, object]]:
    rows: list[tuple[str, object]] = []
    header_keys = (
        "run_id",
        "variant",
        "profile",
        "capture",
        "clock",
        "policy_seed",
    )
    rows.extend((key, header[key]) for key in header_keys if key in header)
    for role, data in sorted(header.get("endpoints", {}).items()):
        rows.append((f"endpoint.{role}", json.dumps(data, ensure_ascii=False)))
    rows.append(("frames", len(frames)))
    for action, count in sorted(footer.get("actions", {}).items()):
        rows.append((f"action.{action}", count))
    rows.extend(
        (key, footer[key])
        for key in ("records", "stop_reason")
        if key in footer
    )
    unfired = footer.get("unfired", ())
    if unfired:
        rows.append(("unfired", json.dumps(unfired, ensure_ascii=False)))
    if summary is not None:
        summary_keys = (
            "bytes",
            "frame",
            "duration_ms",
            "timed_out",
            "timeout_layer",
            "is_success",
            "broker_summary",
        )
        rows.extend(
            (f"summary.{key}", summary[key])
            for key in summary_keys
            if key in summary
        )
        if "broker_metrics" in summary:
            rows.append(
                (
                    "summary.broker_metrics",
                    json.dumps(summary["broker_metrics"], ensure_ascii=False),
                )
            )
    return rows


def write_xlsx(
    header: dict,
    frames: list[FrameRecord],
    footer: dict,
    output: Path,
    summary: dict | None = None,
) -> None:
    workbook = Workbook()
    summary_sheet = workbook.active
    summary_sheet.title = "摘要"
    summary_sheet.append(["项目", "取值"])
    for key, value in _summary_rows(header, frames, footer, summary):
        summary_sheet.append([key, value])
    summary_sheet.column_dimensions["A"].width = 28
    summary_sheet.column_dimensions["B"].width = 80

    rows = [_frame_row(frame) for frame in frames]
    columns = _ordered_columns(rows)
    frame_sheet = workbook.create_sheet("帧表")
    _write_table(frame_sheet, rows, columns)

    counts: dict[tuple[str, str], int] = {}
    for frame in frames:
        key = (frame.direction, frame.action)
        counts[key] = counts.get(key, 0) + 1
    action_rows = [
        {"direction": direction, "action": action, "count": count}
        for (direction, action), count in sorted(counts.items())
    ]
    action_sheet = workbook.create_sheet("动作统计")
    _write_table(action_sheet, action_rows, ["direction", "action", "count"])

    fault_rows = [row for row in rows if row["action"] != "pass"]
    fault_sheet = workbook.create_sheet("故障帧")
    _write_table(fault_sheet, fault_rows, columns)

    output.parent.mkdir(parents=True, exist_ok=True)
    workbook.save(output)


def _default_output(log_path: Path) -> Path:
    name = log_path.name
    if name.endswith(".jsonl.gz"):
        name = name[: -len(".jsonl.gz")] + ".xlsx"
    else:
        name = log_path.stem + ".xlsx"
    return log_path.with_name(name)


def _load_summary(log_path: Path) -> dict | None:
    path = log_path.parent / "summary.json"
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError, json.JSONDecodeError:
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="把 Broker 事件日志导出为 xlsx"
    )
    parser.add_argument("log", type=Path)
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(argv)
    if not args.log.is_file():
        print(f"日志不存在: {args.log}", file=sys.stderr)
        return 2
    try:
        header, frames, footer = load_records(args.log)
    except (OSError, ValueError) as exc:
        print(f"读取日志失败: {exc}", file=sys.stderr)
        return 1
    output = args.output or _default_output(args.log)
    write_xlsx(header, frames, footer, output, _load_summary(args.log))
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
