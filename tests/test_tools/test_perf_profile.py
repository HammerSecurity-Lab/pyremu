#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools.run.perf_profile 的调用栈解析、火焰图与测量汇总."""

from collections import Counter
import xml.etree.ElementTree as ET

from tools.run import perf_profile

SCRIPT = """\
python 100/101 1.0: 10 cpu-clock:
\t7f00 hart_worker+0x1 (libdecode.so)
\t7f10 start_thread+0x29 (libc.so.6)
\t7f20 __GI___clone3+0x27 (libc.so.6)

python 100/100 1.1: 10 cpu-clock:
\t7f30 run_parallel+0x5 (libdecode.so)
\t7f40 _start+0x1 (python3.15t)
"""

NS = "{http://www.w3.org/2000/svg}"


def _samples(text: str) -> list[perf_profile.Sample]:
    return list(perf_profile.iter_samples(text.splitlines(keepends=True)))


def test_child_thread_stack_starts_at_thread_entry() -> None:
    """子线程栈底附加的 clone3 帧被移除, 根为 start_thread."""
    summary = perf_profile.summarize(_samples(SCRIPT))
    roots = {stack.split(";")[0] for stack in summary.folded}
    assert roots == {"start_thread", "_start"}
    assert summary.total == 2
    assert summary.per_tid[101] == 1
    assert summary.leaf_symbol["hart_worker"] == 1


def test_frame_symbol_strips_offset_and_path() -> None:
    """帧文本去掉地址偏移与目录, 只保留符号与文件名."""
    assert perf_profile.frame_symbol("foo+0x1a (/tmp/libx.so)") == (
        "foo",
        "libx.so",
    )


def test_render_svg_writes_frames_and_title(tmp_path) -> None:
    """火焰图包含每个节点的矩形与样本数标题."""
    summary = perf_profile.summarize(_samples(SCRIPT))
    out = tmp_path / "fg.svg"
    perf_profile.render_svg(out, summary.folded, "标题")
    root = ET.parse(out).getroot()
    titles = [t.text or "" for t in root.iter(NS + "title")]
    assert any("hart_worker" in t for t in titles)
    assert len(list(root.iter(NS + "rect"))) >= 3
    assert any("2 个样本" in (t.text or "") for t in root.iter(NS + "text"))


class _FakeEmulator:
    """只提供测量所需的指令计数."""

    def __init__(self) -> None:
        self.total_instructions = 0


def test_measure_reports_guest_throughput_without_sampling(tmp_path) -> None:
    """不采样时仍给出时长、进程 CPU 与指令吞吐, 并写出 summary.txt."""
    emu = _FakeEmulator()
    config = perf_profile.ProfileConfig(
        out_dir=tmp_path, sample=False, label="启动"
    )
    with perf_profile.measure(emu, config) as m:
        emu.total_instructions = 2_000_000
    text = m.report()
    assert "测量: 启动" in text
    assert "指令 2,000,000 条" in text
    assert "条/秒" in text
    assert (tmp_path / "summary.txt").read_text(encoding="utf-8") == text


def test_report_inside_block_returns_current_throughput() -> None:
    """在 with 块内调用 report() 即给出截至当时的统计."""
    emu = _FakeEmulator()
    with perf_profile.measure(
        emu, perf_profile.ProfileConfig(sample=False, out_dir=None)
    ) as m:
        emu.total_instructions = 1_000_000
        assert "指令 1,000,000 条" in m.report()
    assert "指令 1,000,000 条" in m.report()


def test_measure_without_emulator_omits_throughput() -> None:
    """没有 Emulator 时只统计宿主进程."""
    with perf_profile.measure(
        None, perf_profile.ProfileConfig(sample=False, out_dir=None)
    ) as m:
        pass
    text = m.report()
    assert "时长" in text
    assert "受调试程序" not in text


def test_format_report_lists_threads_and_symbols() -> None:
    """汇总按测量区间换算占用百分比与每秒指令数."""
    summary = perf_profile.Summary()
    summary.total = 2
    summary.tid_leaf[7] = Counter({"execute_batch": 1})
    summary.leaf_dso["libdecode.so"] = 2
    summary.leaf_symbol["execute_batch"] = 2
    m = perf_profile.Measurement(
        label="",
        wall=2.0,
        user=1.0,
        sys_cpu=1.0,
        instrs=4_000_000,
        threads=[perf_profile.ThreadUsage(tid=7, name="python", cpu=2.0)],
        summary=summary,
        top=5,
    )
    text = perf_profile.format_report(m)
    assert "100.0% 的 hart 占用" in text
    assert "2,000,000 条/秒" in text
    assert "tid=7" in text
    assert "execute_batch" in text
