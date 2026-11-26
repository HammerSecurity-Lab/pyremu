#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools.perf_profile 的调用栈解析与火焰图绘制."""

import xml.etree.ElementTree as ET

from tools import perf_profile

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
