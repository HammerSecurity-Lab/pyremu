#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""用 perf 采集程序运行期的调用栈, 生成火焰图与占用摘要.

记录模式在 pty 下启动命令, 待提示符出现后把 perf 附着到该进程并写入输入,
采样结束时分析 perf.data:

  python tools/perf_profile.py -o /tmp/run --wait-prompt rvdbg --send c \\
      -- .venv/bin/python -m pyremu.debugger <参数...>

分析模式只处理已有的 perf.data:

  python tools/perf_profile.py -o /tmp/run --perf-data /tmp/run/perf.data

产物位于输出目录: perf.data, perf-record.log, console.log, stacks.folded,
flamegraph.svg 与 summary.txt. 火焰图以合并后的调用栈绘制, 线程占用见
summary.txt.

依赖与配置:

- perf 未安装时按发行版安装: Debian/Ubuntu 用 ``apt install linux-perf``,
  Fedora 用 ``dnf install perf``, Arch 用 ``pacman -S perf``,
  openSUSE 用 ``zypper install perf``;
- 采集用户进程要求 ``/proc/sys/kernel/perf_event_paranoid`` 不大于 2, 需要
  内核符号时取 1. 临时修改用 ``sysctl -w kernel.perf_event_paranoid=1``,
  长期生效写入 ``/etc/sysctl.d/99-perf.conf``;
- 没有 root 时可由管理员执行 ``setcap cap_perfmon+ep <perf 路径>``;
- 附着失败且提示 ptrace 受限时, 检查 ``kernel.yama.ptrace_scope``; 本工具
  附着的是自身创建的子进程, 取值为 1 即可.
"""

import argparse
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import time
from xml.sax.saxutils import escape
import zlib

PARANOID_PATH = "/proc/sys/kernel/perf_event_paranoid"
PTRACE_SCOPE_PATH = "/proc/sys/kernel/yama/ptrace_scope"
PROMPT_TIMEOUT_SEC = 60.0
PERF_START_DELAY_SEC = 0.5
SVG_WIDTH = 1600
FRAME_HEIGHT = 18
FRAME_GAP = 1
TEXT_MIN_WIDTH = 36
SUMMARY_TOP = 15

SAMPLE_HEAD = re.compile(
    r"^\s*(?P<comm>\S.*?) (?P<pid>\d+)(?:/(?P<tid>\d+))? "
    r"(?P<ts>[\d.]+):\s+(?P<period>\d+) (?P<event>[^:]+):\s*$"
)
FRAME_LINE = re.compile(r"^\s+[0-9a-f]+ (?P<rest>.*)$")
FRAME_TAIL = re.compile(
    r"^(?P<sym>.*?)(?:\+0x[0-9a-f]+)? \((?P<dso>[^)]*)\)\s*$"
)
OFFSET = re.compile(r"\+0x[0-9a-f]+$")


@dataclass
class Sample:
    """一次采样: 线程标识与由叶到根的调用栈."""

    comm: str
    pid: int
    tid: int
    frames: list[tuple[str, str]] = field(default_factory=list)


def dso_name(dso: str) -> str:
    """共享对象的短名; 去掉目录后保留文件名."""
    return Path(dso).name if dso else "?"


def frame_symbol(rest: str) -> tuple[str, str]:
    """从 perf script 的帧文本取出 (符号, 共享对象)."""
    m = FRAME_TAIL.match(rest)
    if m is None:
        return rest.strip(), "?"
    sym = OFFSET.sub("", m.group("sym").strip())
    if sym.startswith("0x") or not sym:
        sym = "[未知]"
    return sym, dso_name(m.group("dso"))


def iter_samples(stream) -> Iterator[Sample]:
    """流式解析 perf script 的标准输出; 每出现一个栈头结束一次采样."""
    cur: Sample | None = None
    for line in stream:
        m = SAMPLE_HEAD.match(line)
        if m is not None:
            if cur is not None:
                yield cur
            cur = Sample(
                comm=m.group("comm"),
                pid=int(m.group("pid")),
                tid=int(m.group("tid") or m.group("pid")),
            )
            continue
        if cur is None or not line.startswith("\t"):
            continue
        fm = FRAME_LINE.match(line)
        if fm is not None:
            cur.frames.append(frame_symbol(fm.group("rest")))
    if cur is not None:
        yield cur


@dataclass
class Summary:
    """一次采集的聚合结果."""

    total: int = 0
    folded: Counter = field(default_factory=Counter)
    per_tid: Counter = field(default_factory=Counter)
    tid_leaf: dict[int, Counter] = field(default_factory=dict)
    leaf_symbol: Counter = field(default_factory=Counter)
    leaf_dso: Counter = field(default_factory=Counter)


def summarize(samples: Iterable[Sample]) -> Summary:
    """把采样合并为折叠栈、线程占用与叶节点分布."""
    out = Summary()
    for s in samples:
        out.total += 1
        if not s.frames:
            out.folded["[无调用栈]"] += 1
            out.leaf_symbol["[无调用栈]"] += 1
            continue
        syms = [sym for sym, _dso in reversed(s.frames)]
        # 新建线程的栈底带有父线程的 clone3 帧, 有时还缺线程入口; 截到
        # start_thread, 使这类栈以线程入口为根, 不并入父线程的调用链.
        if "__GI___clone3" in syms and "start_thread" in syms:
            syms = syms[syms.index("start_thread") :]
        out.folded[";".join(syms)] += 1
        leaf, dso = s.frames[0]
        out.leaf_symbol[leaf] += 1
        out.leaf_dso[dso] += 1
        out.per_tid[s.tid] += 1
        out.tid_leaf.setdefault(s.tid, Counter())[leaf] += 1
    return out


def write_folded(path: Path, folded: Counter) -> None:
    """按计数降序写出折叠栈, 供其他火焰图工具读取."""
    rows = sorted(folded.items(), key=lambda kv: (-kv[1], kv[0]))
    path.write_text(
        "".join(f"{stack} {count}\n" for stack, count in rows),
        encoding="utf-8",
    )


def _frame_color(name: str) -> str:
    hue = zlib.crc32(name.encode("utf-8")) % 360
    return f"hsl({hue},60%,72%)"


def _layout(node: dict, x0: float, y: int, scale: float, out: list) -> None:
    """按计数降序摆放子节点, 递归写入矩形描述."""
    items = sorted(
        node["children"].values(), key=lambda n: (-n["count"], n["name"])
    )
    x = x0
    for child in items:
        width = child["count"] * scale
        out.append((child["name"], child["count"], x, y, width))
        _layout(child, x, y + FRAME_HEIGHT, scale, out)
        x += width


def render_svg(path: Path, folded: Counter, title: str) -> None:
    """把折叠栈绘制为可交互的火焰图; 宽度按样本数分配."""
    root = {"name": "", "count": 0, "children": {}}
    for stack, count in folded.items():
        root["count"] += count
        node = root
        for name in stack.split(";"):
            child = node["children"].get(name)
            if child is None:
                child = {"name": name, "count": 0, "children": {}}
                node["children"][name] = child
            child["count"] += count
            node = child
    boxes: list[tuple[str, int, float, int, float]] = []
    total = max(root["count"], 1)
    _layout(root, 0.0, 24, SVG_WIDTH / total, boxes)
    depth = 1 + max((y // FRAME_HEIGHT for _, _, _, y, _ in boxes), default=0)
    height = 24 + depth * FRAME_HEIGHT + 8
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{SVG_WIDTH}"'
        f' height="{height}" font-family="monospace" font-size="11">',
        f'<rect width="{SVG_WIDTH}" height="{height}" fill="#fbfbfb"/>',
        f'<text x="8" y="16" font-size="13" fill="#222">{escape(title)}'
        f" — {total} 个样本</text>",
    ]
    for name, count, x, y, width in boxes:
        if width < 0.5:
            continue
        pct = count / total * 100
        tip = f"{name} · {count} 个样本 ({pct:.2f}%)"
        rect_w = max(width - FRAME_GAP, 0.5)
        parts.append(
            f"<g><title>{escape(tip)}</title>"
            f'<rect x="{x:.1f}" y="{y}" width="{rect_w:.1f}"'
            f' height="{FRAME_HEIGHT - FRAME_GAP}" fill="{_frame_color(name)}"'
            f' stroke="#888" stroke-width="0.2"/>'
        )
        if width >= TEXT_MIN_WIDTH:
            label = escape(name[: int(width / 7)])
            parts.append(
                f'<text x="{x + 3:.1f}" y="{y + 12}" fill="#111">{label}</text>'
            )
        parts.append("</g>")
    parts.append("</svg>")
    path.write_text("\n".join(parts), encoding="utf-8")


def write_summary(path: Path, summary: Summary) -> str:
    """写出并返回摘要文本: 共享对象、叶符号与线程占用."""
    total = max(summary.total, 1)
    lines = [f"样本总数: {summary.total}", "", "共享对象 (按叶节点):"]
    for dso, n in summary.leaf_dso.most_common(10):
        lines.append(f"  {n / total * 100:6.2f}%  {n:6d}  {dso}")
    lines += ["", "叶符号 (自身占用):"]
    for sym, n in summary.leaf_symbol.most_common(SUMMARY_TOP):
        lines.append(f"  {n / total * 100:6.2f}%  {n:6d}  {sym}")
    lines += ["", f"线程占用 (共 {len(summary.per_tid)} 个线程):"]
    for tid, n in summary.per_tid.most_common(SUMMARY_TOP):
        leaves = " / ".join(
            f"{sym} {cnt}" for sym, cnt in summary.tid_leaf[tid].most_common(2)
        )
        lines.append(f"  {n / total * 100:6.2f}%  {n:6d}  tid={tid}  {leaves}")
    text = "\n".join(lines) + "\n"
    path.write_text(text, encoding="utf-8")
    return text


def analyze(data: Path, out_dir: Path, title: str) -> int:
    """解析 perf.data 并生成折叠栈、火焰图与摘要."""
    if not data.is_file():
        print(f"找不到 perf.data: {data}", file=sys.stderr)
        return 1
    perf = shutil.which("perf")
    if perf is None:
        print(PERF_PACKAGES, file=sys.stderr)
        return 1
    proc = subprocess.Popen(
        [perf, "script", "-i", str(data)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    with proc:
        if proc.stdout is None:
            print("无法读取 perf script 的输出", file=sys.stderr)
            return 1
        summary = summarize(iter_samples(proc.stdout))
    if summary.total == 0:
        print("perf.data 中没有样本", file=sys.stderr)
        return 1
    write_folded(out_dir / "stacks.folded", summary.folded)
    render_svg(out_dir / "flamegraph.svg", summary.folded, title)
    text = write_summary(out_dir / "summary.txt", summary)
    print(text, end="")
    return 0


def _drain(master: int, buf: bytearray) -> None:
    while True:
        ready, _, _ = select.select([master], [], [], 0)
        if not ready:
            return
        try:
            data = os.read(master, 65536)
        except OSError:
            return
        if not data:
            return
        buf.extend(data)


PERF_PACKAGES = """\
未找到 perf, 按发行版安装:
  Debian/Ubuntu: sudo apt install linux-perf
  Fedora:        sudo dnf install perf
  Arch:          sudo pacman -S perf
  openSUSE:      sudo zypper install perf
也可以从内核源码树的 tools/perf 编译: make -C tools/perf"""

PERF_ATTACH_HINT = """\
perf record 失败. 检查以下两项:
  /proc/sys/kernel/perf_event_paranoid: 需要不大于 2, 要内核符号时取 1,
    临时修改 sudo sysctl -w kernel.perf_event_paranoid=1
  /proc/sys/kernel/yama/ptrace_scope: 需要不大于 1,
    临时修改 sudo sysctl -w kernel.yama.ptrace_scope=1"""


def check_perf() -> str | None:
    """返回 perf 路径; 未安装或权限不足时返回 None 并报出配置建议."""
    perf = shutil.which("perf")
    if perf is None:
        print(PERF_PACKAGES, file=sys.stderr)
        return None
    try:
        paranoid = int(Path(PARANOID_PATH).read_text().strip())
    except OSError, ValueError:
        paranoid = 0
    if paranoid > 2:
        print(
            f"{PARANOID_PATH} 取值为 {paranoid}, 不允许采集用户进程. 执行:"
            "\n  sudo sysctl -w kernel.perf_event_paranoid=1"
            "\n长期生效时写入 /etc/sysctl.d/99-perf.conf:"
            "\n  kernel.perf_event_paranoid=1"
            f"\n没有 root 时由管理员执行: sudo setcap cap_perfmon+ep {perf}",
            file=sys.stderr,
        )
        return None
    if paranoid == 2:
        print(
            f"{PARANOID_PATH} 取值为 2, 只能采集用户态; 需要内核符号时改为 1",
            file=sys.stderr,
        )
    try:
        scope = int(Path(PTRACE_SCOPE_PATH).read_text().strip())
    except OSError, ValueError:
        scope = 0
    if scope > 1:
        print(
            f"{PTRACE_SCOPE_PATH} 取值为 {scope}, 可能无法附着; 执行:"
            "\n  sudo sysctl -w kernel.yama.ptrace_scope=1",
            file=sys.stderr,
        )
    return perf


def record(args: argparse.Namespace, out_dir: Path) -> int:
    """在 pty 下启动命令, 附着 perf 采样, 结束后转入分析."""
    perf = check_perf()
    if perf is None:
        return 1
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        args.command,
        stdin=slave,
        stdout=slave,
        stderr=slave,
        start_new_session=True,
        close_fds=True,
    )
    os.close(slave)
    data = out_dir / "perf.data"
    buf = bytearray()
    recorder = None
    try:
        if args.wait_prompt:
            end = time.monotonic() + PROMPT_TIMEOUT_SEC
            while args.wait_prompt.encode() not in buf:
                if time.monotonic() > end:
                    print("等待提示符超时", file=sys.stderr)
                    return 1
                _drain(master, buf)
                time.sleep(0.05)
        log_path = out_dir / "perf-record.log"
        with log_path.open("wb") as log:
            recorder = subprocess.Popen(
                [
                    perf,
                    "record",
                    "-o",
                    str(data),
                    "-e",
                    args.event,
                    "-F",
                    str(args.rate),
                    "-g",
                    "--call-graph",
                    args.call_graph,
                    "-p",
                    str(proc.pid),
                    "--",
                    "sleep",
                    str(args.duration),
                ],
                stderr=log,
            )
            time.sleep(PERF_START_DELAY_SEC)
            if args.send:
                os.write(master, args.send.encode())
            recorder.wait()
        if recorder.returncode != 0:
            print(PERF_ATTACH_HINT, file=sys.stderr)
            print(
                log_path.read_text(encoding="utf-8", errors="replace"),
                file=sys.stderr,
            )
            return 1
    finally:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            proc.wait()
        if recorder is not None and recorder.poll() is None:
            recorder.kill()
            recorder.wait()
        _drain(master, buf)
        os.close(master)
        (out_dir / "console.log").write_bytes(bytes(buf))
    return analyze(data, out_dir, args.title)


def build_parser() -> argparse.ArgumentParser:
    """命令行参数."""
    p = argparse.ArgumentParser(
        description="perf 采样、火焰图与占用摘要",
        epilog=(
            "依赖: perf 未安装时按发行版安装 (Debian/Ubuntu: "
            "apt install linux-perf; Fedora: dnf install perf; "
            "Arch: pacman -S perf; openSUSE: zypper install perf). "
            "采集用户进程要求 kernel.perf_event_paranoid 不大于 2, "
            "需要内核符号时取 1; 需要 root 执行 sysctl -w "
            "kernel.perf_event_paranoid=1, 或由管理员对 perf 执行 "
            "setcap cap_perfmon+ep. 附着失败时检查 "
            "kernel.yama.ptrace_scope 不大于 1."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-o", "--output", required=True, help="输出目录")
    p.add_argument("--perf-data", help="只分析已有 perf.data")
    p.add_argument("--duration", type=int, default=30, help="采样秒数")
    p.add_argument("--rate", type=int, default=199, help="每秒采样次数")
    p.add_argument("--event", default="cpu-clock", help="perf 事件")
    p.add_argument(
        "--call-graph", default="dwarf,16384", help="perf 调用栈采集方式"
    )
    p.add_argument("--wait-prompt", help="启动后等待的提示符")
    p.add_argument("--send", default="", help="附着 perf 后写入 pty 的文本")
    p.add_argument("--title", default="pyremu", help="火焰图标题")
    p.add_argument("command", nargs=argparse.REMAINDER)
    return p


def main(argv: list[str] | None = None) -> int:
    """入口: 记录或分析."""
    args = build_parser().parse_args(argv)
    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    if args.perf_data:
        return analyze(Path(args.perf_data), out_dir, args.title)
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("缺少要运行的程序", file=sys.stderr)
        return 1
    args.command = command
    return record(args, out_dir)


if __name__ == "__main__":
    sys.exit(main())
