#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""测量一次受调试程序运行的宿主开销与指令吞吐.

在驱动脚本中把要测量的运行包在 ``measure`` 内:

    from pyremu.configs_aux import examed_elf_dir
    from pyremu.emulator import Emulator
    from pyremu.platform import PlatformConfig
    from pyremu.utils.parse_bin import parse_firmware
    from tools.perf_profile import ProfileConfig, measure

    emu = Emulator(PlatformConfig.basic_machine())
    emu.load_firmware(parse_firmware(str(examed_elf_dir("kernel.elf"))))
    with measure(emu, ProfileConfig(out_dir="build/perf")) as m:
        emu.run(timeout=5)
        print(m.report())

``measure`` 不启动受调试程序; emu 须已装配平台并载入固件. 空平台没有可执行
映像, ``run`` 会停在入口地址直到超时. 完整启动 Linux 到 zsh 并测量的例子见
``ex./demo_profile.py``; 上面的片段先执行 ``make test-build`` 生成测试固件.

``report()`` 在 ``with`` 块内调用时给出截至当时的统计; 块退出时停止采样,
生成含调用栈分布的最终汇总并写出 ``summary.txt``.

进入时记录起始值; 退出时读取 ``emu.total_instructions`` 与
``/proc/self/task``, 可选地把 perf 附着到当前进程, 按调用栈统计宿主热点.
统计代码只在本文件内, 模拟器侧不需要任何改动.

产物写入 ``out_dir``:

- ``perf.data`` 与 ``perf-record.log`` — 设置了 ``sample`` 时;
- ``summary.txt`` — 文本汇总;
- ``stacks.folded`` 与 ``flamegraph.svg`` — 另设 ``flamegraph=True`` 时.

perf 采样要求 ``/proc/sys/kernel/perf_event_paranoid`` 不大于 2, 需要内核
符号时取 1. 未安装 perf 或权限不足时照常给出宿主 CPU、线程占用与指令吞吐,
只是不含调用栈统计. 线程占用取测量起止两次的 tick 增量, 测量期间退出的线程
不计入.
"""

from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
from xml.sax.saxutils import escape
import zlib

PARANOID_PATH = "/proc/sys/kernel/perf_event_paranoid"
PTRACE_SCOPE_PATH = "/proc/sys/kernel/yama/ptrace_scope"
PERF_START_DELAY_SEC = 0.3
PERF_STOP_TIMEOUT_SEC = 10.0
TICKS_PER_SEC = os.sysconf("SC_CLK_TCK")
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
    """一次采样: 线程的调用栈."""

    comm: str
    pid: int
    tid: int
    frames: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class ThreadUsage:
    """一个线程在测量区间内的 CPU 与调用栈占用."""

    tid: int
    name: str
    cpu: float
    leaves: list[tuple[str, int]] = field(default_factory=list)


@dataclass
class ProfileConfig:
    """一次测量的选项; 由 ``measure`` 与 ``Profiler`` 共同使用."""

    label: str = ""
    out_dir: str | os.PathLike | None = "build/perf"
    sample: bool = True
    rate: int = 199
    top: int = SUMMARY_TOP
    flamegraph: bool = False


@dataclass
class Measurement:
    """一次测量的结果; ``summary`` 为 None 表示没有调用栈统计."""

    label: str
    wall: float
    user: float
    sys_cpu: float
    instrs: int | None
    threads: list[ThreadUsage]
    summary: Summary | None
    top: int = SUMMARY_TOP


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
    """把采样合并为折叠栈、线程占用与各个占用的分布."""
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


def _proc_cpu_ticks(pid: int = 0) -> tuple[int, int]:
    """返回进程已使用的 (用户态, 内核态) tick 数; pid 为 0 表示当前进程."""
    base = f"/proc/{pid}" if pid else "/proc/self"
    try:
        data = Path(f"{base}/stat").read_text(encoding="utf-8")
    except OSError:
        return 0, 0
    fields = data.rsplit(")", 1)[1].split()
    return int(fields[11]), int(fields[12])


def _thread_cpu(pid: int = 0) -> dict[int, tuple[str, int, int]]:
    """读取进程内各线程的 (名称, 用户态 tick, 内核态 tick)."""
    out: dict[int, tuple[str, int, int]] = {}
    base = f"/proc/{pid}" if pid else "/proc/self"
    try:
        tids = os.listdir(f"{base}/task")
    except OSError:
        return out
    for tid in tids:
        try:
            data = Path(f"{base}/task/{tid}/stat").read_text(encoding="utf-8")
        except OSError:
            continue
        name = data[data.find("(") + 1 : data.rfind(")")]
        fields = data[data.rfind(")") + 2 :].split()
        out[int(tid)] = (name, int(fields[11]), int(fields[12]))
    return out


def _thread_usage(
    before: dict[int, tuple[str, int, int]],
    after: dict[int, tuple[str, int, int]],
    wall: float,
) -> list[ThreadUsage]:
    """按 CPU 增量给出各线程占用, 降序排列."""
    rows: list[ThreadUsage] = []
    for tid, (name, utime, stime) in after.items():
        prev = before.get(tid)
        base = (prev[1] + prev[2]) if prev is not None else 0
        cpu = (utime + stime - base) / TICKS_PER_SEC
        if cpu <= 0.0:
            continue
        rows.append(ThreadUsage(tid=tid, name=name, cpu=cpu))
    rows.sort(key=lambda r: -r.cpu)
    return rows


def format_report(m: Measurement) -> str:
    """把一次测量的结果排版为文本."""
    total_cpu = m.user + m.sys_cpu
    pct = total_cpu / m.wall * 100 if m.wall > 0 else 0.0
    lines = [f"测量: {m.label}" if m.label else "测量"]
    lines.append(
        f"  时长 {m.wall:.2f} s, 进程 CPU {m.user:.2f} s 用户态 + "
        f"{m.sys_cpu:.2f} s 内核态 = {total_cpu:.2f} s, "
        f"平均 {pct:.1f}% 的 hart 占用"
    )
    if m.instrs is not None:
        rate = m.instrs / m.wall if m.wall > 0 else 0.0
        lines.append(
            f"  受调试程序: 指令 {m.instrs:,} 条, 平均 {rate:,.0f} 条/秒"
        )
    if m.summary is not None:
        lines.append(f"  perf 样本: {m.summary.total} 个")
    if m.threads:
        lines += ["", "线程占用:"]
        for row in m.threads[: m.top]:
            share = row.cpu / m.wall * 100 if m.wall > 0 else 0.0
            leaves = ""
            if m.summary is not None and row.tid in m.summary.tid_leaf:
                leaves = "  自身占用: " + " / ".join(
                    f"{sym} {cnt}"
                    for sym, cnt in m.summary.tid_leaf[row.tid].most_common(2)
                )
            lines.append(f"  {share:6.1f}%  tid={row.tid}  {row.name}{leaves}")
    if m.summary is not None and m.summary.total > 0:
        total = m.summary.total
        lines += ["", "共享对象占用:"]
        for dso, n in m.summary.leaf_dso.most_common(10):
            lines.append(f"  {n / total * 100:6.2f}%  {n:6d}  {dso}")
        lines += ["", "自身占用分布:"]
        for sym, n in m.summary.leaf_symbol.most_common(m.top):
            lines.append(f"  {n / total * 100:6.2f}%  {n:6d}  {sym}")
    return "\n".join(lines) + "\n"


class Profiler:
    """``measure`` 返回的上下文管理器.

    进入时记录起始值. ``report()`` 在 ``with`` 块内调用时给出截至当时的统计,
    块退出时停止采样, 生成最终汇总并写出 ``summary.txt``.
    """

    def __init__(
        self,
        emu=None,
        config: ProfileConfig | None = None,
    ) -> None:
        cfg = config if config is not None else ProfileConfig()
        self.emu = emu
        self.label = cfg.label
        self.out_dir = Path(cfg.out_dir) if cfg.out_dir is not None else None
        self.sample = cfg.sample and self.out_dir is not None
        self.rate = cfg.rate
        self.top = cfg.top
        self.flamegraph = cfg.flamegraph
        self._perf: subprocess.Popen | None = None
        self._perf_log = None
        self._data: Path | None = None
        self._start = 0.0
        self._user0 = 0
        self._sys0 = 0
        self._instr0 = 0
        self._threads0: dict[int, tuple[str, int, int]] = {}
        self._summary: Summary | None = None
        self._report = ""
        self._running = False

    def __enter__(self) -> Profiler:
        self._start = time.monotonic()
        self._user0, self._sys0 = _proc_cpu_ticks()
        self._threads0 = _thread_cpu()
        self._instr0 = self._read_instrs() or 0
        if self.out_dir is not None:
            self.out_dir.mkdir(parents=True, exist_ok=True)
        if self.sample:
            self._start_perf()
        self._running = True
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self._running = False
        self._stop_perf()
        if self.sample and self._data is not None:
            self._summary = self._analyze(self._data)
            if self._summary is not None and self.flamegraph:
                assert self.out_dir is not None
                write_folded(
                    self.out_dir / "stacks.folded", self._summary.folded
                )
                render_svg(
                    self.out_dir / "flamegraph.svg",
                    self._summary.folded,
                    self.label or "pyremu",
                )
        self._report = format_report(self._measurement(self._summary))
        if self.out_dir is not None:
            (self.out_dir / "summary.txt").write_text(
                self._report, encoding="utf-8"
            )
        return False

    def report(self) -> str:
        """返回汇总文本.

        在 ``with`` 块内调用时即时计算截至当时的统计, 不含调用栈分布; 块退出
        之后返回最终汇总.
        """
        if self._running:
            return format_report(self._measurement())
        return self._report

    def _measurement(self, summary: Summary | None = None) -> Measurement:
        """按当前读数构造一次测量结果."""
        wall = time.monotonic() - self._start
        user, sys_cpu = _proc_cpu_ticks()
        user = max(0, user - self._user0) / TICKS_PER_SEC
        sys_cpu = max(0, sys_cpu - self._sys0) / TICKS_PER_SEC
        instrs = None
        end = self._read_instrs()
        if end is not None:
            instrs = max(0, end - self._instr0)
        threads = _thread_usage(self._threads0, _thread_cpu(), wall)
        return Measurement(
            label=self.label,
            wall=wall,
            user=user,
            sys_cpu=sys_cpu,
            instrs=instrs,
            threads=threads,
            summary=summary,
            top=self.top,
        )

    def _read_instrs(self) -> int | None:
        if self.emu is None:
            return None
        try:
            return int(self.emu.total_instructions)
        except AttributeError, TypeError, ValueError:
            return None

    def _start_perf(self) -> None:
        """把 perf 附着到当前进程; 失败时只记日志, 不影响测量."""
        perf = check_perf()
        if perf is None:
            self.sample = False
            return
        assert self.out_dir is not None
        self._data = self.out_dir / "perf.data"
        log_path = self.out_dir / "perf-record.log"
        self._perf_log = log_path.open("wb")
        self._perf = subprocess.Popen(
            [
                perf,
                "record",
                "-o",
                str(self._data),
                "-e",
                "cpu-clock",
                "-F",
                str(self.rate),
                "-g",
                "--call-graph",
                "dwarf,16384",
                "-p",
                str(os.getpid()),
            ],
            stdout=subprocess.DEVNULL,
            stderr=self._perf_log,
        )
        time.sleep(PERF_START_DELAY_SEC)
        if self._perf.poll() is not None:
            print(PERF_ATTACH_HINT, file=sys.stderr)
            self.sample = False
            self._close_perf_log()

    def _stop_perf(self) -> None:
        if self._perf is None:
            return
        if self._perf.poll() is None:
            self._perf.send_signal(signal.SIGINT)
            try:
                self._perf.wait(timeout=PERF_STOP_TIMEOUT_SEC)
            except subprocess.TimeoutExpired:
                self._perf.kill()
                self._perf.wait()
        self._close_perf_log()

    def _close_perf_log(self) -> None:
        if self._perf_log is not None:
            self._perf_log.close()
            self._perf_log = None

    def _analyze(self, data: Path) -> Summary | None:
        """解析 perf.data; 没有样本时返回 None."""
        perf = shutil.which("perf")
        if perf is None or not data.is_file():
            return None
        proc = subprocess.Popen(
            [perf, "script", "-i", str(data)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        with proc:
            if proc.stdout is None:
                return None
            summary = summarize(iter_samples(proc.stdout))
        return summary if summary.total > 0 else None


def measure(emu=None, config: ProfileConfig | None = None) -> Profiler:
    """返回测量上下文管理器; ``report()`` 在 ``with`` 块内即可调用.

    Args:
        emu: 具有 ``total_instructions`` 属性的对象, 通常为已载入固件的
            ``pyremu.emulator.Emulator``; 为 None 时只统计宿主进程.
        config: 测量选项, 为 None 时取 ``ProfileConfig`` 的默认值.
    """
    return Profiler(emu, config)


def main() -> int:
    """打印用法; 测量在驱动脚本中经 ``measure`` 完成."""
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main())
