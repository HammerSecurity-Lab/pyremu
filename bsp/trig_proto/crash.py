# SPDX-LICENSE-IDENTIFIER: MIT
"""从端点控制台输出识别内核 panic/oops.

崩溃判定属于协议栈测试层, 不进入调试器查询服务. 只接受带内核时间戳的行或
OpenSBI 的 sbi_trap_error 行, 用户态打印不参与判定.
"""

from __future__ import annotations

import re

from bsp.trig_proto.consts import CRASH_MARKERS
from bsp.trig_proto.types import CrashInfo

_EPC_RE = re.compile(r"\b(?:epc|ra)\s*[:=]\s*(0x[0-9a-fA-F]+)")
_COMM_RE = re.compile(r"\bComm:\s*(\S+)")
_KERNEL_LINE_RE = re.compile(r"^\[\s*\d+(?:\.\d+)?\]")


def _kernel_lines(text: str) -> list[str]:
    lines: list[str] = []
    for line in text.splitlines():
        if _KERNEL_LINE_RE.match(line):
            lines.append(line)
        elif line.lstrip().startswith("sbi_trap_error"):
            lines.append(line)
    return lines


def parse_crash(text: str) -> CrashInfo:
    """识别内核 panic/oops 标记并收集 Call Trace 行."""
    lines = _kernel_lines(text)
    marker = next(
        (item for item in CRASH_MARKERS if any(item in line for line in lines)),
        "",
    )
    call_trace = _call_trace(lines) if marker else ()
    kernel_text = "\n".join(lines)
    epc_match = _EPC_RE.search(kernel_text)
    comm_match = _COMM_RE.search(kernel_text)
    return CrashInfo(
        is_crash=bool(marker),
        marker=marker,
        call_trace=call_trace,
        epc=epc_match.group(1) if epc_match else "",
        comm=comm_match.group(1) if comm_match else "",
    )


def _call_trace(lines: list[str]) -> tuple[str, ...]:
    for index, line in enumerate(lines):
        if "Call Trace:" not in line:
            continue
        trace: list[str] = []
        for item in lines[index + 1 :]:
            if "---[ end trace" in item or "Kernel Offset:" in item:
                break
            trace.append(item.strip())
        return tuple(trace)
    return ()


__all__ = ["CRASH_MARKERS", "parse_crash"]
