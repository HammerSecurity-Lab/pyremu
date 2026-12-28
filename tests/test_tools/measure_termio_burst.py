#!/usr/bin/env python3
"""突发输入、停顿、再次突发输入的回显时延测量.

用法:
    python tests/test_tools/measure_termio_burst.py aia
    python tests/test_tools/measure_termio_burst.py legacy

每次运行以 3 GiB 内存启动: 固件保留区间要求主存不小于约 2.3 GiB.
512 MiB 会在启动前因保留区间越界而终止.
"""

from contextlib import suppress
import os
from pathlib import Path
import pty
import select
import signal
import statistics
import subprocess
import sys
import time

EMULATE_SCRIPT = (
    Path(__file__).resolve().parents[2] / "tools" / "run" / "run_linux_shell.sh"
)
BOOT_TIMEOUT = 180.0
BURST_CHARS = b"abcdefghij"
PAUSE_SEC = 2.0


def drain(master: int, seconds: float) -> bytes:
    out = bytearray()
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        r, _, _ = select.select([master], [], [], 0.01)
        if not r:
            continue
        try:
            data = os.read(master, 65536)
        except OSError:
            break
        if not data:
            break
        out.extend(data)
    return bytes(out)


def wait_for(master: int, pattern: bytes, timeout: float) -> bool:
    buf = bytearray()
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        r, _, _ = select.select([master], [], [], 0.1)
        if not r:
            continue
        try:
            data = os.read(master, 65536)
        except OSError:
            break
        if not data:
            break
        buf.extend(data)
        if pattern in buf:
            return True
    return False


def burst(master: int) -> dict[str, float]:
    """发送突发字符, 记录每个字符回显的耗时."""
    drain(master, 0.05)
    sent_at = time.monotonic()
    os.write(master, BURST_CHARS)
    seen: dict[int, float] = {}
    end = sent_at + 6.0
    while time.monotonic() < end and len(seen) < len(BURST_CHARS):
        r, _, _ = select.select([master], [], [], 0.001)
        if not r:
            continue
        try:
            data = os.read(master, 65536)
        except OSError:
            break
        now = time.monotonic()
        for ch in BURST_CHARS:
            if ch in data and ch not in seen:
                seen[ch] = now - sent_at
    os.write(master, b"\x15")
    drain(master, 0.1)
    vals = [seen[ch] for ch in BURST_CHARS if ch in seen]
    if not vals:
        return {
            "last": -1.0,
            "max": -1.0,
            "median": -1.0,
            "miss": len(BURST_CHARS),
        }
    return {
        "sent_at": sent_at,
        "last": vals[-1] if len(vals) == len(BURST_CHARS) else -1.0,
        "max": max(vals),
        "median": statistics.median(vals),
        "miss": len(BURST_CHARS) - len(vals),
    }


def _start_session(aia: bool):
    mode = "aia" if aia else "legacy"
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        [str(EMULATE_SCRIPT), mode, "3G"],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        start_new_session=True,
        close_fds=True,
    )
    os.close(slave)
    return master, proc


def _stop_session(master, proc) -> None:
    def send_signal_to_kill(sig_num: int):
        with suppress(OSError):
            os.killpg(os.getpgid(proc.pid), sig_num)

    send_signal_to_kill(signal.SIGTERM)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        send_signal_to_kill(signal.SIGKILL)
        proc.wait(timeout=5)
    with suppress(OSError):
        os.close(master)


def _boot_to_shell(master, result) -> bool:
    if not wait_for(master, b"rvdbg", BOOT_TIMEOUT):
        result["error"] = "no rvdbg"
        return False
    time.sleep(0.5)
    os.write(master, b"c\n")
    if not wait_for(master, b"(none)#", BOOT_TIMEOUT):
        result["error"] = "no shell"
        return False
    time.sleep(0.5)
    drain(master, 0.5)
    os.write(master, b"echo WARM\n")
    time.sleep(0.5)
    drain(master, 0.5)
    return True


def _collect_diagnostics(master, result) -> None:
    if os.environ.get("DUMP_IRQ") == "1":
        os.write(master, b"cat /proc/interrupts; echo IRQEND\n")
        time.sleep(2.0)
        result["interrupts"] = drain(master, 0.5).decode("utf-8", "replace")[
            -3000:
        ]
    if os.environ.get("PIN_UART") == "1":
        os.write(
            master,
            b"echo 0 > /proc/irq/12/smp_affinity_list; "
            b"taskset -p 1 1; echo PINNED\n",
        )
        time.sleep(1.0)
        drain(master, 0.5)


def _measure_phases(master) -> dict:
    phases = {}
    phases["burst1"] = burst(master)
    time.sleep(PAUSE_SEC)
    drain(master, 0.2)
    phases["burst2_after_pause"] = burst(master)
    time.sleep(0.2)
    phases["burst3"] = burst(master)
    return phases


def run_once(aia: bool) -> dict[str, object]:
    """完成一次启动与三个阶段, 返回各阶段统计."""
    master, proc = _start_session(aia)
    result: dict[str, object] = {"mode": "aia" if aia else "legacy"}
    try:
        if not _boot_to_shell(master, result):
            return result
        _collect_diagnostics(master, result)
        result["phases"] = _measure_phases(master)
        return result
    finally:
        _stop_session(master, proc)


def main() -> int:
    """按命令行给出的模式运行两次."""
    mode = sys.argv[1] if len(sys.argv) > 1 else "aia"
    for _ in range(2):
        print(run_once(mode == "aia"), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
