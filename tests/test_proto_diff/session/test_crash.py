# SPDX-LICENSE-IDENTIFIER: MIT
"""内核崩溃识别的用例."""

from __future__ import annotations

from bsp.trig_proto.crash import parse_crash
from bsp.trig_proto.process import EndpointOutputState


def test_user_output_with_oops_is_not_a_crash() -> None:
    """用户态打印的 Oops 不参与崩溃判定."""
    info = parse_crash("RX read failed: Oops, retrying\n")
    assert not info.is_crash


def test_kernel_panic_and_call_trace_are_recognized() -> None:
    """带内核时间戳的 panic 与 Call Trace 被识别."""
    text = (
        "[    1.234] Kernel panic - not syncing: test\n"
        "[    1.235] Call Trace:\n"
        "[    1.236] [<ffffffff80001234>] net_rx_action+0x10/0x20\n"
        "[    1.237] [<ffffffff80005678>] do_softirq+0x30/0x40\n"
        "RX read failed\n"
    )
    info = parse_crash(text)
    assert info.is_crash
    assert info.marker == "kernel panic"
    assert len(info.call_trace) == 2
    assert "net_rx_action" in info.call_trace[0]


def test_sbi_trap_error_is_recognized() -> None:
    """OpenSBI 的 sbi_trap_error 行没有内核时间戳, 仍视为崩溃."""
    info = parse_crash("sbi_trap_error: hart0: trap handler failed\n")
    assert info.is_crash
    assert info.marker == "sbi_trap_error"


def test_crash_info_serializes_summary() -> None:
    info = parse_crash(
        "[    1.234] Kernel panic - not syncing: test\n"
        "[    1.235] epc: 0x80001234\n"
        "[    1.236] Comm: swapper\n"
    )
    data = info.to_json()
    assert data["is_crash"] is True
    assert data["marker"] == "kernel panic"
    assert data["epc"] == "0x80001234"
    assert data["comm"] == "swapper"


def test_freebsd_panic_and_backtrace_are_recognized() -> None:
    """FreeBSD 内核 panic 与 Backtrace 无 Linux 时间戳也识别."""
    text = (
        "panic: test condition\n"
        "Fatal trap 12: page fault while in kernel mode\n"
        "Backtrace:\n"
        "#0 0xffffffff80200000 at net_rx_action+0x10\n"
        "#1 0xffffffff80201000 at if_handoff+0x20\n"
        "KDB: enter: panic\n"
    )
    info = parse_crash(text)
    assert info.is_crash
    assert info.marker in ("panic:", "fatal trap")
    assert len(info.call_trace) == 2
    assert "net_rx_action" in info.call_trace[0]


def test_endpoint_output_state_flags_freebsd_panic() -> None:
    """端点输出状态在 FreeBSD panic 行到达时立即记录崩溃."""
    state = EndpointOutputState("rx", 4)
    state.feed_line("RX interface ready\n")
    assert state.crash_info is None
    state.feed_line("panic: assertion failed\n")
    assert state.crash_info is not None
    assert state.crash_info.is_crash


def test_kasan_report_is_recognized() -> None:
    text = (
        "[   12.345] BUG: KASAN: slab-out-of-bounds in ip_rcv+0x10/0x20\n"
        "[   12.345] Read of size 4 at addr ffffffff80100000\n"
        "[   12.345] Call Trace:\n"
        "[   12.345]  dump_stack_lvl+0x20/0x40\n"
        "[   12.345]  ip_rcv+0x10/0x20\n"
    )
    info = parse_crash(text)
    assert info.is_crash
    assert info.marker == "bug:"
    assert len(info.call_trace) == 2
    assert "ip_rcv" in info.call_trace[1]


def test_ubsan_report_is_recognized() -> None:
    text = (
        "[   12.345] UBSAN: shift-out-of-bounds in tcp_parse_options\n"
        "[   12.345] shift exponent 64 is too large\n"
    )
    info = parse_crash(text)
    assert info.is_crash
    assert info.marker == "ubsan:"


def test_freebsd_redzone_panic_is_recognized() -> None:
    text = (
        "panic: REDZONE: Buffer overflow detected. 16 bytes corrupted\n"
        "Backtrace:\n"
        "#0 0xffffffff80200000 at redzone_check+0x20\n"
    )
    info = parse_crash(text)
    assert info.is_crash
    assert info.marker == "panic:"
    assert len(info.call_trace) == 1


def test_internal_error_text_is_not_a_crash() -> None:
    """没有内核故障标记的 internal error 文本不判为崩溃."""
    info = parse_crash("[   12.345] internal error while sending frame\n")
    assert not info.is_crash
