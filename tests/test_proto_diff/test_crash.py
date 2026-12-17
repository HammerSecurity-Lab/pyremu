# SPDX-LICENSE-IDENTIFIER: MIT
"""内核崩溃识别的用例."""

from __future__ import annotations

from bsp.trig_proto.crash import parse_crash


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
    assert info.marker == "Kernel panic"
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
    assert data["marker"] == "Kernel panic"
    assert data["epc"] == "0x80001234"
    assert data["comm"] == "swapper"
