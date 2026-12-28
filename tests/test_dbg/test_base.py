#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""测试 pyremu.debug.base: 输出、信号处理、终端模式与 stdin 转发."""

from pathlib import Path
import signal
import types

import pytest

from pyremu.debug import base, Debugger
from pyremu.debug.local.backend import LocalBackend
from pyremu.debug.utils import trap_cause_name
from pyremu.termio import TerminalIOError
from pyremu.utils.parse_bin import FirmwareSegment
from tests.conftest import (
    make_test_dbg,
    make_test_dbg_buffered,
    make_test_emu,
    make_test_image,
    TEST_PROG_PA,
)

# 关机与复位请求设备的 MMIO 基址.
POWER_BASE = 0x0010_0000


class _FakeTermio:
    """TerminalIO 替身: 记录 start/stop 与 RX 排空调用."""

    def __init__(
        self,
        native_active: bool = True,
        start_result: bool = True,
        start_error: str | None = None,
        start_exception: Exception | None = None,
        fallback_result: bool = True,
    ) -> None:
        self.native_active = native_active
        self.start_result = start_result
        self.start_error = start_error
        self.start_exception = start_exception
        self.fallback_result = fallback_result
        self.start_calls = 0
        self.fallback_calls = 0
        self.stop_calls = 0
        self.drain_calls = 0
        self.drain_rx_value = False
        self.drain_feed_value = False
        self.rx_wr = types.SimpleNamespace(value=0)
        self.rx_rd = types.SimpleNamespace(value=0)
        self.rx_notify = types.SimpleNamespace(value=1)

    def start(self) -> bool:
        self.start_calls += 1
        if self.start_exception is not None:
            raise self.start_exception
        return self.start_result

    def start_fallback(self) -> bool:
        self.fallback_calls += 1
        return self.fallback_result

    def stop(self) -> None:
        self.stop_calls += 1

    def drain_rx(self) -> bool:
        self.drain_calls += 1
        return self.drain_rx_value

    def drain_rx_feed_uart(self) -> bool:
        self.drain_calls += 1
        return self.drain_feed_value


class _Recorder:
    """记录调用次数的可调用对象."""

    def __init__(self, ret=None) -> None:
        self.calls = 0
        self.ret = ret

    def __call__(self, *args, **kwargs):
        self.calls += 1
        self.last = (args, kwargs)
        return self.ret


class TestOutput:
    def test_warn_marks_message(self):
        dbg, _, buf = make_test_dbg_buffered()
        dbg._warn("磁盘镜像只读")
        text = buf.getvalue()
        assert "警告:" in text
        assert "磁盘镜像只读" in text

    def test_err_marks_message(self):
        dbg, _, buf = make_test_dbg_buffered()
        dbg._err("符号不存在")
        text = buf.getvalue()
        assert "错误:" in text
        assert "符号不存在" in text


class TestSigint:
    def test_repl_handler_raises_keyboard_interrupt(self):
        dbg, _, _ = make_test_dbg_buffered()
        with pytest.raises(KeyboardInterrupt):
            dbg._sigint_repl(signal.SIGINT, None)

    def test_run_handler_requests_pause(self, monkeypatch):
        dbg, emu, buf = make_test_dbg_buffered()
        notify = _Recorder()
        monkeypatch.setattr(emu, "notify_processor", notify)
        dbg._sigint_run(signal.SIGINT, None)
        assert notify.calls == 1
        assert "暂停请求" in buf.getvalue()

    def test_run_handler_swallows_failure(self, monkeypatch):
        dbg, emu, _ = make_test_dbg_buffered()

        def boom() -> None:
            raise RuntimeError("处理器未就绪")

        monkeypatch.setattr(emu, "notify_processor", boom)
        dbg._sigint_run(signal.SIGINT, None)


class TestRunModeTerminal:
    """运行模式只负责启动与停止 TerminalIO."""

    def test_enter_run_mode_starts_termio(self, monkeypatch):
        dbg, emu, _ = make_test_dbg_buffered()
        termio = _FakeTermio()
        emu._termio = termio
        monkeypatch.setattr(signal, "signal", _Recorder())

        assert dbg._enter_run_mode() is True

        assert termio.start_calls == 1
        assert termio.fallback_calls == 0

    def test_enter_run_mode_without_termio_is_noop(self, monkeypatch):
        dbg, _, _ = make_test_dbg_buffered()
        monkeypatch.setattr(signal, "signal", _Recorder())

        assert dbg._enter_run_mode() is True

    def test_enter_run_mode_warns_and_starts_fallback(self, monkeypatch):
        """原生库不可用时不得静默回退, 须报告原因后显式启动轮询后端."""
        dbg, emu, buf = make_test_dbg_buffered()
        termio = _FakeTermio(
            native_active=False,
            start_result=False,
            start_error="libtermio.so 不可用",
        )
        emu._termio = termio
        monkeypatch.setattr(signal, "signal", _Recorder())

        assert dbg._enter_run_mode() is True

        assert termio.start_calls == 1
        assert termio.fallback_calls == 1
        assert "libtermio.so 不可用" in buf.getvalue()
        assert "Python 轮询后端" in buf.getvalue()

    def test_enter_run_mode_aborts_on_native_start_failure(self, monkeypatch):
        """原生后端启动失败时报告错误并回到 REPL, 不静默改用回退后端."""
        dbg, emu, buf = make_test_dbg_buffered()
        termio = _FakeTermio(
            start_exception=TerminalIOError("terminal_io_attach 返回 -1"),
        )
        emu._termio = termio
        monkeypatch.setattr(signal, "signal", _Recorder())

        assert dbg._enter_run_mode() is False

        assert termio.start_calls == 1
        assert termio.fallback_calls == 0
        assert termio.stop_calls == 1
        assert "终端 I/O 启动失败" in buf.getvalue()
        assert "terminal_io_attach 返回 -1" in buf.getvalue()

    def test_enter_run_mode_aborts_when_fallback_fails(self, monkeypatch):
        dbg, emu, buf = make_test_dbg_buffered()
        termio = _FakeTermio(
            start_result=False,
            start_error="libtermio.so 不可用",
            fallback_result=False,
        )
        emu._termio = termio
        monkeypatch.setattr(signal, "signal", _Recorder())

        assert dbg._enter_run_mode() is False

        assert termio.fallback_calls == 1
        assert termio.stop_calls == 1
        assert "Python 轮询后端启动失败" in buf.getvalue()

    def test_enter_repl_mode_stops_termio(self, monkeypatch):
        dbg, emu, _ = make_test_dbg_buffered()
        termio = _FakeTermio()
        emu._termio = termio
        monkeypatch.setattr(signal, "signal", _Recorder())

        dbg._enter_repl_mode()

        assert termio.stop_calls == 1


class TestHartAccess:
    def test_hart_property_follows_active_hart(self):
        dbg, emu, _ = make_test_dbg_buffered(harts_num=2)
        dbg._hart_id = 1
        assert dbg.hart is emu.harts[1]


class TestShowTrapContext:
    def test_exception_is_labelled(self):
        dbg, emu, buf = make_test_dbg_buffered()
        hart = emu.harts[0]
        hart.csrs["mcause"].val = 2
        hart.csrs["mepc"].val = 0x1000
        hart.csrs["mtval"].val = 0xB622
        dbg._show_trap_context(hart)
        text = buf.getvalue()
        assert "异常" in text
        assert "IllInstr" in text

    def test_interrupt_is_labelled(self):
        dbg, emu, buf = make_test_dbg_buffered()
        hart = emu.harts[0]
        hart.csrs["mcause"].val = (1 << 63) | 7
        dbg._show_trap_context(hart)
        text = buf.getvalue()
        assert "中断" in text
        assert trap_cause_name((1 << 63) | 7) in text


class TestBuildCompleter:
    def test_words_cover_commands_and_registers(self):
        dbg, _, _ = make_test_dbg_buffered()
        words = set(dbg._build_completer().words)
        assert {"step", "continue", "disasm", "quit"} <= words
        assert {"sp", "mstatus", "satp", "ft0"} <= words
        assert {"dev", "devices", "watch", "list"} <= words


class _ScriptedSession:
    """按脚本返回输入的 PromptSession 替身.

    ``DispatchOps.repl`` 传给 ``prompt`` 的是 (样式, 文本) 二元组的列表,
    此处原样记录, 使提示符的内容可被断言.
    """

    def __init__(self, items: list) -> None:
        self._items = list(items)
        self.prompts: list = []

    def prompt(self, prompt) -> str:
        self.prompts.append(prompt)
        item = self._items.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def _ending_dispatch(stop: str = "quit", log: list | None = None):
    """返回在 ``stop`` 上结束循环的分发替身, 并把每次参数追加到 ``log``."""

    def dispatch(parts: list) -> bool:
        if log is not None:
            log.append(parts)
        return parts[0] != stop

    return dispatch


def _prepare_repl(dbg, items, monkeypatch, dispatch=None, signals=None):
    """装好提示符输入、分发与信号注册的替身, 返回脚本化的会话对象."""
    session = _ScriptedSession(items)
    monkeypatch.setattr(dbg, "_enter_repl_mode", _Recorder())
    monkeypatch.setattr(dbg, "_session", session)
    monkeypatch.setattr(dbg, "_dispatch", dispatch or _Recorder(ret=True))
    monkeypatch.setattr(signal, "signal", signals or _Recorder())
    return session


class TestRepl:
    def test_banner_reports_harts_and_fdt(self, monkeypatch):
        dbg, _, buf = make_test_dbg_buffered()
        dbg._fdt_addr = 0x800F0000
        _prepare_repl(dbg, [EOFError()], monkeypatch)
        dbg.repl()
        text = buf.getvalue()
        assert "RISC-V Interactive Debugger" in text
        assert "Harts: 1" in text
        assert "Active Hart(s): 0" in text
        assert "0x800f0000" in text

    def test_banner_marks_missing_fdt(self, monkeypatch):
        dbg, _, buf = make_test_dbg_buffered()
        _prepare_repl(dbg, [EOFError()], monkeypatch)
        dbg.repl()
        assert "FDT:" in buf.getvalue()

    def test_prompt_carries_hart_number(self, monkeypatch):
        dbg, _, _ = make_test_dbg_buffered()
        session = _prepare_repl(dbg, [EOFError()], monkeypatch)
        dbg.repl()
        assert session.prompts[0][-1] == ("class:prompt", "rvdbg[0] ")

    def test_eof_prints_exit_and_footer(self, monkeypatch):
        dbg, _, buf = make_test_dbg_buffered()
        _prepare_repl(dbg, [EOFError()], monkeypatch)
        dbg.repl()
        text = buf.getvalue()
        assert "退出" in text
        assert "调试器已退出" in text

    def test_oserror_prints_disconnect_message(self, monkeypatch):
        dbg, _, buf = make_test_dbg_buffered()
        _prepare_repl(dbg, [OSError("终端已关闭")], monkeypatch)
        dbg.repl()
        assert "终端断开, 退出" in buf.getvalue()

    def test_keyboard_interrupt_at_prompt_continues(self, monkeypatch):
        dbg, _, buf = make_test_dbg_buffered()
        log: list = []
        session = _prepare_repl(
            dbg,
            [KeyboardInterrupt(), "quit"],
            monkeypatch,
            _ending_dispatch(log=log),
        )
        dbg.repl()
        assert len(session.prompts) == 2
        assert log == [["quit"]]
        assert "Traceback" not in buf.getvalue()

    def test_leading_empty_input_is_ignored(self, monkeypatch):
        """首条输入为空时不执行任何命令."""
        dbg, _, buf = make_test_dbg_buffered()
        log: list = []
        _prepare_repl(
            dbg, ["", "status", "quit"], monkeypatch, _ending_dispatch(log=log)
        )
        dbg.repl()
        assert log == [["status"], ["quit"]]
        assert dbg._last_command == "status"

    def test_whitespace_only_input_is_ignored(self, monkeypatch):
        dbg, _, _ = make_test_dbg_buffered()
        log: list = []
        _prepare_repl(
            dbg,
            ["   ", "  status  ", "quit"],
            monkeypatch,
            _ending_dispatch(log=log),
        )
        dbg.repl()
        assert log == [["status"], ["quit"]]

    def test_empty_input_repeats_last_command(self, monkeypatch):
        dbg, _, buf = make_test_dbg_buffered()
        log: list = []
        _prepare_repl(
            dbg, ["status", "", "quit"], monkeypatch, _ending_dispatch(log=log)
        )
        dbg.repl()
        assert log == [["status"], ["status"], ["quit"]]

    def test_empty_input_repeats_disasm_with_next_address(self, monkeypatch):
        dbg, _, buf = make_test_dbg_buffered()
        dbg._last_command = "disasm 0x1000"
        dbg._disasm_next_addr = 0x1004
        log: list = []
        _prepare_repl(dbg, ["", "quit"], monkeypatch, _ending_dispatch(log=log))
        dbg.repl()
        assert log == [["disasm", "0x1004"], ["quit"]]

    def test_empty_input_repeats_vdisasm_with_next_address(self, monkeypatch):
        dbg, _, buf = make_test_dbg_buffered()
        dbg._last_command = "vdisasm 0x1000"
        dbg._vdisasm_next_addr = 0x1008
        log: list = []
        _prepare_repl(dbg, ["", "quit"], monkeypatch, _ending_dispatch(log=log))
        dbg.repl()
        assert log == [["vdisasm", "0x1008"], ["quit"]]

    def test_empty_input_without_next_address_keeps_command(self, monkeypatch):
        dbg, _, _ = make_test_dbg_buffered()
        dbg._last_command = "disasm 0x1000"
        log: list = []
        _prepare_repl(dbg, ["", "quit"], monkeypatch, _ending_dispatch(log=log))
        dbg.repl()
        assert log == [["disasm", "0x1000"], ["quit"]]

    def test_command_failure_prints_traceback_and_keeps_loop(self, monkeypatch):
        dbg, _, buf = make_test_dbg_buffered()
        log: list = []

        def dispatch(parts: list) -> bool:
            log.append(parts)
            if parts[0] == "status":
                raise RuntimeError("命令执行失败")
            return False

        _prepare_repl(dbg, ["status", "quit"], monkeypatch, dispatch)
        dbg.repl()
        text = buf.getvalue()
        assert "命令执行失败" in text
        assert "RuntimeError" in text
        assert log == [["status"], ["quit"]]
        assert dbg._last_command is None

    def test_failed_command_does_not_overwrite_last_command(self, monkeypatch):
        dbg, _, _ = make_test_dbg_buffered()

        def dispatch(parts: list) -> bool:
            if parts[0] == "bad":
                raise RuntimeError("命令执行失败")
            return parts[0] != "quit"

        _prepare_repl(dbg, ["status", "bad", "quit"], monkeypatch, dispatch)
        dbg.repl()
        assert dbg._last_command == "status"

    def test_sigint_handler_is_restored_after_exit(self, monkeypatch):
        dbg, _, _ = make_test_dbg_buffered()
        signals = _Recorder()
        _prepare_repl(dbg, [EOFError()], monkeypatch, signals=signals)
        dbg.repl()
        assert signals.last[0] == (signal.SIGINT, signal.SIG_DFL)


class TestHistoryFilePath:
    def test_unconfigured_path_falls_back_to_home(self, monkeypatch):
        monkeypatch.setattr(base, "cfg_str", lambda name: "")
        assert base.history_file_path() == Path.home() / ".pyremu_history"

    def test_environment_path_is_expanded(self, monkeypatch):
        monkeypatch.setenv("PYREMU_HISTORY_FILE", "~/logs/hist")
        assert base.history_file_path() == Path.home() / "logs" / "hist"

    def test_absolute_path_is_used_as_given(self, monkeypatch):
        monkeypatch.setenv("PYREMU_HISTORY_FILE", "/var/tmp/pyremu_history")
        assert base.history_file_path() == Path("/var/tmp/pyremu_history")


class TestDebuggerInit:
    """调试器初始化."""

    def test_default_hart_id(self):
        emu = make_test_emu(harts_num=2, prog_cnt=0x1000)
        dbg = Debugger(emulator=emu, backend=LocalBackend(emu))
        assert dbg._hart_id == 0

    def test_explicit_hart_id(self):
        emu = make_test_emu(harts_num=4, prog_cnt=0x1000)
        dbg = Debugger(emulator=emu, hart_id=2, backend=LocalBackend(emu))
        assert dbg._hart_id == 2

    def test_hart_property(self):
        emu = make_test_emu(harts_num=3, prog_cnt=0x1000)
        dbg = Debugger(emulator=emu, hart_id=1, backend=LocalBackend(emu))
        assert dbg.hart is emu.harts[1]

    def test_with_image(self):
        emu = make_test_emu(prog_cnt=0x1000)
        img = make_test_image()
        dbg = Debugger(
            emulator=emu, hart_id=0, image=img, backend=LocalBackend(emu)
        )
        assert dbg._image is img

    def test_build_completer_includes_commands_and_regs(self):
        dbg = make_test_dbg()
        c = dbg._build_completer()
        # WordCompleter.words 是 Sequence[str] | (() -> Sequence[str]) 联合类型
        words = c.words() if callable(c.words) else c.words
        # 包含命令
        for cmd in ["step", "continue", "regs", "pc", "quit", "help"]:
            assert cmd in words, f"缺少命令: {cmd}"
        # 包含 GPR ABI 名称
        for abi in ["zero", "ra", "sp", "t0", "a0", "s0"]:
            assert abi in words, f"缺少 GPR: {abi}"
        # 包含 CSR 名称
        for csr in ["mstatus", "mtvec", "mepc", "mcause"]:
            assert csr in words, f"缺少 CSR: {csr}"


class TestDebuggerHelpers:
    """辅助方法."""

    @pytest.mark.parametrize(
        "v, expected",
        [
            (0, "0x0000000000000000"),
            (0xDEADBEEF, "0x00000000deadbeef"),
            (0xFFFFFFFFFFFFFFFF, "0xffffffffffffffff"),
            (-1, "0xffffffffffffffff"),  # 负值被掩码为 64-bit
        ],
    )
    def test_hex(self, v, expected):
        assert Debugger._hex(v) == expected

    @pytest.mark.parametrize(
        "n, expected",
        [
            (0, "0 B"),
            (512, "512.000 B"),
            (1024, "1.000 KB"),
            (1536, "1.500 KB"),
            (1048576, "1.000 MB"),
            (1073741824, "1.000 GB"),
            (1099511627776, "1.000 TB"),
            (1125899906842624, "1.000 PB"),
            # 超出最大单位: 落到 EB, 不退回 B
            (2**70 * 12, "12288.000 EB"),  # 12 ZB -> 最远单位 EB
        ],
    )
    def test_fmt_size(self, n, expected):
        assert Debugger._fmt_size(n) == expected

    def test_trap_cause_name(self):
        dbg = make_test_dbg()
        # mcause=3 应为断点异常
        name = dbg._trap_cause_name(3)
        assert "breakpoint" in name.lower() or "Breakpoint" in name

    def test_trap_cause_name_interrupt(self):
        dbg = make_test_dbg()
        # MSI: bit63=1, code=3
        irq_mcause = (1 << 63) | 3
        name = dbg._trap_cause_name(irq_mcause)
        assert name == "MmodeSoftInterrupt"

    def test_warn_prints(self, capsys):
        dbg = make_test_dbg()
        dbg._warn("test warning")
        # Rich 输出到 stderr, 我们只验证不抛异常

    def test_err_prints(self, capsys):
        dbg = make_test_dbg()
        dbg._err("test error")


class TestPostPowerRequest:
    """关机与复位请求置位后的命令行为."""

    def test_cmd_step_reports_and_skips(self):
        """单步不执行指令, 并报告关机请求."""
        dbg, emu, buf = make_test_dbg_buffered(
            prog_cnt=TEST_PROG_PA, is_code_loaded=False
        )
        emu.load_code(TEST_PROG_PA, b"\x13\x00\x00\x00" * 2)
        emu.bus.write(POWER_BASE, (0x5555).to_bytes(4, "little"))
        dbg.cmd_step(1)
        assert dbg.hart.pc == TEST_PROG_PA
        assert "关机" in buf.getvalue()

    def test_cmd_run_reports_and_skips(self):
        """按周期执行不推进 PC, 并报告关机请求."""
        dbg, emu, buf = make_test_dbg_buffered(
            prog_cnt=TEST_PROG_PA, is_code_loaded=False
        )
        emu.load_code(TEST_PROG_PA, b"\x13\x00\x00\x00" * 2)
        emu.bus.write(POWER_BASE, (0x5555).to_bytes(4, "little"))
        dbg.cmd_run(2)
        assert dbg.hart.pc == TEST_PROG_PA
        assert "关机" in buf.getvalue()

    def test_status_overview_shows_off(self):
        """概览的 State 列为 off."""
        dbg, emu, buf = make_test_dbg_buffered(harts_num=2)
        emu.bus.write(POWER_BASE, (0x7777).to_bytes(4, "little"))
        dbg.cmd_status()
        assert "off" in buf.getvalue()

    def test_status_detail_reports_request(self):
        """详情标题给出复位请求."""
        dbg, emu, buf = make_test_dbg_buffered()
        emu.bus.write(POWER_BASE, (0x7777).to_bytes(4, "little"))
        dbg.cmd_status("0")
        assert "复位" in buf.getvalue()


class TestPrivilegeBoundary:
    """特权级边界帧解析."""

    def test_resolve_mmode_frame(self):
        """_resolve_boundary_frame 对 M 模式返回 M."""
        dbg = make_test_dbg()
        boundary = dbg._resolve_boundary_frame(0x80000000, "M")
        assert boundary is not None
        assert boundary[0] == "M"  # (label, boundary_mode)

    def test_is_valid_mmode_code_true(self):
        """M 模式代码段判断 (需要 _image 中 .text 段名)."""
        dbg = make_test_dbg()
        # 注入 image 使 _is_valid_mmode_code 能检查段名
        img = make_test_image()
        img.segments = [
            FirmwareSegment(
                vaddr=0x80000000,
                memsz=0x10000,
                data=b"\x00" * 0x10000,
                name=".text",
            )
        ]
        dbg._image = img
        assert dbg._is_valid_mmode_code(0x80000000) is True

    def test_is_valid_mmode_code_false(self):
        """非 M 模式代码段判断."""
        dbg = make_test_dbg()
        # 任意地址不在 RAM 内
        assert dbg._is_valid_mmode_code(0x1000) is False


@pytest.mark.parametrize(
    "val, expected_str",
    [
        (0, "0.000"),
        (99, "99.000"),
        (999, "999.000"),
        (1000, "1.000K"),
        (500000, "500.000K"),
        (999999, "999.999K"),
        (1_000_000, "1.000M"),
        (1_999_000, "1.999M"),
        (1_999_400, "1.999M"),
        (1_999_500, "2.000M"),
        (1_999_999, "2.000M"),
        (500_000_000, "500.000M"),
        (1_000_000_000, "1.000B"),
    ],
)
def test_fmt_instr_cnt(val: int, expected_str: str):
    assert Debugger._fmt_instr_count(val) == expected_str
