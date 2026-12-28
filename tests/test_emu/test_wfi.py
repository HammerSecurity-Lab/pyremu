#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""WFI 空闲等待与宿主侧睡眠."""

import threading
import time

import pytest

from pyremu.emu import wfi
from pyremu.emulator import Emulator, TimeoutError
from pyremu.peripheral.consts import UART_IRQ
from pyremu.peripheral.uart import UART
from pyremu.termio import TerminalHooks, TerminalIO


class _FakeTime:
    """以固定步长推进的单调时钟, 供 WFI 睡眠用例确定性地推进时间."""

    def __init__(self, step_sec: float) -> None:
        self.now = 0.0
        self.step_sec = step_sec

    def monotonic(self) -> float:
        return self.now


class _FakeWakeEvent:
    """等待时把假时钟推进固定时长的事件替身."""

    def __init__(self, fake_time: _FakeTime) -> None:
        self._fake_time = fake_time

    def clear(self) -> None:
        pass

    def wait(self, timeout: float | None) -> bool:
        self._fake_time.now += self._fake_time.step_sec
        return False


class TestWfiIdleSleep:
    """WFI 全 hart 空闲睡眠: 事件驱动唤醒, 上限取定时器截止时刻与运行超时."""

    def test_wfi_sleep_stale_event_does_not_spin(self):
        """回归: 已置位的 _wake_event 电平残留不得阻止睡眠 (忙转).

        修复前 drain_rx 无条件 set(_wake_event), 首次外设活动 (UART RX /
        ext_irq / 看门狗 MSIP) 后事件永久置位, 且 _wfi_sleep_if_idle 等待前
        不 clear: wait(timeout) 每次立即返回, 全 hart WFI 空闲退化为 ~100%
        CPU 忙转, 宿主被拖满, 键盘输入看似"无响应"。

        修复后等待前先 clear() 事件; 陈旧事件仅表示先前循环已处理过的工作,
        本轮回合应正常睡眠, 不得因残留置位空转。
        """
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x10000)
        hart = emu.harts[0]
        hart._waiting = True
        # 截止时刻取 0.2 秒后, 等待上限即为该截止时刻
        emu.interrupts.clint.set_mtimecmp(0, emu._cfg.timebase_freq // 5)

        # 模拟 boot 期间外设活动遗留的电平: 事件已 set
        emu._wake_event.set()
        start = time.monotonic()
        emu._wfi_sleep_if_idle([hart], 1)
        elapsed = time.monotonic() - start
        assert elapsed >= 0.15, (
            f"陈旧事件不得阻止睡眠 (忙转), 实际 {elapsed:.3f}s"
        )

    def test_wfi_sleep_wakes_on_event_during_wait(self):
        """无定时器且无运行超时时等待不设上限, 睡眠期间的输入事件应即时唤醒.

        clear-then-wait 之后由守护线程在睡眠中途 set 事件, 主线程立即返回,
        使键盘输入能被下一轮加速执行及时转发.
        """
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x10000)
        hart = emu.harts[0]
        hart._waiting = True
        emu.interrupts.clint.set_mtimecmp(0, 0)

        timer = threading.Timer(0.05, emu._wake_event.set)
        timer.start()
        start = time.monotonic()
        emu._wfi_sleep_if_idle([hart], 1)
        elapsed = time.monotonic() - start
        timer.join()
        assert elapsed < 0.15, (
            f"睡眠中到达的事件应即时唤醒, 实际 {elapsed:.3f}s"
        )

    def test_wfi_idle_advances_mtime_without_timer(self, monkeypatch):
        """回归: 无定时器时全 hart 等待, mtime 仍按真实流逝时间推进.

        mtime 是自由运行的计数器. 修复前无定时器走固定轮询分支且不调用
        clint.tick, 客机在空闲等待期间读到的 time 停滞.
        """
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x10000)
        hart = emu.harts[0]
        hart._waiting = True
        emu.interrupts.clint.set_mtimecmp(0, 0)
        fake_time = _FakeTime(step_sec=0.01)
        emu._wake_event = _FakeWakeEvent(fake_time)
        monkeypatch.setattr(wfi, "time", fake_time)

        emu._wfi_sleep_if_idle([hart], 1)

        mtime = emu.interrupts.clint.get_mtime()
        assert mtime == int(0.01 * emu._cfg.timebase_freq)

    def test_wfi_wait_bound_is_deadline_not_fixed_cap(self):
        """等待上限取最早到期的定时器, 不截断为固定值."""
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x20000)
        emu.interrupts.clint.set_mtimecmp(0, 5_000_000)

        assert emu._wfi_wait_bound_sec([emu.harts[0]]) == pytest.approx(50.0)

    def test_wfi_wait_bound_includes_run_timeout(self):
        """无定时器时等待上限取运行超时的剩余时间."""
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x20000)
        emu.interrupts.clint.set_mtimecmp(0, 0)
        emu._exec.timeout_deadline = time.monotonic() + 2.0

        bound = emu._wfi_wait_bound_sec([emu.harts[0]])

        assert 1.5 < bound <= 2.0

    def test_wfi_wait_bound_is_none_without_deadline(self):
        """既无定时器也无运行超时时不设等待上限."""
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x20000)
        emu.interrupts.clint.set_mtimecmp(0, 0)
        emu._exec.timeout_deadline = 0.0

        assert emu._wfi_wait_bound_sec([emu.harts[0]]) is None

    def test_run_timeout_advances_mtime_while_wfi_with_future_timer(self):
        """回归: 运行超时在 WFI 空闲期间结束时, mtime 仍须计入已空闲的时间.

        修复前加速执行引擎的时钟线程在检测到超时停止后直接返回, 未把
        idle_base 以来的宿主流逝时间计入 mtime; Python 侧此时因超时截止
        时刻已过而跳过空闲睡眠, 导致 mtime 停滞, 客机定时器永不触发.
        """
        emu = Emulator(
            harts_num=1,
            ram_base=0x80000000,
            ram_size=0x10000,
        )
        assert emu._native.hart_states is not None
        clint = emu.interrupts.clint
        assert clint is not None
        hart = emu.harts[0]
        hart._waiting = True
        # 未来 10 秒的定时器使引擎在自身时钟线程内等待, 不交回 Python 睡眠.
        clint.set_mtimecmp(
            0,
            clint.get_mtime() + emu._cfg.timebase_freq * 10,
        )
        mtime_before = clint.get_mtime()
        with pytest.raises(TimeoutError):
            emu.run(timeout=0.05, yield_every=0)
        assert clint.get_mtime() > mtime_before, (
            "超时退出前 WFI 空闲时间必须计入 mtime"
        )

    def test_native_finalize_idle_wait_skips_halted_harts(self, monkeypatch):
        """回归: 存在停机 hart 时, 存活 hart 全部等待仍须进入空闲睡眠.

        修复前 _native_finalize 把全部 hart 传给 _wfi_sleep_if_idle, 而等待
        计数只统计存活 hart, 两者在存在停机 hart 时永不相等, 空闲时不进入睡眠.
        """
        emu = Emulator(harts_num=2, ram_base=0x80000000, ram_size=0x20000)
        harts = emu.harts
        harts[0]._waiting = True
        harts[1]._halted = True
        seen: list[list] = []

        def fake_sleep(active, waiting_count, **_kwargs):
            seen.append(list(active))

        monkeypatch.setattr(emu, "_wfi_sleep_if_idle", fake_sleep)
        emu._native_finalize(0)

        assert seen == [[harts[0]]]

    def test_native_finalize_keeps_wake_set_during_sync(self, monkeypatch):
        """查询中断源期间置位的唤醒事件不得在进入空闲等待前被清除.

        设备线程在查询期间置位 _wake_event 后, 若空闲睡眠的入口再次清除该事件,
        本次输入不会唤醒主线程, 只能等下一次定时器到期才投递.
        """
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x10000)
        hart = emu.harts[0]
        hart._waiting = True
        real_event = emu._wake_event
        real_event.clear()
        observed: list[bool] = []

        class _Event:
            def clear(self) -> None:
                real_event.clear()

            def set(self) -> None:
                real_event.set()

            def wait(self, timeout: float | None = None) -> bool:
                observed.append(real_event.is_set())
                return True

        emu._wake_event = _Event()
        original_sync = hart.sync_pending_interrupts

        def sync_and_notify() -> None:
            original_sync()
            emu._wake_event.set()

        monkeypatch.setattr(hart, "sync_pending_interrupts", sync_and_notify)
        emu._native_finalize(0)

        assert observed == [True], (
            "查询中断源期间置位的唤醒事件必须在空闲等待前仍然置位"
        )

    def test_run_clears_stale_wake_event_before_round(self, monkeypatch):
        """每轮开始处清除上一轮遗留的唤醒事件, 避免空闲等待被陈旧电平打断."""
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x10000)
        emu._wake_event.set()
        seen: list[bool] = []

        def fake_round(active, timeout, instr_start):
            seen.append(emu._wake_event.is_set())
            return True

        monkeypatch.setattr(emu, "_run_one_round", fake_round)
        emu.run(timeout=1.0)
        assert seen == [False], "陈旧事件必须在本轮开始处清除"

    def test_pure_round_keeps_wake_set_during_sync(self, monkeypatch):
        """纯 Python 轮次查询中断源期间置位的唤醒事件不得在等待前清除.

        事件由轮次开始处统一清除; 若空闲等待的入口再次清除, 查询期间到达的
        输入不会唤醒主线程, 只能等下一次定时器到期才投递.
        """
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x10000)
        emu._native.hart_states = None
        hart = emu.harts[0]
        hart._waiting = True
        real_event = emu._wake_event
        real_event.clear()
        observed: list[bool] = []

        class _Event:
            def clear(self) -> None:
                real_event.clear()

            def set(self) -> None:
                real_event.set()

            def wait(self, timeout: float | None = None) -> bool:
                observed.append(real_event.is_set())
                return True

        emu._wake_event = _Event()
        original_sync = hart.sync_pending_interrupts

        def sync_and_notify() -> None:
            original_sync()
            emu._wake_event.set()

        monkeypatch.setattr(hart, "sync_pending_interrupts", sync_and_notify)
        assert emu._run_one_round(emu.harts, 1.0, 0) is False
        assert observed == [True], (
            "查询中断源期间置位的唤醒事件必须在空闲等待前仍然置位"
        )

    def test_step_does_not_block_when_all_harts_wait(self):
        """回归: 全部 hart 处于 WFI 等待时 step() 不得进入空闲等待.

        修复前 step() 末尾对等待中的 hart 调用 _wfi_sleep_if_idle; 既无定时器
        也无运行超时时该等待的上限为 None, 逐周期驱动固件的用例与调试器的 step
        命令因此永久挂起.
        """
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x10000)
        emu.harts[0]._waiting = True
        waits: list[float | None] = []

        class _Recorder:
            def clear(self) -> None:
                pass

            def wait(self, timeout: float | None) -> bool:
                waits.append(timeout)
                return False

        emu._wake_event = _Recorder()

        assert emu.step() == 0
        assert waits == [], f"step() 不应进入空闲等待, 实际 wait 超时 {waits}"

    def test_pure_python_round_sleeps_when_all_harts_wait(self, monkeypatch):
        """纯 Python 连续执行的一轮在全 hart 等待时仍进入空闲睡眠.

        本用例覆盖不启用加速执行引擎的路径; 加速执行引擎在全部 hart 处于 WFI
        时由引擎线程等待唤醒, 不经过 ``_wfi_sleep_if_idle``.
        """
        emu = Emulator(harts_num=1, ram_base=0x80000000, ram_size=0x10000)
        emu._native.hart_states = None
        emu.harts[0]._waiting = True
        calls: list[tuple[int, int]] = []

        def fake_sleep(active, waiting_count, **_kwargs):
            calls.append((len(active), waiting_count))

        monkeypatch.setattr(emu, "_wfi_sleep_if_idle", fake_sleep)

        assert emu._run_one_round(emu.harts, 1.0, 0) is False
        assert calls == [(1, 1)]

    def test_drain_rx_only_wakes_on_input(self):
        """回归: 空 drain (无输入) 不得 set _wake_event.

        修复前 drain_rx 无条件 set(_wake_event), RX daemon 每 0.5s 周期
        drain 一次, 事件被无限重新置位 -> _wfi_sleep_if_idle 的 wait 永不
        阻塞 (忙转)。修复后仅在有实际输入搬运到 UART FIFO 时才唤醒。
        """
        uart = UART()
        ev = threading.Event()
        termio = TerminalIO(uart, ev)

        # 空 ring: drain_rx 返回 False, 不 set 事件
        termio.rx_wr.value = 0
        termio.rx_rd.value = 0
        ev.clear()
        ok = termio.drain_rx()
        assert ok is False
        assert not ev.is_set(), "空 drain 不得 set _wake_event"

        # ring 中有字节: drain_rx 返回 True, set 事件
        termio.rx_buf[0] = ord("a")
        termio.rx_wr.value = 1
        termio.rx_rd.value = 0
        ev.clear()
        ok = termio.drain_rx()
        assert ok is True
        assert ev.is_set(), "有输入时应 set _wake_event"

    @pytest.mark.usefixtures("legacy_plic")
    def test_drain_rx_write_through_plic(self):
        """RX 排空经 irq_sink 把中断写入 PLIC 持有的持久数组.

        drain_rx 置 ext_irq 通知位, 并经 irq_sink 把 pending 与 level
        写入共享数组, 使加速执行期间 Rust 内联 plic_recompute_mip 看到
        UART 源挂起, 不覆盖 SEIP. RX 中断关闭时 irq_sink 收到电平 False,
        共享数组清零.
        """
        emu = Emulator(harts_num=1)
        uart = emu.peripherals.get("uart")
        assert uart is not None and uart._irq == UART_IRQ
        plic = emu.interrupts.plic
        # 模拟受调试程序已使能 rxwm 中断, 即 IE 的 bit1
        uart._ie = 1 << 1
        ev = threading.Event()
        termio = TerminalIO(
            uart,
            ev,
            hooks=TerminalHooks(
                ext_irq=emu._native_ext_irq,
                on_irq=emu.interrupts.sink,
            ),
        )
        # Rust termio 线程写入 stdin -> ring buffer, daemon drain
        termio.rx_buf[0] = ord("H")
        termio.rx_wr.value = 1
        termio.rx_rd.value = 0
        assert termio.drain_rx() is True
        # write-through: PLIC 持有的共享数组与 ext_irq 通知位同步置位
        assert plic.pending[UART_IRQ] == 1
        assert plic.level[UART_IRQ] == 1
        assert emu._native_ext_irq.pending == 1
        assert ev.is_set()

        uart._ie = 0
        uart.clear_rx()
        termio.rx_buf[1] = ord("B")
        termio.rx_wr.value = 2
        termio.rx_rd.value = 1
        emu._native_ext_irq.pending = 0
        assert termio.drain_rx() is True
        assert plic.pending[UART_IRQ] == 0, "IE 关闭时不得虚假挂起"

    @pytest.mark.usefixtures("legacy_plic")
    def test_uart_read_empty_deasserts_level(self):
        """受调试程序读空 RX FIFO 后, level 写成 0 并同步到加速执行引擎
        读取的数组.

        UART 发布状态时同时更新 Python 的 PLIC 对象与加速执行引擎读取的
        数组, pending 与 level 一并写入. 加速执行期间 Rust 内联的
        plic_do_complete 读到 level=0, 判定中断已处理完毕, 不再重新挂起
        pending, SEIP 不再置位.
        """
        emu = Emulator(harts_num=1)
        uart = emu.peripherals.get("uart")
        assert uart is not None and uart._irq == UART_IRQ
        plic = emu.interrupts.plic
        uart._ie = 1 << 1  # 使能 rxwm 中断, 即 IE 的 bit1
        # 数据入队后 set_irq 同步置位引擎读取的数组
        uart.preload(b"AB")
        assert plic.pending[UART_IRQ] == 1
        assert plic.level[UART_IRQ] == 1
        # 模拟受调试程序的中断服务程序逐个读出 FIFO 中的字节; 读空后电平写成 0
        uart.read(0x04, 1)
        assert plic.pending[UART_IRQ] == 1, "还有数据时不得 deassert"
        uart.read(0x04, 1)
        assert plic.pending[UART_IRQ] == 0, "读空后不得残留挂起"
        assert plic.level[UART_IRQ] == 0, "读空后陈旧电平不得残留"

    @pytest.mark.usefixtures("legacy_plic")
    def test_uart_ffi_regs_track_device_state_live(self):
        """回归: 寄存器字段随设备状态变化同步到持久 FFI 上下文.

        修复前 _native_marshall_uart 每轮重建 FfiUartCtx 快照, 设备侧的 RX
        daemon 线程在 batch 运行期间填入的新字节对 Rust 不可见, 于是受调试程序
        的中断服务程序读 IP 时得到内联应答 rxwm=0, 判定无接收数据而不读 RXDATA,
        PLIC RX 电平永不清除而引发中断风暴, 表现为 CPU 空转与输入无响应。
        """
        emu = Emulator(harts_num=1)
        uart = emu.peripherals.get("uart")
        assert uart is not None
        ev = threading.Event()
        emu._termio = TerminalIO(
            uart,
            ev,
            hooks=TerminalHooks(
                ext_irq=emu._native_ext_irq,
                on_irq=emu.interrupts.sink,
            ),
        )
        emu._init_for_speedup_lib()
        ctx = emu._native.uart_ffi
        assert ctx is not None and ctx is uart._ffi_ctx

        # 数据到达 -> 无需重新 marshall 即可被 native 侧看到
        uart._ie = 1 << 1
        uart.preload(b"AB")
        assert ctx.rx_fifo_len == 2
        assert ctx.ie == 1 << 1
        # 受调试程序逐个从 RXDATA 读出字节后, rx_fifo_len 同步减一
        uart.read(0x04, 1)
        assert ctx.rx_fifo_len == 1
        uart.clear_rx()
        assert ctx.rx_fifo_len == 0
        # marshall 复用同一持久对象, 不重建快照
        assert emu._native_marshall_uart().ffi is ctx
        # 第二轮防线: 绕过 _publish_state 直接改状态 (模拟未来新增的遗漏路径),
        # 每轮 marshall 必须重新同步: 遗漏至多影响一轮, 不会永久失配.
        uart._ie = 0
        uart._rx_fifo.append(0x5A)
        assert ctx.ie == 1 << 1
        assert emu._native_marshall_uart().ffi is ctx
        assert ctx.ie == 0
        assert ctx.rx_fifo_len == 1
