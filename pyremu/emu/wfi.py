#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""WfiOps — 全部 hart 处于 WFI 等待时的宿主侧等待策略.

WFI 指令本身的语义由 core/trap_handler.py 的 TrapOps 处理. 本操作集合只决定
执行线程何时阻塞、阻塞多久, 以及等待期间 mtime 的补偿.
"""

import time


class WfiOps:
    """全部 hart 处于 WFI 等待时的宿主侧等待策略."""

    def _wfi_ticks_until_wake(self, active_harts: list) -> int | None:
        """返回最早到期的定时器中断剩余的 tick 数; 无活跃定时器时返回 None.

        检查 CLINT 的 mtimecmp 与 Sstc 的 stimecmp 两个定时器源, 取最早到期的
        一个. 两者的取值 0 都表示该 hart 未设置定时器.
        """
        if self.clint is None:
            return None
        now = self.clint.get_mtime()
        best = None
        for h in active_harts:
            cmp = self.clint.get_mtimecmp(h.id)
            if cmp > 0 and cmp >= now:
                rem = max(0, cmp - now)
                if best is None or rem < best:
                    best = rem
            sstc = h._csr_read_raw("stimecmp")
            if sstc > 0 and sstc >= now:
                rem = max(0, sstc - now)
                if best is None or rem < best:
                    best = rem
        return best

    def _wfi_wait_bound_sec(self, active: list) -> float | None:
        """返回全部 hart 等待时单次等待的上限 (秒); None 表示不设上限.

        上限取最早到期的定时器与本次连续执行的超时截止时刻中较早的一个. 运行
        超时只在轮次之间检查, 故等待不得超过该截止时刻; 两者都没有时不设上限,
        只由 ``_wake_event`` 唤醒.
        """
        tb = self._cfg.timebase_freq
        bounds: list[float] = []
        ticks = self._wfi_ticks_until_wake(active)
        if ticks is not None and tb:
            bounds.append(ticks / tb)
        if self._exec.timeout_deadline > 0.0:
            remaining = self._exec.timeout_deadline - time.monotonic()
            bounds.append(max(0.0, remaining))
        return min(bounds) if bounds else None

    def _wfi_sleep_if_idle(
        self,
        active: list,
        waiting_count: int,
        *,
        clear_event: bool = True,
    ) -> None:
        """全部 hart 处于 WFI 等待时阻塞本线程, 避免处理器空转.

        等待对象为 ``_wake_event``. 键盘输入由守护线程经 select(stdin) 分发:
        Ctrl+Q 交调试器暂停, 其余字节写入 UART 接收路径并触发外部中断, legacy
        模式由 PLIC 投递, AIA 模式由 APLIC 转为 MSI 后交 IMSIC, 随后置位该事件;
        termio 的接收排空路径同样置位该事件. stdin 由守护线程独占, 本函数不读取.

        mtime 是自由运行的计数器, 与 hart 是否执行指令、是否设置定时器都无关.
        等待结束后按真实流逝时间推进 mtime, 等待上限见 ``_wfi_wait_bound_sec``.

        ``_wake_event`` 为电平信号: 任何外设活动都会置位它, 只有中断唤醒 hart 的
        路径会清除它. 只由本函数清除时, 清除必须早于查询中断源: 设备线程在查询
        期间置位的事件若被随后的清除覆盖, 本次等待会丢失该唤醒. 调用方已经
        提前清除时取 ``clear_event`` 为假.
        """
        if (
            waiting_count < len(active)
            or waiting_count == 0
            or self._exec.stop_flag.value
        ):
            # 停止请求可能早于本次等待到达. 唤醒事件已由同一轮在搬运接收字节
            # 之前清除, 此时只剩停止标志. 不进入等待, 下一轮检查到该标志后结束
            # 连续执行.
            return

        sleep_sec = self._wfi_wait_bound_sec(active)
        if sleep_sec is not None and abs(sleep_sec) <= 1e-9:
            # 截止时间已到或不足 1 纳秒时不进入等待,
            # 让定时器在下一轮加速执行中触发
            return

        tb = self._cfg.timebase_freq
        t_sleep = time.monotonic()
        if clear_event:
            self._wake_event.clear()
        self._wake_event.wait(timeout=sleep_sec)
        slept = time.monotonic() - t_sleep
        if slept > 0 and self.clint is not None and tb:
            self.clint.tick(int(slept * tb))
