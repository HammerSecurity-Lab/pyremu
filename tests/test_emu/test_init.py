#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""模拟器初始化、属性与对象回收."""

import weakref

import pytest

from pyremu.configs_aux import examed_elf_dir, path_join
from pyremu.core.hart import RiscvMode
from pyremu.emulator import Emulator
from pyremu.platform import PeripheralConfig, PlatformConfig
from pyremu.utils.parse_bin import parse_firmware
from tests.conftest import make_test_config
from tests.hart_helpers import set_mie, set_mip


class TestEmulatorInit:
    """模拟器初始化."""

    @pytest.mark.parametrize("hart_num", [1, 2, 3, 4, 8, 9, 10, 12, 16])
    def test_hart(self, hart_num: int):
        """单 hart 初始化."""
        emu = Emulator(harts_num=hart_num)
        assert emu.harts_num == hart_num and len(emu.harts) == hart_num
        for i, h in enumerate(emu.harts):
            assert h.id == i and h.pc == emu.prog_cnt
            assert h.gprs[0] == 0, "x0应始终为 0"
            assert h.mode.name == "M", "复位后应为 M 模式"
            assert h.bus is emu.bus

    def test_hart_ids_unique(self):
        """每个 hart 的 mhartid CSR 应唯一."""
        emu = Emulator(harts_num=4)
        ids = {h.csrs["mhartid"].val for h in emu.harts}
        assert ids == {0, 1, 2, 3}

    def test_request_host_service_sets_work_flag(self, emu_factory):
        """请求主机服务时置位待服务标志并唤醒等待事件."""
        emu = emu_factory(make_test_config())
        emu._wake_event.clear()
        emu._native_ext_irq.host_work = 0
        emu.request_host_service()
        assert emu._native_ext_irq.host_work == 1
        assert emu._wake_event.is_set()

    def test_request_device_service_does_not_exit_batch(self, emu_factory):
        """请求设备服务只置位设备工作标志, 不置位主机退出标志."""
        emu = emu_factory(make_test_config())
        emu._wake_event.clear()
        emu._native_ext_irq.host_work = 0
        emu._native_ext_irq.device_work = 0
        emu.request_device_service()
        assert emu._native_ext_irq.device_work == 1
        assert emu._native_ext_irq.host_work == 0
        assert emu._wake_event.is_set()

    def test_clint_registered(self):
        """CLINT 已注册为 Bus 设备."""
        emu = Emulator(harts_num=4)
        assert emu.bus.is_device_addr(emu.interrupts.clint.base_addr)

    def test_misa_initialized(self):
        """misa CSR 复位后非零, 包含 MXL=2 (RV64) 及 I/M/A/C 扩展位."""
        emu = Emulator(harts_num=1)
        misa = emu.harts[0].csrs["misa"].val
        assert misa != 0, "misa 应为非零, 告知 OS 可用扩展"
        mxl = (misa >> 62) & 0x3
        assert mxl == 2, f"MXL 应为 2 (RV64), 实际 {mxl}"
        # I (bit 8), M (bit 12), A (bit 0), C (bit 2) 应置位
        assert misa & (1 << 8), "I (base integer) 扩展位应置位"
        assert misa & (1 << 12), "M (mul/div) 扩展位应置位"
        assert misa & (1 << 0), "A (atomic) 扩展位应置位"
        assert misa & (1 << 2), "C (compressed) 扩展位应置位"


class TestEmulatorProperties:
    """Emulator 的属性和状态."""

    def test_peripherals_dict(self):
        """peripherals 属性返回外设字典 (CLINT 为独立设备不在 dict 中)."""
        cfg = PlatformConfig(
            periph=PeripheralConfig(
                uart_base=0x1000_0000,
                spi_base=0x1000_1000,
                i2c_base=0x1000_2000,
                gpio_base=0x1000_3000,
            ),
        )
        emu = Emulator(cfg)
        periph = emu.peripherals
        assert "uart" in periph
        assert "spi" in periph
        assert "i2c" in periph
        assert "gpio" in periph

    def test_cycle_and_total_instructions(self):
        """cycle 和 total_instructions 初始为 0, step() 后增长."""
        emu = Emulator(
            harts_num=1,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=0x2000,
        )
        emu.load_code(0x1000, b"\x13\x00\x00\x00" * 10)
        assert emu.cycle == 0
        assert emu.total_instructions == 0
        emu.step()
        assert emu.cycle >= 1
        assert emu.total_instructions == 1
        emu.step()
        assert emu.total_instructions == 2

    def test_counter_csr_sync_per_step(self):
        """mcycle/cycle/minstret/instret/time CSR 每条指令后同步更新."""
        emu = Emulator(
            harts_num=1,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=0x2000,
        )
        emu.load_code(0x1000, b"\x13\x00\x00\x00" * 10)
        h = emu.harts[0]

        # 初始值取决于复位, 允许从 0 开始
        c0 = h.csrs["mcycle"].val
        i0 = h.csrs["minstret"].val
        emu.step()
        c1 = h.csrs["mcycle"].val
        i1 = h.csrs["minstret"].val
        t1 = h.csrs["time"].val
        assert c1 > c0, f"mcycle 应递增: {c0} -> {c1}"
        assert i1 > i0, f"minstret 应递增: {i0} -> {i1}"
        # mtime 按指令计数推进, 单条指令不足 1 tick, time 可不递增但须与
        # mtime 同步
        mtime = emu.interrupts.clint.get_mtime()
        assert t1 == mtime, f"time CSR 应与 CLINT mtime 同步: {t1} vs {mtime}"

        # cycle / instret 为只读影子, 应与 mcycle / minstret 同步
        assert h.csrs["cycle"].val == c1, "cycle 应与 mcycle 同步"
        assert h.csrs["instret"].val == i1, "instret 应与 minstret 同步"

        # 执行更多指令, 验证差值
        emu.step()
        emu.step()
        delta_c = h.csrs["mcycle"].val - c1
        delta_i = h.csrs["minstret"].val - i1
        delta_t = h.csrs["time"].val - t1
        # mcycle 按时钟源推进, 差值由流逝时间决定, 不固定为 2.
        assert delta_c >= 0, f"mcycle 差值不应为负, 实际 {delta_c}"
        assert delta_i == 2, f"3 步后 minstret 差值应为 2, 实际 {delta_i}"
        # mtime 按指令计数推进, 2 条指令不足 1 tick, time 不递增.
        assert delta_t >= 0, f"time 差值不应为负: delta={delta_t}"
        assert h.csrs["time"].val == emu.interrupts.clint.get_mtime(), (
            "time CSR 应与 CLINT mtime 同步"
        )

    def test_minstret_write_suppresses_next_increment(self):
        """写 minstret 的指令不增加计数, 后续读回写入值."""
        emu = Emulator(
            harts_num=1,
            prog_cnt=0x1000,
            ram_base=0,
            ram_size=0x2000,
        )
        # csrwi minstret, 0; csrr a0, minstret; csrr a1, minstret
        code = bytes.fromhex("735020b0732520b0f32520b0")
        emu.load_code(0x1000, code)
        h = emu.harts[0]
        emu.step()
        assert h.read_csr(0xB02) == 0
        emu.step()
        assert h.gprs[10] == 0, "写入后的第一次读取应得到写入值 0"
        emu.step()
        assert h.gprs[11] == 1, "后续指令应恢复计数递增"


class TestEmulatorLifecycle:
    """模拟器的回收路径."""

    def test_released_by_refcount(self):
        """释放最后一个引用后, 模拟器与其设备、终端桥接一并回收.

        终端桥接与设备之间只要存在强引用回指, 整份主存就要等到循环回收才
        释放; 自由线程构建的回收间隔内会同时存活十余个模拟器.
        """
        emu = Emulator(harts_num=1, ram_size=0x10000)
        termio = emu._termio
        assert termio is not None
        parts = [
            emu,
            emu.bus,
            emu.harts[0],
            emu.peripherals["uart"],
            termio,
            termio._fallback,
        ]
        refs = [weakref.ref(part) for part in parts]
        del emu, termio, parts
        assert [ref() for ref in refs] == [None] * len(refs)


class TestMultiStepConsistency:
    """多次 step 后跨 hart 状态不应漂移."""

    def test_repeated_steps_no_state_drift(self):
        """10 次 step, 不活跃 Hart 1 的状态应完全不变."""
        cfg = PlatformConfig(
            harts_num=2,
            ram_base=0x80000000,
            ram_size=128 * 1024 * 1024,
        )
        emu = Emulator(cfg)
        h0, h1 = emu.harts

        # 冻结 Hart 1: Bare mode, 已知 PC, S 模式, 已知寄存器
        h1.pc = 0x80200000
        h1.mode = RiscvMode.S
        h1.satp_val = 0
        set_mie(h1, 0)
        set_mip(h1, 0)
        h1._waiting = True  # WFI 等待, 不执行

        # Hart 0: M 模式, 可执行
        h0.pc = 0x80000000
        h0.mode = RiscvMode.M
        h0.satp_val = 0

        for _ in range(10):
            emu.step()

        # Hart 1 所有状态应不变
        assert h1.pc == 0x80200000, f"10 步后 H1 PC={h1.pc:#x}"
        assert h1.mode == RiscvMode.S, f"10 步后 H1 mode={h1.mode}"
        assert h1.satp_val == 0, f"10 步后 H1 satp={h1.satp_val:#x}"
        assert h1.mie_val == 0, f"10 步后 H1 mie={h1.mie_val:#x}"
        assert h1.mip_val == 0, f"10 步后 H1 mip={h1.mip_val:#x}"
        assert h1._mmu_mode == 0, f"10 步后 H1 _mmu_mode={h1._mmu_mode}"


class TestMultiHartBoot:
    """多 hart 基本启动: 仅启动 hart 进入 S 模式, 其余 hart 驻留等待."""

    def test_boot_hart_boots_to_smode(self, multi_hart_emu):
        """启动 hart 从 M 模式进入 S 模式."""
        emu = multi_hart_emu
        for _ in range(500):
            emu.step()
            if emu.harts[0].mode.name == "S":
                break

        assert emu.harts[0].mode.name == "S", (
            f"Hart 0 仍是 {emu.harts[0].mode.name}"
        )

    def test_non_boot_harts_park(self, multi_hart_emu):
        """非启动 hart 保持 M 模式, 停在 park_hart 的 WFI 循环内."""
        emu = multi_hart_emu
        for _ in range(500):
            emu.step()

        kernel = parse_firmware(path_join(examed_elf_dir(), "kernel.elf"))
        assert kernel is not None
        park_pc = kernel.symbols["park_hart"]
        for h in emu.harts[1:]:
            assert h.mode.name == "M", (
                f"Hart {h.id} 应为 M 模式, 实际 {h.mode.name}"
            )
            assert park_pc <= h.pc < park_pc + 8, f"Hart {h.id} PC=0x{h.pc:08x}"

    def test_harts_have_separate_csrs(self, multi_hart_emu):
        """每个 hart 的 CSR 状态独立: 写入一个 hart 的 mscratch 不影响另一个."""
        emu = multi_hart_emu
        for _ in range(500):
            emu.step()

        emu.harts[1].csrs["mscratch"].val = 0x5A5A
        assert emu.harts[1].csrs["mscratch"].val == 0x5A5A
        assert emu.harts[0].csrs["mscratch"].val != 0x5A5A, (
            "CSR 状态不应跨 hart 共享"
        )
