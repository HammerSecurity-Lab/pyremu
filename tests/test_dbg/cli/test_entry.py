#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""测试 pyremu.debug.cli: 参数解析、固件加载与启动流程."""

import pytest

from pyremu import configs_gen
from pyremu.debug.cli import debugger, images
from pyremu.preload import ImageKind
from pyremu.utils.parse_bin import FirmwareImage, FirmwareSegment
from tests.test_dbg.cli.helpers import (
    _raw_firmware,
)

RAM_BASE = 0x8000_0000
RAM_SIZE = 0x0040_0000  # 4 MiB, 容纳默认 DTB 与 initramfs 地址算式
DEFAULT_FDT_ADDR = RAM_BASE + RAM_SIZE - configs_gen.RAM_DTB_OFFSET

# 带 PLIC 与串口的芯片设备树, 串口占用中断源 1.
CHIP_DTS = """
{
	#address-cells = <1>;
	#size-cells = <1>;
	memory@80000000 {
		device_type = "memory";
		reg = <0x80000000 0x20000000>;
	};
	soc {
		#address-cells = <1>;
		#size-cells = <1>;
		ranges;
		serial@64000000 {
			compatible = "sifive,uart0";
			interrupts = <1>;
			reg = <0x64000000 0x1000>;
		};
		interrupt-controller@c000000 {
			#interrupt-cells = <1>;
			compatible = "riscv,plic0";
			interrupt-controller;
			reg = <0xc000000 0x4000000>;
			riscv,ndev = <1>;
			phandle = <6>;
		};
	};
};
"""

# 只声明 CPU 节点与 PMP 条目数的芯片树中的单个 CPU 节点.
_CPU_NODE = """
		cpu@%d {
			device_type = "cpu";
			reg = <%d>;
			riscv,pmpregions = <%d>;
			status = "okay";
		};"""


def _chip_dts_cpus(num_cpus: int = 1, pmp_entries: int | list[int] = 64) -> str:
    """建立只声明 *num_cpus* 个 CPU 节点与 PMP 条目数的芯片树.

    *pmp_entries* 为单个整数时全部节点取同一值, 为列表时按节点顺序取用.
    """
    values = (
        [pmp_entries] * num_cpus
        if isinstance(pmp_entries, int)
        else pmp_entries
    )
    nodes = "".join(_CPU_NODE % (i, i, values[i]) for i in range(num_cpus))
    return (
        "{\n"
        "\t#address-cells = <1>;\n"
        "\t#size-cells = <1>;\n"
        "\tcpus {\n"
        "\t\t#address-cells = <1>;\n"
        "\t\t#size-cells = <0>;\n"
        "\t\ttimebase-frequency = <1000000>;\n" + nodes + "\n\t};\n};\n"
    )


def _chip_dts_isa(*nodes: str) -> str:
    """建立只含 CPU 节点的芯片树, 每个参数是一个 CPU 节点内的属性文本."""
    body = []
    for hid, props in enumerate(nodes):
        lines = "".join(
            f"\t\t\t{line.strip()}\n"
            for line in props.splitlines()
            if line.strip()
        )
        body.append(
            f"\t\tcpu@{hid} {{\n"
            '\t\t\tdevice_type = "cpu";\n'
            f"\t\t\treg = <{hid}>;\n"
            f"{lines}"
            '\t\t\tstatus = "okay";\n'
            "\t\t};"
        )
    return (
        "{\n"
        "\t#address-cells = <1>;\n"
        "\t#size-cells = <1>;\n"
        "\tcpus {\n"
        "\t\t#address-cells = <1>;\n"
        "\t\t#size-cells = <0>;\n"
        "\t\ttimebase-frequency = <1000000>;\n"
        + "\n".join(body)
        + "\n\t};\n};\n"
    )


# 在 CHIP_DTS 的 /soc 下再声明一个 virtio-mmio 块设备.
CHIP_DTS_WITH_BLK = CHIP_DTS.replace(
    "\t\tinterrupt-controller@c000000 {",
    "\t\tvirtio@1000 {\n"
    '\t\t\tcompatible = "virtio,mmio";\n'
    "\t\t\tinterrupts = <5>;\n"
    "\t\t\treg = <0x1000 0x200>;\n"
    "\t\t};\n"
    "\t\tinterrupt-controller@c000000 {",
)


# 在 CHIP_DTS 的 /soc 下再声明一个 CLINT 节点: 装配 Emulator 时 CLINT 的基址取自
# 该节点, 基址为 0 表示不注册.
CHIP_DTS_WITH_CLINT = CHIP_DTS.replace(
    "\t\tinterrupt-controller@c000000 {",
    "\t\tclint@2000000 {\n"
    '\t\t\tcompatible = "riscv,clint0";\n'
    "\t\t\treg = <0x2000000 0x10000>;\n"
    "\t\t};\n"
    "\t\tinterrupt-controller@c000000 {",
)


# ============================================================
#  入口
# ============================================================


class TestDebuggerEntry:
    def test_raw_firmware_starts_at_entry(self, tmp_path, repl_capture):
        fw = _raw_firmware(tmp_path)
        debugger(
            [fw, "--ram-size", "4M", "--no-fdt", "--base-addr", hex(RAM_BASE)]
        )
        dbg = repl_capture["dbg"]
        assert dbg._emu.harts_num == 1
        assert dbg.hart.pc == RAM_BASE
        assert dbg._fdt_addr is None
        assert dbg._load_offset == 0
        assert dbg._emu.get_image(ImageKind.PRELOAD) is None

    def test_prog_cnt_overrides_entry(self, tmp_path, repl_capture):
        fw = _raw_firmware(tmp_path)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--prog-cnt",
                hex(RAM_BASE + 0x400),
            ]
        )
        assert repl_capture["dbg"].hart.pc == RAM_BASE + 0x400

    def test_multiple_harts_share_prog_cnt(self, tmp_path, repl_capture):
        fw = _raw_firmware(tmp_path)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--harts",
                "3",
            ]
        )
        emu = repl_capture["dbg"]._emu
        assert emu.harts_num == 3
        assert [h.pc for h in emu.harts] == [RAM_BASE] * 3

    def test_default_fdt_address_is_recorded(self, tmp_path, repl_capture):
        fw = _raw_firmware(tmp_path)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--base-addr",
                hex(RAM_BASE),
                "--need-reserved-memory",
                "0x80000000:0x1000",
                "--fdt-addr",
            ]
        )
        dbg = repl_capture["dbg"]
        assert dbg._fdt_addr == RAM_BASE + RAM_SIZE - 0x10000
        assert dbg._emu.harts[0].gprs[11] == dbg._fdt_addr

    def test_preload_takes_precedence_over_entry_symbol(
        self, tmp_path, repl_capture
    ):
        fw = _raw_firmware(tmp_path)
        src = tmp_path / "crt0.bin"
        src.write_bytes(b"\x13\x00\x00\x00")
        addr = RAM_BASE + 0x1000
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--need-reserved-memory",
                "0x80000000:0x1000",
                "--preload",
                f"{src}:{hex(addr)}",
            ]
        )
        dbg = repl_capture["dbg"]
        assert dbg.hart.pc == addr
        assert dbg._emu.get_image(ImageKind.PRELOAD).path == str(src)

    def test_overlapping_preload_exits(self, tmp_path, repl_capture):
        """多个预加载载荷重叠时在启动调试器之前退出."""
        fw = _raw_firmware(tmp_path)
        first = tmp_path / "first.bin"
        second = tmp_path / "second.bin"
        first.write_bytes(b"\x13\x00\x00\x00")
        second.write_bytes(b"\x73\x00\x10\x00")
        addr = RAM_BASE + 0x1000
        with pytest.raises(SystemExit):
            debugger(
                [
                    fw,
                    "--ram-size",
                    "4M",
                    "--no-fdt",
                    "--base-addr",
                    hex(RAM_BASE),
                    "--preload",
                    f"{first}:{hex(addr)},{second}:{hex(addr + 2)}",
                ]
            )

    def test_virtio_net_instances_off_by_default(self, tmp_path, repl_capture):
        """网卡基址取自 PeripheralConfig 的默认值 0,
        未给 --chip-dts 时不注册.
        """
        fw = _raw_firmware(tmp_path)
        debugger(
            [fw, "--ram-size", "4M", "--no-fdt", "--base-addr", hex(RAM_BASE)]
        )
        emu = repl_capture["dbg"]._emu
        assert emu.peripherals.get("net0") is None
        assert emu.peripherals.get("net1") is None
        assert emu.peripherals.get("virtio_blk") is None

    def test_disk_enables_block_device_and_default_bootargs(
        self, tmp_path, repl_capture
    ):
        fw = _raw_firmware(tmp_path)
        disk = tmp_path / "root.img"
        disk.write_bytes(b"\x00" * 512)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--disk",
                str(disk),
            ]
        )
        emu = repl_capture["dbg"]._emu
        assert emu.peripherals.get("virtio_blk") is not None
        assert "root=/dev/vda ro" in emu.boot_state.bootargs
        assert "init=/usr/lib/systemd/systemd" in emu.boot_state.bootargs

    def test_explicit_bootargs_win_over_default(self, tmp_path, repl_capture):
        fw = _raw_firmware(tmp_path)
        disk = tmp_path / "root.img"
        disk.write_bytes(b"\x00" * 512)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--disk",
                str(disk),
                "--bootargs",
                "console=ttySIF0",
            ]
        )
        assert repl_capture["dbg"]._emu.boot_state.bootargs == "console=ttySIF0"

    def test_hart_logs_directory_is_installed(self, tmp_path, repl_capture):
        fw = _raw_firmware(tmp_path)
        log_dir = tmp_path / "logs"
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--hart-logs",
                str(log_dir),
            ]
        )
        uart = repl_capture["dbg"]._emu.peripherals.get("uart")
        assert uart._hart_log_dir == str(log_dir)
        assert log_dir.is_dir()

    def test_kernel_default_address_uses_reserved_size(
        self, tmp_path, repl_capture
    ):
        fw = _raw_firmware(tmp_path)
        kernel = tmp_path / "Image"
        kernel.write_bytes(b"KERNEL")
        debugger(
            [
                fw,
                "--ram-size",
                "8M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--kernel",
                str(kernel),
            ]
        )
        dbg = repl_capture["dbg"]
        kernel_image = dbg._emu.get_image(ImageKind.KERNEL)
        assert kernel_image.path == str(kernel)
        assert kernel_image.start == (
            RAM_BASE + configs_gen.FW_RESERVED_MEM_SIZE
        )

    def test_kernel_explicit_address(self, tmp_path, repl_capture):
        fw = _raw_firmware(tmp_path)
        kernel = tmp_path / "Image"
        kernel.write_bytes(b"KERNEL")
        addr = RAM_BASE + 0x200000
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--need-reserved-memory",
                "0x80000000:0x1000",
                "--kernel",
                str(kernel),
                "--kernel-addr",
                hex(addr),
            ]
        )
        dbg = repl_capture["dbg"]
        assert dbg._emu.get_image(ImageKind.KERNEL).start == addr

    def test_missing_entry_symbol_exits(self, tmp_path, repl_capture):
        fw = _raw_firmware(tmp_path)
        with pytest.raises(SystemExit) as exc_info:
            debugger(
                [
                    fw,
                    "--ram-size",
                    "4M",
                    "--no-fdt",
                    "--base-addr",
                    hex(RAM_BASE),
                    "--entry-symbol",
                    "main",
                ]
            )
        assert exc_info.value.code == 1

    def test_entry_symbol_sets_pc_and_a0(
        self, tmp_path, monkeypatch, repl_capture
    ):
        """给出入口符号时 hart 从该符号起跑, 并告警未设置 sp/gp."""
        fw = _raw_firmware(tmp_path)
        target = RAM_BASE + 0x40
        image = FirmwareImage(
            entry_point=RAM_BASE,
            segments=[
                FirmwareSegment(
                    vaddr=RAM_BASE, data=b"\x13\x00\x00\x00", memsz=4
                )
            ],
            format="raw",
            symbols={"main": target},
        )
        monkeypatch.setattr(images, "parse_firmware", lambda *a, **k: image)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--entry-symbol",
                "main",
            ]
        )
        dbg = repl_capture["dbg"]
        assert dbg.hart.pc == target
        assert dbg.hart.gprs[10] == target

    def test_missing_firmware_exits(self, tmp_path, repl_capture):
        with pytest.raises(SystemExit) as exc_info:
            debugger(
                [str(tmp_path / "none.bin"), "--ram-size", "4M", "--no-fdt"]
            )
        assert exc_info.value.code == 1

    def test_sym_dir_sets_candidate_directory(self, tmp_path, repl_capture):
        """--sym-dir 只记录候选目录, 不访问文件系统, 也不加载符号."""
        fw = _raw_firmware(tmp_path)
        symbols = tmp_path / "not-created"
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--sym-dir",
                str(symbols),
            ]
        )
        dbg = repl_capture["dbg"]
        assert dbg._sym_mod_dir == str(symbols)
        assert dbg._sym_symbols == {}

    def test_sym_dir_relative_path_is_resolved(
        self, tmp_path, monkeypatch, repl_capture
    ):
        """启动时给的相对路径按当时的工作目录换算为绝对路径."""
        fw = _raw_firmware(tmp_path)
        work = tmp_path / "work"
        work.mkdir()
        monkeypatch.chdir(work)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--no-fdt",
                "--base-addr",
                hex(RAM_BASE),
                "--sym-dir",
                "symbols",
            ]
        )
        assert repl_capture["dbg"]._sym_mod_dir == str(
            (work / "symbols").resolve()
        )

    def test_initrd_is_loaded_before_device_tree(self, tmp_path, repl_capture):
        """initramfs 的范围要写入设备树, 故必须先生成 DTB 之前加载."""
        fw = _raw_firmware(tmp_path)
        initrd = tmp_path / "initrd.cpio"
        initrd.write_bytes(b"\x00" * 0x1000)
        debugger(
            [
                fw,
                "--ram-size",
                "4M",
                "--base-addr",
                hex(RAM_BASE),
                "--need-reserved-memory",
                "0x80000000:0x1000",
                "--fdt-addr",
                "--initrd",
                str(initrd),
            ]
        )
        emu = repl_capture["dbg"]._emu
        top = RAM_BASE + RAM_SIZE - configs_gen.RAM_INITRD_TOP_OFFSET
        expected = (top - 0x1000) & ~0x1FFFFF
        assert emu.boot_state.initrd.start == expected
        assert emu.boot_state.initrd.end == emu.boot_state.initrd.start + 0x1000
