"""快照包的格式、状态恢复与调试器命令用例."""

from __future__ import annotations

import base64
import io
import lzma
from pathlib import Path

import pytest

from pyremu.core.priv_defs import RiscvMode
from pyremu.emulator import Emulator
from pyremu.peripheral.spi.at86rf230.consts import RG_TRX_CTRL_1
from pyremu.peripheral.spi.at86rf230.model import At86rf230
from pyremu.peripheral.spi.master import SpiMaster
from pyremu.platform import SpiDevice
from pyremu.platform.config import PlatformConfig
from pyremu.snapshot import (
    HEADER_SIZE,
    SnapshotArchive,
    SnapshotError,
    SnapshotPlatformMismatchError,
    SnapshotTemplate,
)
from pyremu.snapshot.platform import PlatformFingerprint
from pyremu.utils.compression import encode_pages, restore_pages
from tests.conftest import make_test_config, make_test_dbg_buffered

SNAPSHOT_PERIPH_OFF = {
    "spi_base": 0,
    "i2c_base": 0,
    "gpio_base": 0,
    "watchdog_base": 0,
    "crng_base": 0,
}


def _make_emu(*, ram_size: int = 0x40000, harts_num: int = 1) -> Emulator:
    config = make_test_config(
        harts_num=harts_num,
        ram_size=ram_size,
        **SNAPSHOT_PERIPH_OFF,
    )
    return Emulator(config)


def _fill_state(emu: Emulator) -> None:
    ram = emu.bus.ram_buffer
    ram[0:6] = b"snap01"
    ram[0x10000:0x10008] = b"page-two"
    ram[-8:] = b"tail-end"
    hart = emu.harts[0]
    hart.pc = 0x80001234
    for index, value in enumerate(range(0x11, 0x31)):
        hart.gprs[index] = value
    hart.gprs[2] = 0x8000FF00
    hart.mode = RiscvMode.S
    hart.csrs["mstatus"].val = 0x1880
    hart.csrs["mtvec"].val = 0x80000100
    hart.csrs["sscratch"].val = 0x1234
    hart.csrs["pmpcfg0"].val = 0x1F
    hart.csrs["pmpaddr0"].val = 0x2000
    hart.pmp.invalidate_cache()
    clint = emu.interrupts.clint
    assert clint is not None
    clint.tick(0x12345)
    clint.set_mtimecmp(0, 0x99999)
    clint.send_ipi(0)
    plic = emu.interrupts.plic
    assert plic is not None
    plic.write(4, b"\x03\x00\x00\x00")
    plic.set_irq(1, True)
    uart = emu.peripherals.get("uart")
    assert uart is not None
    uart.write(0x10, b"\x03")
    uart.preload(b"ab")


def _assert_equivalent(left: Emulator, right: Emulator) -> None:
    assert right.bus.ram_buffer == left.bus.ram_buffer
    assert [h.snapshot_state() for h in right.harts] == [
        h.snapshot_state() for h in left.harts
    ]
    left_devices = left.bus.device_entries()
    right_devices = right.bus.device_entries()
    assert len(left_devices) == len(right_devices)
    for (_base, left_dev), (_base2, right_dev) in zip(
        left_devices, right_devices
    ):
        assert right_dev.snapshot_state() == left_dev.snapshot_state()
    assert right.snapshot_runtime_state() == left.snapshot_runtime_state()


@pytest.mark.parametrize("codec", ["lzma", "zlib"])
def test_snapshot_roundtrip_restores_state(tmp_path: Path, codec: str) -> None:
    emu = _make_emu()
    restored = _make_emu()
    try:
        _fill_state(emu)
        path = tmp_path / f"state-{codec}.snap"
        SnapshotArchive(path).save(emu, codec=codec)
        SnapshotArchive(path).load(restored)
        _assert_equivalent(emu, restored)
    finally:
        emu.close()
        restored.close()


@pytest.fixture(autouse=True)
def _limit_lzma_memory(monkeypatch) -> None:
    """测试进程受 4 GiB 地址空间限制, 用低内存档位创建 LZMA 压缩器."""
    real_compressor = lzma.LZMACompressor

    def low_memory_compressor(*args, **kwargs):
        kwargs["preset"] = 1
        return real_compressor(*args, **kwargs)

    monkeypatch.setattr(lzma, "LZMACompressor", low_memory_compressor)


def test_snapshot_template_restores_repeatedly(tmp_path: Path) -> None:
    source = _make_emu()
    restored = _make_emu()
    try:
        _fill_state(source)
        path = tmp_path / "template.snap"
        SnapshotArchive(path).save(source, codec="zlib")
        template = SnapshotTemplate.load(path.resolve())
        template.restore(restored)
        _assert_equivalent(source, restored)
        restored.bus.ram_buffer[0] ^= 0xFF
        restored.harts[0].gprs[1] = 0
        template.restore(restored)
        _assert_equivalent(source, restored)
    finally:
        source.close()
        restored.close()


def test_snapshot_restores_into_same_emulator(tmp_path: Path) -> None:
    emu = _make_emu()
    try:
        _fill_state(emu)
        expected_ram = bytes(emu.bus.ram_buffer)
        expected_hart = emu.harts[0].snapshot_state()
        path = tmp_path / "state.snap"
        SnapshotArchive(path).save(emu)
        emu.bus.ram_buffer[0] ^= 0xFF
        emu.harts[0].gprs[1] = 0
        emu.harts[0].pc = 0
        SnapshotArchive(path).load(emu)
        assert bytes(emu.bus.ram_buffer) == expected_ram
        assert emu.harts[0].snapshot_state() == expected_hart
    finally:
        emu.close()


def test_snapshot_rejects_platform_mismatch(tmp_path: Path) -> None:
    emu = _make_emu()
    other = _make_emu(ram_size=0x80000)
    try:
        _fill_state(emu)
        path = tmp_path / "state.snap"
        SnapshotArchive(path).save(emu)
        with pytest.raises(SnapshotPlatformMismatchError) as exc_info:
            SnapshotArchive(path).load(other)
        mismatches = {
            item.path: (item.saved, item.current)
            for item in exc_info.value.differences
        }
        assert mismatches["platform.config.ram_size"] == ("262144", "524288")
    finally:
        emu.close()
        other.close()


def test_snapshot_accepts_legacy_platform_config_defaults(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """旧快照缺少后来加入的默认配置字段时仍可加载."""
    emu = _make_emu()
    restored = _make_emu()
    try:
        _fill_state(emu)
        path = tmp_path / "legacy.snap"
        original_capture = PlatformFingerprint.capture

        def legacy_capture(target):
            fingerprint = original_capture(target)
            data = fingerprint.to_dict()
            config = data["config"]
            config["periph"].pop("imsic_geilen", None)
            for slot in config["periph"]["slots"]:
                slot.pop("attrs", None)
            return PlatformFingerprint(config, fingerprint.devices)

        with monkeypatch.context() as patch:
            patch.setattr(
                PlatformFingerprint,
                "capture",
                staticmethod(legacy_capture),
            )
            SnapshotArchive(path).save(emu, codec="zlib")
        SnapshotArchive(path).load(restored)
        _assert_equivalent(emu, restored)
    finally:
        emu.close()
        restored.close()


def test_snapshot_rejects_corrupted_payload(tmp_path: Path) -> None:
    emu = _make_emu()
    other = _make_emu()
    try:
        _fill_state(emu)
        path = tmp_path / "state.snap"
        SnapshotArchive(path).save(emu)
        raw = bytearray(path.read_bytes())
        raw[HEADER_SIZE + 4] ^= 0xFF
        path.write_bytes(raw)
        with pytest.raises(SnapshotError):
            SnapshotArchive(path).load(other)
    finally:
        emu.close()
        other.close()


def test_ram_snapshot_skips_zero_pages_and_restores_tail() -> None:
    ram = bytearray(0x24000)
    ram[0x00010:0x00020] = b"first-page-data!"
    ram[0x20004:0x20009] = b"tail!"
    stream = io.BytesIO()
    meta = encode_pages(stream, ram, codec="lzma")
    bitmap = base64.b64decode(meta["present"])
    assert len(bitmap) == 1
    # 页 0 与末尾的页 2 非零, 中间的页 1 为零页.
    assert bitmap[0] == 0b101
    target = bytearray([0xAA] * len(ram))
    restored_stream = io.BytesIO(stream.getvalue())
    restore_pages(restored_stream, meta["payload_len"], target, meta)
    assert target == ram


def test_snapshot_command_saves_and_loads(tmp_path: Path) -> None:
    dbg, emu, buf = make_test_dbg_buffered(
        ram_size=0x40000,
        **SNAPSHOT_PERIPH_OFF,
    )
    try:
        emu.harts[0].gprs[1] = 0x1234
        emu.bus.ram_buffer[0x2000] = 0x5A
        path = tmp_path / "debug.snap"
        assert dbg._dispatch(["snapshot", str(path)], str(path))
        assert path.is_file()
        assert "已保存快照" in buf.getvalue()
        emu.harts[0].gprs[1] = 0
        emu.bus.ram_buffer[0x2000] = 0
        rest = f"load {path}"
        assert dbg._dispatch(["snapshot", "load", str(path)], rest)
        assert "已恢复快照" in buf.getvalue()
        assert emu.harts[0].gprs[1] == 0x1234
        assert emu.bus.ram_buffer[0x2000] == 0x5A
    finally:
        emu.close()


def test_snapshot_command_lists_platform_mismatch(tmp_path: Path) -> None:
    dbg, emu, _buf = make_test_dbg_buffered(
        ram_size=0x40000,
        **SNAPSHOT_PERIPH_OFF,
    )
    other_dbg, other_emu, other_buf = make_test_dbg_buffered(
        ram_size=0x80000,
        **SNAPSHOT_PERIPH_OFF,
    )
    try:
        path = tmp_path / "debug.snap"
        assert dbg._dispatch(["snapshot", str(path), "zlib"], "")
        assert other_dbg._dispatch(
            ["snapshot", "load", str(path)],
            f"load {path}",
        )
        output = other_buf.getvalue()
        assert "快照恢复失败" in output
        assert "platform.config.ram_size" in output
        assert "524288" in output
    finally:
        emu.close()
        other_emu.close()


def test_snapshot_command_reports_usage() -> None:
    dbg, emu, buf = make_test_dbg_buffered(
        ram_size=0x40000,
        **SNAPSHOT_PERIPH_OFF,
    )
    try:
        assert dbg._dispatch(["snapshot"], "")
        assert "用法" in buf.getvalue()
    finally:
        emu.close()


def test_snapshot_command_rejects_relative_path() -> None:
    dbg, emu, buf = make_test_dbg_buffered(
        ram_size=0x40000,
        **SNAPSHOT_PERIPH_OFF,
    )
    try:
        assert dbg._dispatch(["snapshot", "relative.snap"], "relative.snap")
        assert "绝对路径" in buf.getvalue()
        assert not Path("relative.snap").exists()
    finally:
        emu.close()


def test_snapshot_command_rejects_directory_target() -> None:
    dbg, emu, buf = make_test_dbg_buffered(
        ram_size=0x40000,
        **SNAPSHOT_PERIPH_OFF,
    )
    try:
        for target in ("/", "/tmp/"):
            assert dbg._dispatch(["snapshot", target, "zlib"], "")
            assert "目录" in buf.getvalue()
    finally:
        emu.close()


def test_snapshot_command_rejects_non_snap_target(tmp_path: Path) -> None:
    dbg, emu, buf = make_test_dbg_buffered(
        ram_size=0x40000,
        **SNAPSHOT_PERIPH_OFF,
    )
    try:
        target = tmp_path / "state.bin"
        assert dbg._dispatch(["snapshot", str(target), "zlib"], "")
        assert ".snap" in buf.getvalue()
        assert not target.exists()
    finally:
        emu.close()


def test_snapshot_roundtrip_restores_spi_and_radio(
    tmp_path: Path,
) -> None:
    """含 SPI 主控制器与 AT86RF230 的端点平台可保存并恢复快照."""
    fields = dict(SNAPSHOT_PERIPH_OFF)
    fields.update(
        {
            "spi_base": 0x1000_1000,
            "spi_model": "fifo",
            "spi_devices": (
                SpiDevice(
                    name="radio",
                    compatible="atmel,at86rf233",
                    cs=0,
                ),
            ),
        }
    )
    config = make_test_config(ram_size=0x40000, **fields)
    emu = Emulator(config)
    restored = Emulator(config)
    try:
        spi = emu.peripherals.get("spi")
        assert isinstance(spi, SpiMaster)
        radio = spi.slave(0)
        assert isinstance(radio, At86rf230)
        radio.select()
        radio.transfer(0xC0 | RG_TRX_CTRL_1)
        radio.transfer(0x05)
        radio.deselect()
        spi.write(0x50, b"\x03\x00\x00\x00")
        before = spi.snapshot_state()
        path = tmp_path / "spi.snap"
        SnapshotArchive(path).save(emu, codec="zlib")
        SnapshotArchive(path).load(restored)
        restored_spi = restored.peripherals.get("spi")
        assert isinstance(restored_spi, SpiMaster)
        assert restored_spi.snapshot_state() == before
    finally:
        emu.close()
        restored.close()


def test_snapshot_accepts_different_disk_image_path(tmp_path: Path) -> None:
    disk_a = tmp_path / "a.bin"
    disk_b = tmp_path / "b.bin"
    disk_a.write_bytes(b"\x00" * 4096)
    disk_b.write_bytes(b"\x00" * 4096)
    config_a = PlatformConfig.basic_machine()
    config_a.harts_num = 1
    config_a.ram_size = 0x40000
    config_a.periph.virtio_blk_base = 0x1000_5000
    config_a.disk_image = str(disk_a)
    config_b = PlatformConfig.from_dict(config_a.to_dict())
    config_b.disk_image = str(disk_b)
    left = Emulator(config_a)
    right = Emulator(config_b)
    try:
        _fill_state(left)
        path = tmp_path / "state.snap"
        SnapshotArchive(path).save(left)
        SnapshotArchive(path).load(right)
        _assert_equivalent(left, right)
    finally:
        left.close()
        right.close()
