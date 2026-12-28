# SPDX-LICENSE-IDENTIFIER: MIT
"""端点启动快照的 initramfs 解析与缓存键用例."""

from __future__ import annotations

from dataclasses import replace
import gzip
from pathlib import Path
import struct

import pytest

from bsp.trig_proto import boot_snapshot, launch
from bsp.trig_proto.config import protocol_endpoints
from bsp.trig_proto.types import EndpointImage
from pyremu.basic_types.exceptions import ElfFormatError
from pyremu.emulator import RunStopReason
from pyremu.platform import PeripheralConfig, PlatformConfig, VirtioBlkConfig


def _elf(entry: int) -> bytes:
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", header, 24, entry)
    return bytes(header)


def _cpio_member(name: bytes, data: bytes) -> bytes:
    fields = (
        0,
        0o100755,
        0,
        0,
        1,
        0,
        len(data),
        0,
        0,
        0,
        0,
        len(name) + 1,
        0,
    )
    header = b"070701" + b"".join(
        f"{value:08x}".encode("ascii") for value in fields
    )
    block = header + name + b"\x00"
    block += b"\x00" * ((-len(block)) % 4)
    block += data
    block += b"\x00" * ((-len(block)) % 4)
    return block


def _initrd(path: Path, elf: bytes) -> Path:
    archive = _cpio_member(b"./init", elf)
    archive += _cpio_member(b"TRAILER!!!", b"")
    path.write_bytes(gzip.compress(archive))
    return path


def _launch(tmp_path: Path, initrd: Path) -> launch.EndpointLaunch:
    firmware = tmp_path / "fw.elf"
    kernel = tmp_path / "Image"
    firmware.write_bytes(b"firmware")
    kernel.write_bytes(b"kernel")
    image = EndpointImage(
        os="linux",
        firmware_path=firmware,
        kernel_path=kernel,
        initrd_path=initrd,
    )
    endpoint = protocol_endpoints("tcp")[0]
    return launch.EndpointLaunch(
        image=image,
        endpoint=endpoint,
        snapshot_dir=tmp_path / "snapshots",
        result_image=tmp_path / "tx.bin",
    )


def test_read_initrd_init_returns_elf(tmp_path: Path) -> None:
    elf = _elf(0x10428)
    path = _initrd(tmp_path / "initrd.cpio.gz", elf)

    entry, digest = boot_snapshot.initrd_identity(path)

    assert entry == 0x10428
    assert boot_snapshot.read_initrd_init(path) == elf
    assert len(digest) == 64


def test_read_initrd_init_rejects_missing_init(tmp_path: Path) -> None:
    path = tmp_path / "empty.cpio.gz"
    archive = _cpio_member(b"TRAILER!!!", b"")
    path.write_bytes(gzip.compress(archive))

    with pytest.raises(ValueError, match="/init"):
        boot_snapshot.read_initrd_init(path)


def test_initrd_identity_rejects_non_elf(tmp_path: Path) -> None:
    path = _initrd(tmp_path / "initrd.cpio.gz", b"not an elf")

    with pytest.raises(ElfFormatError):
        boot_snapshot.initrd_identity(path)


def test_cache_key_changes_with_endpoint_inputs(tmp_path: Path) -> None:
    initrd = _initrd(tmp_path / "initrd.cpio.gz", _elf(0x10428))
    first = _launch(tmp_path, initrd)
    digest = boot_snapshot.initrd_identity(initrd)[1]
    base = boot_snapshot.cache_key(first, digest)

    assert base == boot_snapshot.cache_key(first, digest)
    changed_mac = replace(
        first,
        endpoint=replace(
            first.endpoint,
            mac=bytes.fromhex("020000000099"),
        ),
    )
    assert boot_snapshot.cache_key(changed_mac, digest) != base
    changed_result = replace(
        first,
        result_image=tmp_path / "other.bin",
    )
    assert boot_snapshot.cache_key(changed_result, digest) == base
    without_result = replace(first, result_image=None)
    assert boot_snapshot.cache_key(without_result, digest) != base
    assert boot_snapshot.cache_key(first, "0" * 64) != base


def test_launch_captures_snapshot_at_init_entry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    initrd = _initrd(tmp_path / "initrd.cpio.gz", _elf(0x10428))
    endpoint_launch = _launch(tmp_path, initrd)
    target = launch._snapshot_target(endpoint_launch)
    assert target is not None
    saved: list[tuple[Path, str]] = []

    class _FakeEmu:
        stop_reason = RunStopReason.NONE

        def __init__(self) -> None:
            self.breakpoints: list[int] = []
            self.calls: list[tuple[float, int]] = []

        def add_breakpoint(self, addr: int) -> None:
            self.breakpoints.append(addr)

        def remove_breakpoint(self, addr: int) -> None:
            self.breakpoints.remove(addr)

        def run(self, *, timeout: float, yield_every: int) -> int:
            self.calls.append((timeout, yield_every))
            self.stop_reason = (
                RunStopReason.BREAKPOINT
                if len(self.calls) == 1
                else RunStopReason.EBREAK
            )
            return 0

        def close(self) -> None:
            pass

    class _FakeArchive:
        def __init__(self, path: Path) -> None:
            self.path = path

        def save(self, _emu, codec: str = "lzma") -> None:
            saved.append((self.path, codec))
            self.path.write_bytes(b"snapshot")

    emu = _FakeEmu()
    monkeypatch.setattr(launch, "_boot", lambda *_args: emu)
    monkeypatch.setattr(launch, "SnapshotArchive", _FakeArchive)

    launch.run_endpoint(endpoint_launch, None)

    assert saved == [(target.path, "zlib")]
    assert emu.calls[0] == (endpoint_launch.timeout_s, 0)
    assert len(emu.calls) == 2
    assert emu.breakpoints == []


def test_launch_restores_existing_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    initrd = _initrd(tmp_path / "initrd.cpio.gz", _elf(0x10428))
    endpoint_launch = _launch(tmp_path, initrd)
    target = launch._snapshot_target(endpoint_launch)
    assert target is not None
    target.path.parent.mkdir(parents=True)
    target.path.write_bytes(b"snapshot")

    class _FakeEmu:
        def __init__(self) -> None:
            self.calls: list[tuple[float, int]] = []

        def run(self, *, timeout: float, yield_every: int) -> int:
            self.calls.append((timeout, yield_every))
            return 0

        def close(self) -> None:
            pass

    emu = _FakeEmu()
    monkeypatch.setattr(
        launch,
        "_restore_snapshot",
        lambda _launch, _path: emu,
    )
    monkeypatch.setattr(
        launch,
        "_boot",
        lambda *_args: pytest.fail("不应重新引导端点"),
    )

    launch.run_endpoint(endpoint_launch, None)

    assert emu.calls == [(endpoint_launch.timeout_s, 0)]


def test_prepare_snapshot_boots_to_init_and_saves(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    initrd = _initrd(tmp_path / "initrd.cpio.gz", _elf(0x10428))
    endpoint_launch = _launch(tmp_path, initrd)
    target = launch._snapshot_target(endpoint_launch)
    assert target is not None
    events: list[str] = []

    class _FakeEmu:
        stop_reason = RunStopReason.NONE

        def add_breakpoint(self, addr: int) -> None:
            events.append(f"bp:{addr}")

        def remove_breakpoint(self, addr: int) -> None:
            events.append(f"rm:{addr}")

        def run(self, *, timeout: float, yield_every: int) -> int:
            del timeout, yield_every
            self.stop_reason = RunStopReason.BREAKPOINT
            events.append("run")
            return 0

        def close(self) -> None:
            events.append("close")

    class _FakeArchive:
        def __init__(self, path: Path) -> None:
            self.path = path

        def save(self, _emu, codec: str = "lzma") -> None:
            del codec
            self.path.write_bytes(b"snapshot")

    emu = _FakeEmu()
    monkeypatch.setattr(launch, "_boot", lambda *_args: emu)
    monkeypatch.setattr(launch, "SnapshotArchive", _FakeArchive)

    assert launch.prepare_snapshot(endpoint_launch)

    assert target.path.is_file()
    assert events == [
        f"bp:{target.init_entry}",
        "run",
        f"rm:{target.init_entry}",
        "close",
    ]


def test_prepare_snapshot_reuses_existing_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    initrd = _initrd(tmp_path / "initrd.cpio.gz", _elf(0x10428))
    endpoint_launch = _launch(tmp_path, initrd)
    target = launch._snapshot_target(endpoint_launch)
    assert target is not None
    target.path.parent.mkdir(parents=True)
    target.path.write_bytes(b"snapshot")
    monkeypatch.setattr(
        launch,
        "_boot",
        lambda *_args: pytest.fail("已有快照时不应重新引导"),
    )

    assert launch.prepare_snapshot(endpoint_launch)


def test_loader_cache_key_is_shared_across_payload_variants(
    tmp_path: Path,
) -> None:
    initrd = _initrd(tmp_path / "initrd.cpio.gz", _elf(0x10428))
    payload = tmp_path / "payload"
    payload.write_bytes(b"payload")
    base = _launch(tmp_path, initrd)
    base = replace(
        base,
        image=replace(base.image, payload_path=payload),
    )
    digest = boot_snapshot.initrd_identity(initrd)[1]
    key = boot_snapshot.cache_key(base, digest)

    other = replace(
        base,
        protocol="udp",
        endpoint=replace(
            base.endpoint,
            total_bytes=999999,
            protocol="udp",
            ip="10.9.9.1",
            peer_ip="10.9.9.2",
        ),
    )
    assert boot_snapshot.cache_key(other, digest) == key

    other_role = replace(
        base,
        endpoint=replace(base.endpoint, role="rx", name="rx"),
    )
    assert boot_snapshot.cache_key(other_role, digest) != key
    changed_mac = replace(
        base,
        endpoint=replace(
            base.endpoint,
            mac=bytes.fromhex("020000000099"),
        ),
    )
    assert boot_snapshot.cache_key(changed_mac, digest) != key


def test_restore_snapshot_reuses_saved_platform_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    initrd = _initrd(tmp_path / "initrd.cpio.gz", _elf(0x10428))
    endpoint_launch = _launch(tmp_path, initrd)
    config = PlatformConfig()
    config.disk_image = str(tmp_path / "old-disk.bin")

    class _FakeArchive:
        def __init__(self, _path: Path) -> None:
            self.loaded = False

        def read_metadata(self) -> dict:
            return {"platform": {"config": config.to_dict()}}

        def load(self, _emu: object) -> None:
            self.loaded = True

    created: list[object] = []

    class _FakeEmu:
        def __init__(self, cfg: PlatformConfig, bootargs: str | None) -> None:
            self.cfg = cfg
            self.bootargs = bootargs
            created.append(self)

        def close(self) -> None:
            pass

    monkeypatch.setattr(launch, "SnapshotArchive", _FakeArchive)
    monkeypatch.setattr(launch, "Emulator", _FakeEmu)
    monkeypatch.setattr(
        launch,
        "_prepare_emulator",
        lambda *_args, **_kwargs: pytest.fail("不应重新解析固件"),
    )

    restored = launch._restore_snapshot(
        endpoint_launch, tmp_path / "state.snap"
    )

    assert restored is created[0]
    assert restored.cfg.disk_image == str(endpoint_launch.result_image)
    assert restored.bootargs == endpoint_launch.image.bootargs


def test_bsd_snapshot_uses_loader_entry_and_disk_digest(
    tmp_path: Path,
) -> None:
    loader = tmp_path / "loader"
    loader.write_bytes(_elf(0x12340))
    (tmp_path / "opensbi.elf").write_bytes(b"firmware")
    (tmp_path / "u-boot.bin").write_bytes(b"uboot")
    disk = tmp_path / "freebsd.img"
    disk.write_bytes(b"disk-one")
    image = EndpointImage(
        os="bsd",
        firmware_path=tmp_path / "opensbi.elf",
        kernel_path=tmp_path / "u-boot.bin",
        disk_image_path=disk,
        loader_path=loader,
    )
    endpoint_launch = launch.EndpointLaunch(
        image=image,
        endpoint=protocol_endpoints("tcp")[0],
        snapshot_dir=tmp_path / "snapshots",
        result_image=tmp_path / "tx.bin",
    )
    entry, digest = boot_snapshot.loader_identity(loader)
    assert entry == 0x12340
    target = launch._snapshot_target(endpoint_launch)
    assert target is not None
    assert target.init_entry == entry
    base = boot_snapshot.cache_key(endpoint_launch, digest)
    other_disk = tmp_path / "other-freebsd.img"
    other_disk.write_bytes(b"disk-two")
    changed = replace(
        endpoint_launch,
        image=replace(image, disk_image_path=other_disk),
    )
    assert boot_snapshot.cache_key(changed, digest) != base


def test_bsd_extra_blk_configured_for_result_image(
    tmp_path: Path,
) -> None:
    image = EndpointImage(
        os="bsd",
        firmware_path=tmp_path / "opensbi.elf",
        kernel_path=tmp_path / "u-boot.bin",
        disk_image_path=tmp_path / "freebsd.img",
        loader_path=tmp_path / "loader",
    )
    result = tmp_path / "tx.bin"
    periph = PeripheralConfig()
    launch._configure_extra_blk(periph, image, result)
    assert len(periph.extra_virtio_blks) == 1
    blk = periph.extra_virtio_blks[0]
    assert blk.image == str(result)
    assert blk.name == "virtio_blk1"
    launch._configure_extra_blk(periph, replace(image, os="linux"), result)
    assert len(periph.extra_virtio_blks) == 1


def test_bsd_restore_snapshot_updates_extra_result_disk(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loader = tmp_path / "loader"
    loader.write_bytes(_elf(0x12340))
    root_disk = tmp_path / "freebsd.img"
    old_result = tmp_path / "old-result.bin"
    config = PlatformConfig(
        disk_image=str(root_disk),
        periph=PlatformConfig().periph,
    )
    config.periph.extra_virtio_blks = (
        VirtioBlkConfig(
            base=0x1000_6000,
            irq=3,
            image=str(old_result),
            name="virtio_blk1",
        ),
    )
    config.validate()
    image = EndpointImage(
        os="bsd",
        firmware_path=tmp_path / "opensbi.elf",
        kernel_path=tmp_path / "u-boot.bin",
        disk_image_path=root_disk,
        loader_path=loader,
    )
    new_result = tmp_path / "new-result.bin"
    endpoint_launch = launch.EndpointLaunch(
        image=image,
        endpoint=protocol_endpoints("tcp")[0],
        result_image=new_result,
    )

    class _FakeArchive:
        def __init__(self, _path: Path) -> None:
            pass

        def read_metadata(self) -> dict:
            return {"platform": {"config": config.to_dict()}}

        def load(self, _emu: object) -> None:
            pass

    class _FakeEmu:
        def __init__(self, cfg: PlatformConfig, bootargs: str | None) -> None:
            self.cfg = cfg
            self.bootargs = bootargs

        def close(self) -> None:
            pass

    monkeypatch.setattr(launch, "SnapshotArchive", _FakeArchive)
    monkeypatch.setattr(launch, "Emulator", _FakeEmu)
    restored = launch._restore_snapshot(
        endpoint_launch, tmp_path / "state.snap"
    )
    assert restored.cfg.disk_image == str(root_disk)
    blocks = restored.cfg.periph.extra_virtio_blks
    assert blocks[0].image == str(new_result)
    assert restored.bootargs == ""
