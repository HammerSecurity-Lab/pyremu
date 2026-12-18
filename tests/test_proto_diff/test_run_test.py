"""协议栈传输测试入口与结果汇总的用例."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import re
import time
from types import SimpleNamespace

import pytest

from bsp.trig_proto import launch, run_test, session
from bsp.trig_proto.config import (
    default_endpoints,
    DISK_IMAGE_SIZE,
    EndpointAddressing,
    ETH_PROTOCOLS,
    format_mac,
    LOADER_CONFIG_OFFSET,
    LOADER_PAYLOAD_OFFSET,
    parse_mac,
    protocol_endpoints,
    PROTOCOLS,
)
from bsp.trig_proto.deploy import (
    build_boot_args,
    Deployment,
)
from bsp.trig_proto.prepare import prepare_snapshots
from bsp.trig_proto.run_test import build_run_config, main
from bsp.trig_proto.session import (
    FRAME_PARSERS,
    RunSession,
    SEMANTIC_MODELS,
)
from bsp.trig_proto.types import (
    CrashInfo,
    EndpointImage,
    EndpointResult,
    RunConfig,
    RunResult,
)
from pyremu.proto_diff.broker import BrokerServer
from pyremu.proto_diff.fuzz.corpus import CoverageCorpus
from pyremu.proto_diff.fuzz.mutation import MutationStrategy
from pyremu.proto_diff.fuzz.policy import (
    AdaptivePolicy,
    GuidedPolicy,
    LayerMutationPolicy,
    SeedSequencePolicy,
    SequencePolicy,
)
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrame, SeedSequence
from tests.test_proto_diff.helpers import (
    TCP_ACK,
    tcp_frame,
    TCP_SYN,
)


def _endpoint(
    role: str,
    log_path: Path,
    *,
    returncode: int = 0,
    is_ready: bool = True,
    is_complete: bool = True,
) -> EndpointResult:
    return EndpointResult(
        role=role,
        os="linux",
        log_path=log_path,
        returncode=returncode,
        is_ready=is_ready,
        is_complete=is_complete,
    )


def test_unsupported_os_pair_is_rejected(capsys) -> None:
    code = main(["--tx-os", "bsd"])
    assert code == 2
    assert "尚不受支持" in capsys.readouterr().err


def test_missing_inputs_are_reported(tmp_path: Path, capsys) -> None:
    code = main(
        [
            "--tx-initrd",
            str(tmp_path / "missing-tx"),
            "--rx-initrd",
            str(tmp_path / "missing-rx"),
        ]
    )
    assert code == 2
    assert "缺少测试输入" in capsys.readouterr().err


def test_config_uses_per_endpoint_images() -> None:
    config = build_run_config([])
    assert config.deployment.sender.os == "linux"
    assert config.deployment.receiver.os == "linux"
    assert config.deployment.sender.initrd.name == ("initramfs-loader.cpio.gz")
    assert config.deployment.receiver.initrd.name == (
        "initramfs-loader.cpio.gz"
    )
    assert config.deployment.sender.payload.name == (
        "init-tx-1048576-65536-tcp"
    )
    assert config.deployment.receiver.payload.name == (
        "init-rx-1048576-65536-tcp"
    )


def test_config_selects_protocol_images() -> None:
    """协议决定默认 initramfs 的文件名."""
    for protocol in ("hci", "tcp", "udp", "ipv4", "ipv6", "eth"):
        config = build_run_config(["--protocol", protocol, "--bytes", "4096"])
        assert config.protocol == protocol
        chunk_size = {
            "tcp": 65536,
            "hci": 512,
            "ieee802154": 64,
        }.get(protocol, 1400)
        assert config.deployment.sender.initrd.name == (
            "initramfs-loader.cpio.gz"
        )
        assert config.deployment.sender.payload.name == (
            f"init-tx-4096-{chunk_size}-{protocol}"
        )
        assert config.deployment.receiver.payload.name == (
            f"init-rx-4096-{chunk_size}-{protocol}"
        )


def test_chunk_size_selects_initrd_and_config() -> None:
    config = build_run_config(
        ["--protocol", "ipv6", "--bytes", "4096", "--chunk-size", "512"]
    )
    assert config.chunk_size == 512
    assert config.deployment.sender.initrd.name == ("initramfs-loader.cpio.gz")
    assert config.deployment.sender.payload.name == ("init-tx-4096-512-ipv6")


def test_eth_protocol_family_uses_virtio_net() -> None:
    """eth 及更细的 IP、传输层协议共用 virtio-net 端点."""
    assert set(ETH_PROTOCOLS) == {"eth", "ipv4", "ipv6", "tcp", "udp"}
    assert default_endpoints()[0].protocol == "tcp"
    for protocol in ETH_PROTOCOLS:
        tx, rx = protocol_endpoints(protocol)
        assert tx.protocol == protocol
        assert rx.protocol == protocol
        assert tx.base != 0 and rx.base != 0
        assert tx.serial_base != 0 and tx.spi_base != 0


def test_protocol_endpoints_enable_matching_device() -> None:
    """所有协议共用同一设备集合, 快照只随端点 MAC 区分."""
    layouts: set[tuple[int, int, int, int, int]] = set()
    for protocol in PROTOCOLS:
        tx, rx = protocol_endpoints(protocol)
        assert tx.protocol == protocol
        assert tx.base != 0 and tx.irq != 0
        assert tx.serial_base != 0 and tx.spi_base != 0
        assert (tx.base, tx.irq, tx.serial_base, tx.spi_base) == (
            rx.base,
            rx.irq,
            rx.serial_base,
            rx.spi_base,
        )
        layouts.add((tx.base, tx.irq, tx.serial_base, tx.spi_base, tx.port))
    assert len(layouts) == 1


def test_parse_mac_roundtrip_and_rejects_invalid() -> None:
    mac = bytes.fromhex("525400123456")
    assert parse_mac("52:54:00:12:34:56") == mac
    assert format_mac(mac) == "52:54:00:12:34:56"
    for text in (
        "52:54:00:12:34",
        "52:54:00:12:34:56:78",
        "zz:00:00:00:00:01",
        "c7:67:67:32:66:02",
        "00:00:00:00:00:00",
    ):
        with pytest.raises(ValueError):
            parse_mac(text)


def test_addressing_rejects_multicast_ip_and_bad_netmask() -> None:
    with pytest.raises(ValueError, match="单播"):
        EndpointAddressing(rx_ip="234.1.3.23")
    with pytest.raises(ValueError, match="不连续"):
        EndpointAddressing(netmask="255.0.255.0")
    with pytest.raises(ValueError, match="0.0.0.0"):
        EndpointAddressing(netmask="0.0.0.0")


def test_protocol_endpoints_use_addressing() -> None:
    """MAC、IP、对端地址与子网掩码按端点传入."""
    addressing = EndpointAddressing(
        tx_mac=bytes.fromhex("020000000011"),
        rx_mac=bytes.fromhex("020000000022"),
        tx_ip="10.1.0.1",
        rx_ip="10.2.0.2",
        netmask="255.255.0.0",
    )
    for protocol in PROTOCOLS:
        tx, rx = protocol_endpoints(protocol, 4096, addressing)
        assert tx.mac == addressing.tx_mac
        assert rx.mac == addressing.rx_mac
        assert tx.netmask == addressing.netmask
        assert rx.netmask == addressing.netmask
        if protocol in ETH_PROTOCOLS:
            assert tx.ip == addressing.tx_ip
            assert tx.peer_ip == addressing.rx_ip
            assert rx.ip == addressing.rx_ip
            assert rx.peer_ip == addressing.tx_ip


def test_run_test_cli_passes_addressing(tmp_path: Path) -> None:
    config = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--tx-mac",
            "02:00:00:00:00:11",
            "--rx-mac",
            "02:00:00:00:00:22",
            "--tx-ip",
            "10.1.0.1",
            "--rx-ip",
            "10.2.0.2",
            "--netmask",
            "255.255.0.0",
        ]
    )
    assert config.addressing == EndpointAddressing(
        tx_mac=bytes.fromhex("020000000011"),
        rx_mac=bytes.fromhex("020000000022"),
        tx_ip="10.1.0.1",
        rx_ip="10.2.0.2",
        netmask="255.255.0.0",
    )


def test_frame_parsers_cover_protocols() -> None:
    """每种协议都有 Broker 帧解析器."""
    assert set(FRAME_PARSERS) == set(PROTOCOLS)
    for protocol in ("eth", "ipv4", "ipv6", "tcp", "udp"):
        assert FRAME_PARSERS[protocol]().name == "eth"
    assert FRAME_PARSERS["hci"]().name == "ble"
    assert FRAME_PARSERS["ieee802154"]().name == "ieee802154"


def _fake_run_endpoint(endpoint_launch, link) -> None:
    """共享传输的端点替身: 交换一帧后按角色输出标记."""
    total_bytes = 4
    if endpoint_launch.endpoint.role == "tx":
        print("TX interface ready", flush=True)
        link.send(b"ping")
        assert link.receive(2.0) == b"ping"
        print(f"TX bytes={total_bytes}", flush=True)
        return
    print("RX interface ready", flush=True)
    frame = link.receive(2.0)
    link.send(frame)
    print(f"RX bytes={total_bytes} verify=ok", flush=True)


def test_shared_session_runs_both_endpoints(tmp_path: Path) -> None:
    total_bytes = 4

    image = EndpointImage(
        os="linux",
        firmware=tmp_path / "firmware",
        kernel=tmp_path / "kernel",
        initrd=tmp_path / "initrd",
    )
    config = RunConfig(
        deployment=Deployment(image, image),
        output=tmp_path,
        bytes=total_bytes,
        capture="meta",
        timeout_s=5.0,
        schedule=None,
        runner=_fake_run_endpoint,
    )

    result = RunSession(config).run()

    assert result.is_success
    assert result.transport == "shared"


def _failing_run_endpoint(_endpoint_launch, _link) -> None:
    """端点替身: 不输出就绪标记便退出."""
    print("endpoint failed", flush=True)


def test_timeout_exits_normally(tmp_path: Path, monkeypatch) -> None:
    """运行超时按正常结束处理, 摘要仍记录超时."""
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")
    result = RunResult(
        sender=_endpoint("tx", tmp_path / "tx.log"),
        receiver=_endpoint("rx", tmp_path / "rx.log", is_complete=False),
        broker_log=tmp_path / "broker.jsonl.gz",
        broker_summary="",
        bytes=4,
        capture="meta",
        duration_ms=100,
        timed_out=True,
    )
    monkeypatch.setattr(RunSession, "run", lambda self: result)
    output = tmp_path / "out"
    code = main(
        [
            "--output",
            str(output),
            "--tx-firmware",
            str(tmp_path / "fw"),
            "--rx-firmware",
            str(tmp_path / "fw"),
            "--tx-kernel",
            str(tmp_path / "kernel"),
            "--rx-kernel",
            str(tmp_path / "kernel"),
            "--tx-initrd",
            str(tmp_path / "initrd"),
            "--rx-initrd",
            str(tmp_path / "initrd"),
        ]
    )
    assert code == 0
    summary = json.loads((output / "summary.json").read_text())
    assert summary["timed_out"] is True


def test_success_removes_output_directory(tmp_path: Path, monkeypatch) -> None:
    """正常成功的运行不保留输出目录."""
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")
    result = RunResult(
        sender=_endpoint("tx", tmp_path / "tx.log"),
        receiver=_endpoint("rx", tmp_path / "rx.log"),
        broker_log=tmp_path / "broker.jsonl.gz",
        broker_summary="",
        bytes=4,
        capture="meta",
        duration_ms=10,
        timed_out=False,
    )
    monkeypatch.setattr(RunSession, "run", lambda self: result)
    output = tmp_path / "out"
    code = main(
        [
            "--output",
            str(output),
            "--tx-firmware",
            str(tmp_path / "fw"),
            "--rx-firmware",
            str(tmp_path / "fw"),
            "--tx-kernel",
            str(tmp_path / "kernel"),
            "--rx-kernel",
            str(tmp_path / "kernel"),
            "--tx-initrd",
            str(tmp_path / "initrd"),
            "--rx-initrd",
            str(tmp_path / "initrd"),
        ]
    )
    assert code == 0
    assert not output.exists()


def test_interrupt_removes_current_output_and_build_artifacts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")
    output = tmp_path / "out"
    output.mkdir()
    (output / "history.txt").write_text("old")
    snapshots = tmp_path / "build" / "snapshots"
    snapshots.mkdir(parents=True)
    (snapshots / "old.snap").write_text("old")
    corpus_dir = tmp_path / "build" / "corpus"
    corpus_dir.mkdir(parents=True)
    corpus_file = corpus_dir / "corpus.json"
    corpus_file.write_text("old-corpus")

    def fake_run(self: RunSession) -> RunResult:
        out = self.config.output
        (out / "tx.log").write_text("new")
        (out / "nested").mkdir()
        (out / "nested" / "rx.log").write_text("new")
        assert self.config.snapshot_dir is not None
        (self.config.snapshot_dir / "new.snap").write_text("new")
        disks = self.config.snapshot_dir / "disks"
        disks.mkdir()
        (disks / "tx.bin").write_text("new")
        assert self.config.corpus_dir is not None
        corpus_tmp = self.config.corpus_dir / "corpus.tmp"
        corpus_tmp.write_text("new")
        corpus_tmp.replace(self.config.corpus_dir / "corpus.json")
        crashes = self.config.corpus_dir / "crashes"
        crashes.mkdir()
        (crashes / "crash.json").write_text("new")
        raise KeyboardInterrupt

    monkeypatch.setattr(RunSession, "run", fake_run)
    code = main(
        [
            "--output",
            str(output),
            "--snapshot-dir",
            str(snapshots),
            "--corpus-dir",
            str(corpus_dir),
            "--tx-firmware",
            str(tmp_path / "fw"),
            "--rx-firmware",
            str(tmp_path / "fw"),
            "--tx-kernel",
            str(tmp_path / "kernel"),
            "--rx-kernel",
            str(tmp_path / "kernel"),
            "--tx-initrd",
            str(tmp_path / "initrd"),
            "--rx-initrd",
            str(tmp_path / "initrd"),
        ]
    )
    assert code == 130
    assert "测试已中断" in capsys.readouterr().err
    assert not (output / "tx.log").exists()
    assert not (output / "nested").exists()
    assert (output / "history.txt").read_text() == "old"
    assert not (snapshots / "new.snap").exists()
    assert not (snapshots / "disks").exists()
    assert (snapshots / "old.snap").exists()
    assert corpus_file.read_text() == "old-corpus"
    assert not (corpus_dir / "crashes").exists()
    assert not list((tmp_path / "build").glob(".test-proto-artifacts-*"))


def test_interrupt_stops_multi_round_and_keeps_history(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")
    output = tmp_path / "out"
    output.mkdir()
    history = output / "history.txt"
    history.write_text("old")
    calls: list[Path] = []

    def fake_run(self: RunSession) -> RunResult:
        calls.append(self.config.output)
        raise KeyboardInterrupt

    monkeypatch.setattr(RunSession, "run", fake_run)
    code = main(
        [
            "--rounds",
            "2",
            "--output",
            str(output),
            "--snapshot-dir",
            str(tmp_path / "snapshots"),
            "--corpus-dir",
            str(tmp_path / "corpus"),
            "--tx-firmware",
            str(tmp_path / "fw"),
            "--rx-firmware",
            str(tmp_path / "fw"),
            "--tx-kernel",
            str(tmp_path / "kernel"),
            "--rx-kernel",
            str(tmp_path / "kernel"),
            "--tx-initrd",
            str(tmp_path / "initrd"),
            "--rx-initrd",
            str(tmp_path / "initrd"),
        ]
    )
    assert code == 130
    assert [path.name for path in calls] == [".current-round"]
    assert not (output / ".current-round").exists()
    assert history.read_text() == "old"


def test_endpoint_images_default_to_reduced_ram(tmp_path: Path) -> None:
    config = build_run_config(["--output", str(tmp_path)])
    assert config.deployment.sender.ram_mb == 128
    assert config.deployment.receiver.ram_mb == 128


def test_fuzz_time_builds_guided_policy(tmp_path: Path) -> None:
    config = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--fuzz-time",
            "5",
            "--corrupt",
            "1",
            "--mutation-field",
            "tcp.flags",
        ]
    )
    assert config.fuzz_time_s == 5.0
    assert isinstance(config.policy, GuidedPolicy)
    with pytest.raises(ValueError):
        build_run_config(["--output", str(tmp_path), "--fuzz-time", "-1"])


def test_fuzz_time_respects_layered_and_adaptive_modes(
    tmp_path: Path,
) -> None:
    layered = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--protocol",
            "tcp",
            "--fuzz-time",
            "5",
            "--corrupt",
            "0.5",
            "--policy-mode",
            "layered",
        ]
    )
    assert isinstance(layered.policy, LayerMutationPolicy)

    adaptive = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--protocol",
            "tcp",
            "--fuzz-time",
            "5",
            "--corrupt",
            "0.5",
            "--policy-mode",
            "adaptive",
            "--mutation-field",
            "tcp.flags:invert",
            "--mutation-field",
            "ipv4.ttl:invert",
        ]
    )
    assert isinstance(adaptive.policy, AdaptivePolicy)


def test_default_eth_mutations_cover_protocol_stack(tmp_path: Path) -> None:
    config = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--protocol",
            "tcp",
            "--corrupt",
            "0.5",
        ]
    )
    policy = config.policy
    assert policy is not None
    fields = [item.field for item in policy.mutations]
    assert fields[0] == "frame.header"
    assert "eth.ethertype" in fields
    assert "ipv4.ttl" in fields
    assert "tcp.flags" in fields
    assert "tcp.payload" in fields
    assert policy.mutations[-1].strategy is MutationStrategy.LENGTH_MISMATCH
    assert any(
        item.field.startswith("frame.raw")
        and item.strategy is MutationStrategy.LENGTH_MISMATCH
        for item in policy.mutations
    )


def test_timed_fuzz_retains_first_change_until_deadline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")
    clock = [0.0]
    fake_time = SimpleNamespace(monotonic=lambda: clock[0])
    monkeypatch.setattr(run_test, "time", fake_time)
    output = tmp_path / "out"
    calls: list[Path] = []

    def fake_run(self: RunSession) -> RunResult:
        calls.append(self.config.output)
        clock[0] += 1.0
        results = self.config.output / "results"
        results.mkdir(parents=True, exist_ok=True)
        (results / "tx.bin").write_bytes(b"ab")
        readable = b"cd" if len(calls) == 1 else b"ab"
        (results / "rx.bin").write_bytes(readable)
        return RunResult(
            sender=_endpoint("tx", self.config.output / "tx.log"),
            receiver=_endpoint("rx", self.config.output / "rx.log"),
            broker_log=self.config.output / "broker.jsonl.gz",
            broker_summary="",
            bytes=4,
            capture="meta",
            duration_ms=1,
            timed_out=False,
        )

    monkeypatch.setattr(RunSession, "run", fake_run)
    frames = (SeedFrame("tx", b"\x01\x02"),)
    monkeypatch.setattr(
        BrokerServer,
        "captured_sequence",
        lambda self: frames,
    )
    added: list[SeedSequence] = []
    original_add_sequence = GuidedPolicy.add_sequence

    def record_add_sequence(
        self: GuidedPolicy,
        sequence: SeedSequence,
    ) -> None:
        added.append(sequence)
        original_add_sequence(self, sequence)

    monkeypatch.setattr(
        GuidedPolicy,
        "add_sequence",
        record_add_sequence,
    )
    code = main(
        [
            "--output",
            str(output),
            "--bytes",
            "4",
            "--chunk-size",
            "512",
            "--seed-dir",
            str(tmp_path / "seeds"),
            "--fuzz-time",
            "2.5",
            "--corrupt",
            "1",
            "--mutation-field",
            "ipv4.ttl",
            "--mutation-field",
            "tcp.flags",
            "--snapshot-dir",
            str(tmp_path / "snapshots"),
            "--corpus-dir",
            str(tmp_path / "corpus"),
            "--tx-firmware",
            str(tmp_path / "fw"),
            "--rx-firmware",
            str(tmp_path / "fw"),
            "--tx-kernel",
            str(tmp_path / "kernel"),
            "--rx-kernel",
            str(tmp_path / "kernel"),
            "--tx-initrd",
            str(tmp_path / "initrd"),
            "--rx-initrd",
            str(tmp_path / "initrd"),
        ]
    )
    assert code == 0
    assert len(calls) == 3
    summary = json.loads((output / "rounds-summary.json").read_text())
    assert summary["rounds_run"] == 3
    assert len(summary["retained_rounds"]) == 1
    retained = summary["retained_rounds"][0]
    assert retained["kind"] == "difference"
    assert retained["path"].startswith("round-000001-")
    assert (output / retained["path"] / "summary.json").is_file()
    seed_path = tmp_path / "seeds" / retained["seed"]
    seed_data = json.loads(seed_path.read_text())
    assert seed_data["kind"] == "difference"
    assert SeedSequence.from_json(seed_data).frames == frames
    assert added == [SeedSequence(frames)]
    assert not (output / ".current-round").exists()
    round_output = capsys.readouterr().out
    assert "broker_metrics:" not in round_output
    assert re.match(
        r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} test-proto: 开始测试 tcp\n",
        round_output,
    )
    assert "test-proto<4,512>#1, upd(status,sig): " in round_output


def test_timed_fuzz_stops_at_deadline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")
    clock = [0.0]
    fake_time = SimpleNamespace(monotonic=lambda: clock[0])
    monkeypatch.setattr(run_test, "time", fake_time)
    calls: list[Path] = []

    def fake_run(self: RunSession) -> RunResult:
        calls.append(self.config.output)
        clock[0] += 1.0
        return RunResult(
            sender=_endpoint("tx", self.config.output / "tx.log"),
            receiver=_endpoint("rx", self.config.output / "rx.log"),
            broker_log=self.config.output / "broker.jsonl.gz",
            broker_summary="",
            bytes=4,
            capture="meta",
            duration_ms=1,
            timed_out=False,
        )

    monkeypatch.setattr(RunSession, "run", fake_run)
    output = tmp_path / "out"
    code = main(
        [
            "--output",
            str(output),
            "--fuzz-time",
            "2.5",
            "--snapshot-dir",
            str(tmp_path / "snapshots"),
            "--corpus-dir",
            str(tmp_path / "corpus"),
            "--tx-firmware",
            str(tmp_path / "fw"),
            "--rx-firmware",
            str(tmp_path / "fw"),
            "--tx-kernel",
            str(tmp_path / "kernel"),
            "--rx-kernel",
            str(tmp_path / "kernel"),
            "--tx-initrd",
            str(tmp_path / "initrd"),
            "--rx-initrd",
            str(tmp_path / "initrd"),
        ]
    )
    assert code == 0
    assert len(calls) == 3
    summary = json.loads((output / "rounds-summary.json").read_text())
    assert summary["rounds_run"] == 3
    assert summary["retained_rounds"] == []
    assert not (output / ".current-round").exists()


def test_multi_round_retains_first_crash_in_crash_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")

    frames = (SeedFrame("tx", b"\x03\x04"),)

    def fake_run(self: RunSession) -> RunResult:
        (self.config.output / "rx.log").write_text(
            "[    1.000000] Kernel panic - not syncing: test\n",
            encoding="utf-8",
        )
        return RunResult(
            sender=_endpoint("tx", self.config.output / "tx.log"),
            receiver=_endpoint("rx", self.config.output / "rx.log"),
            broker_log=self.config.output / "broker.jsonl.gz",
            broker_summary="",
            bytes=4,
            capture="meta",
            duration_ms=1,
            timed_out=False,
        )

    monkeypatch.setattr(RunSession, "run", fake_run)
    monkeypatch.setattr(
        BrokerServer,
        "captured_sequence",
        lambda self: frames,
    )
    output = tmp_path / "out"
    code = main(
        [
            "--output",
            str(output),
            "--bytes",
            "4",
            "--chunk-size",
            "512",
            "--seed-dir",
            str(tmp_path / "seeds"),
            "--rounds",
            "2",
            "--snapshot-dir",
            str(tmp_path / "snapshots"),
            "--corpus-dir",
            str(tmp_path / "corpus"),
            "--tx-firmware",
            str(tmp_path / "fw"),
            "--rx-firmware",
            str(tmp_path / "fw"),
            "--tx-kernel",
            str(tmp_path / "kernel"),
            "--rx-kernel",
            str(tmp_path / "kernel"),
            "--tx-initrd",
            str(tmp_path / "initrd"),
            "--rx-initrd",
            str(tmp_path / "initrd"),
        ]
    )
    assert code == 0
    summary = json.loads((output / "rounds-summary.json").read_text())
    assert summary["rounds_run"] == 2
    assert len(summary["retained_rounds"]) == 1
    retained = summary["retained_rounds"][0]
    assert retained["kind"] == "crash"
    assert retained["path"].startswith("crashes/round-000001-")
    assert (output / retained["path"] / "summary.json").is_file()
    assert retained["seed"].startswith("crashes/tcp/4-512/")
    seed_path = tmp_path / "seeds" / retained["seed"]
    assert seed_path.is_file()
    seed_data = json.loads(seed_path.read_text())
    assert seed_data["kind"] == "crash"
    assert SeedSequence.from_json(seed_data).frames == frames


def test_early_exit_is_not_reported_as_timeout(tmp_path: Path) -> None:
    """端点提前退出时立即返回, 结果标记为失败而不是超时."""
    image = EndpointImage(
        os="linux",
        firmware=tmp_path / "firmware",
        kernel=tmp_path / "kernel",
        initrd=tmp_path / "initrd",
    )
    config = RunConfig(
        deployment=Deployment(image, image),
        output=tmp_path,
        bytes=4,
        capture="meta",
        timeout_s=5.0,
        schedule=None,
        runner=_failing_run_endpoint,
    )
    started = time.monotonic()
    result = RunSession(config).run()
    assert not result.is_success
    assert not result.timed_out
    assert time.monotonic() - started < 5.0


def test_run_config_builds_link_policy(tmp_path: Path) -> None:
    """命令行概率转换为链路策略; 全为零时不建立策略."""
    config = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--loss",
            "0.25",
            "--corrupt",
            "0.5",
            "--delay",
            "0.1",
            "--delay-ms",
            "2",
            "9",
            "--reorder",
            "0.05",
            "--duplicate",
            "0.2",
            "--policy-seed",
            "7",
        ]
    )
    policy = config.policy
    assert policy is not None
    assert policy.seed == 7
    assert policy.loss == 0.25
    assert policy.corrupt == 0.5
    assert policy.delay_ms == (2, 9)
    assert policy.reorder == 0.05
    assert policy.duplicate == 0.2
    assert policy.mutations[0].field == "frame.header"
    assert config.reorder_window == 64

    windowed = build_run_config(
        ["--output", str(tmp_path), "--reorder-window", "8"]
    )
    assert windowed.reorder_window == 8

    clean = build_run_config(["--output", str(tmp_path)])
    assert clean.policy is None


def test_run_config_carries_snapshot_dir(tmp_path: Path) -> None:
    snapshot_dir = tmp_path / "snapshots"
    config = build_run_config(
        ["--output", str(tmp_path), "--snapshot-dir", str(snapshot_dir)]
    )
    assert config.snapshot_dir == snapshot_dir


def test_run_config_builds_mutation_fields_and_spans(tmp_path: Path) -> None:
    """命令行字段列表支持单字段、跨字段区间与多种变异策略."""
    config = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--corrupt",
            "0.5",
            "--mutation-field",
            "ipv4.ttl..tcp.flags",
            "--mutation-field",
            "tcp.flags,udp.checksum",
            "--mutation-strategy",
            "invert",
        ]
    )
    policy = config.policy
    assert policy is not None
    mutations = policy.mutations
    assert [item.field for item in mutations] == [
        "ipv4.ttl",
        "tcp.flags",
        "udp.checksum",
    ]
    assert mutations[0].end_field == "tcp.flags"
    assert mutations[1].end_field is None
    assert all(item.strategy is MutationStrategy.INVERT for item in mutations)


def test_result_requires_both_endpoints(tmp_path: Path) -> None:
    result = RunResult(
        sender=_endpoint("tx", tmp_path / "tx.log"),
        receiver=_endpoint("rx", tmp_path / "rx.log"),
        broker_log=tmp_path / "broker.jsonl.gz",
        broker_summary="broker: delivered=2 dropped=0 in_flight=0",
        bytes=4,
        capture="meta",
        duration_ms=10,
        timed_out=False,
        protocol="hci",
    )

    assert result.is_success
    assert result.to_json()["frame"] == "hci"
    assert result.to_json()["is_success"] is True

    failed = RunResult(
        sender=_endpoint("tx", tmp_path / "tx.log"),
        receiver=_endpoint("rx", tmp_path / "rx.log", is_complete=False),
        broker_log=tmp_path / "broker.jsonl.gz",
        broker_summary="",
        bytes=4,
        capture="meta",
        duration_ms=10,
        timed_out=False,
    )
    assert not failed.is_success


def test_endpoint_boot_receives_result_image(
    tmp_path: Path, monkeypatch
) -> None:
    """共享与套接字端点都把结果盘镜像路径传给模拟器启动参数."""
    seen = {}

    class _FakeEmu:
        def run(self, *, timeout: float, yield_every: int = 10000) -> int:
            seen["timeout"] = timeout
            seen["yield_every"] = yield_every
            return 0

        def close(self) -> None:
            seen["closed"] = True

    def _fake_boot(image, endpoint, result_image=None):
        seen["image"] = image
        seen["endpoint"] = endpoint
        seen["result_image"] = result_image
        return _FakeEmu()

    monkeypatch.setattr(launch, "_boot", _fake_boot)
    image = EndpointImage(
        os="linux",
        firmware=tmp_path / "firmware",
        kernel=tmp_path / "kernel",
        initrd=tmp_path / "initrd",
    )
    endpoint = protocol_endpoints("tcp")[0]
    result_image = tmp_path / "tx.bin"
    launch.run_endpoint(
        launch.EndpointLaunch(
            image=image,
            endpoint=endpoint,
            timeout_s=7.0,
            result_image=result_image,
        ),
        None,
    )
    assert seen["result_image"] == result_image
    assert seen["timeout"] == 7.0
    assert seen["yield_every"] == 0
    assert seen["closed"] is True


def test_boot_args_use_full_reserved_memory_option() -> None:
    """启动参数使用完整的 --need-reserved-memory 选项名."""
    image = EndpointImage(
        os="linux",
        firmware=Path("fw.elf"),
        kernel=Path("Image"),
        initrd=Path("initrd"),
        ram_mb=512,
        bootargs="console=ttySIF0",
    )
    args = build_boot_args(image)
    assert any(arg.startswith("--need-reserved-memory=") for arg in args)
    assert not any(arg.startswith("--need-reserved-mem=") for arg in args)


def test_frame_semantic_models_cover_protocols() -> None:
    """以太网各协议与 HCI 都有对应的语义模型工厂."""
    assert set(SEMANTIC_MODELS) == set(ETH_PROTOCOLS) | {"hci"}


def test_run_config_builds_layered_timeouts(tmp_path: Path) -> None:
    config = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--ready-timeout",
            "2.5",
            "--idle-timeout",
            "3.5",
            "--semantic-timeout",
            "0.25",
        ]
    )
    assert config.ready_timeout_s == 2.5
    assert config.idle_timeout_s == 3.5
    assert config.semantic_timeout_s == 0.25


def _ready_only_run_endpoint(endpoint_launch, _link) -> None:
    """共享传输替身: 只输出就绪标记后保持空闲."""
    marker = (
        "TX interface ready"
        if endpoint_launch.endpoint.role == "tx"
        else "RX interface ready"
    )
    print(marker, flush=True)
    time.sleep(5.0)


def _silent_run_endpoint(_endpoint_launch, _link) -> None:
    """共享传输替身: 不输出就绪标记."""
    time.sleep(5.0)


def _completed_tx_run_endpoint(endpoint_launch, _link) -> None:
    """共享传输替身: 发送端输出完成标记, 接收端只输出就绪标记."""
    if endpoint_launch.endpoint.role == "tx":
        print("TX interface ready", flush=True)
        print("TX bytes=4", flush=True)
    else:
        print("RX interface ready", flush=True)
    time.sleep(5.0)


def _image_for(tmp_path: Path) -> EndpointImage:
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")
    return EndpointImage(
        os="linux",
        firmware=tmp_path / "fw",
        kernel=tmp_path / "kernel",
        initrd=tmp_path / "initrd",
    )


def test_session_waits_for_worker_round_like_process() -> None:
    """等待就绪时调用实例方法, 不要求实现继承 EndpointProcess."""
    calls: list[float] = []

    class _RoundLike:
        def wait_ready(self, timeout_s: float) -> bool:
            calls.append(timeout_s)
            return False

    session_obj = object.__new__(RunSession)
    session_obj.config = SimpleNamespace(
        ready_timeout_s=0.01,
        timeout_s=1.0,
    )
    session_obj.processes = {"tx": _RoundLike()}
    session_obj.started = time.monotonic()
    session_obj.timed_out = False
    session_obj._timeout_layer = None
    assert not session_obj._wait_test()
    assert len(calls) == 1


def test_session_ready_timeout_reports_layer(tmp_path: Path) -> None:
    image = _image_for(tmp_path)
    config = RunConfig(
        deployment=Deployment(image, image),
        output=tmp_path,
        bytes=4,
        capture="meta",
        timeout_s=5.0,
        schedule=None,
        runner=_silent_run_endpoint,
        ready_timeout_s=0.1,
        idle_timeout_s=5.0,
    )
    started = time.monotonic()
    result = RunSession(config).run()
    assert result.timed_out
    assert result.timeout_layer == "ready"
    assert time.monotonic() - started < 3.0


def test_session_idle_timeout_reports_layer(tmp_path: Path) -> None:
    image = _image_for(tmp_path)
    config = RunConfig(
        deployment=Deployment(image, image),
        output=tmp_path,
        bytes=4,
        capture="meta",
        timeout_s=5.0,
        schedule=None,
        runner=_ready_only_run_endpoint,
        ready_timeout_s=5.0,
        idle_timeout_s=0.1,
    )
    started = time.monotonic()
    result = RunSession(config).run()
    assert result.timed_out
    assert result.timeout_layer == "idle"
    assert time.monotonic() - started < 3.0


def test_session_completed_endpoint_uses_short_idle_grace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """一端完成而另一端空闲时, 空闲等待缩短为完成宽限期."""
    image = _image_for(tmp_path)
    monkeypatch.setattr(session, "COMPLETION_IDLE_GRACE_S", 0.2)
    config = RunConfig(
        deployment=Deployment(image, image),
        output=tmp_path,
        bytes=4,
        capture="meta",
        timeout_s=10.0,
        schedule=None,
        runner=_completed_tx_run_endpoint,
        ready_timeout_s=5.0,
        idle_timeout_s=5.0,
    )
    started = time.monotonic()
    result = RunSession(config).run()
    assert result.timed_out
    assert result.timeout_layer == "idle"
    assert time.monotonic() - started < 2.0


def test_session_total_timeout_reports_layer(tmp_path: Path) -> None:
    image = _image_for(tmp_path)
    config = RunConfig(
        deployment=Deployment(image, image),
        output=tmp_path,
        bytes=4,
        capture="meta",
        timeout_s=0.2,
        schedule=None,
        runner=_ready_only_run_endpoint,
        ready_timeout_s=0.0,
        idle_timeout_s=0.0,
    )
    result = RunSession(config).run()
    assert result.timed_out
    assert result.timeout_layer == "total"


def _semantic_run_endpoint(endpoint_launch, link) -> None:
    """共享传输替身: 交换 TCP 三次握手并输出完成标记."""
    syn = tcp_frame(100, 0, TCP_SYN)
    syn_ack = tcp_frame(200, 101, TCP_SYN | TCP_ACK)
    ack = tcp_frame(101, 201, TCP_ACK)
    if endpoint_launch.endpoint.role == "tx":
        print("TX interface ready", flush=True)
        link.send(syn)
        assert link.receive(2.0) == syn_ack
        link.send(ack)
        time.sleep(0.1)
        print("TX bytes=4", flush=True)
        return
    print("RX interface ready", flush=True)
    assert link.receive(2.0) == syn
    link.send(syn_ack)
    assert link.receive(2.0) == ack
    print("RX bytes=4 verify=ok", flush=True)


def test_shared_session_collects_semantic_feedback(
    tmp_path: Path,
) -> None:
    image = _image_for(tmp_path)
    config = RunConfig(
        deployment=Deployment(image, image),
        output=tmp_path,
        bytes=4,
        capture="meta",
        timeout_s=5.0,
        schedule=None,
        protocol="tcp",
        runner=_semantic_run_endpoint,
        semantic_timeout_s=1.0,
    )
    result = RunSession(config).run()
    assert result.is_success
    feedback = result.broker_metrics["feedback"]
    assert feedback.get("ok_resp", 0) >= 2


def test_run_config_marks_snapshot_only(tmp_path: Path) -> None:
    config = build_run_config(
        ["--output", str(tmp_path), "--prepare-snapshots"]
    )
    assert config.is_snapshot_only


def test_snapshot_prepare_does_not_report_test_start(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")
    monkeypatch.setattr(
        run_test,
        "prepare_snapshots",
        lambda config: True,
    )
    code = main(
        [
            "--output",
            str(tmp_path / "out"),
            "--prepare-snapshots",
            "--tx-firmware",
            str(tmp_path / "fw"),
            "--rx-firmware",
            str(tmp_path / "fw"),
            "--tx-kernel",
            str(tmp_path / "kernel"),
            "--rx-kernel",
            str(tmp_path / "kernel"),
            "--tx-initrd",
            str(tmp_path / "initrd"),
            "--rx-initrd",
            str(tmp_path / "initrd"),
        ]
    )
    assert code == 0
    assert "开始测试" not in capsys.readouterr().out


def test_prepare_snapshots_builds_result_images_and_both_roles(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    image = _image_for(tmp_path)
    snapshot_dir = tmp_path / "snapshots"
    config = RunConfig(
        deployment=Deployment(image, image),
        output=tmp_path / "out",
        bytes=1000,
        capture="meta",
        timeout_s=5.0,
        schedule=None,
        snapshot_dir=snapshot_dir,
        ready_timeout_s=2.5,
    )
    calls: list[tuple[str, Path, float | None]] = []

    def _fake_prepare(
        endpoint_launch: launch.EndpointLaunch,
        timeout_s: float | None = None,
    ) -> bool:
        calls.append(
            (
                endpoint_launch.endpoint.role,
                endpoint_launch.result_image,
                timeout_s,
            )
        )
        return True

    monkeypatch.setattr(launch, "prepare_snapshot", _fake_prepare)

    assert prepare_snapshots(config)
    assert [role for role, _path, _timeout in calls] == ["tx", "rx"]
    for role, path, timeout_s in calls:
        assert path == tmp_path / "out" / "results" / f"{role}.bin"
        assert path.stat().st_size == 1024
        assert timeout_s == 2.5


def test_prepare_snapshots_writes_loader_payload_to_fixed_disk(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = _image_for(tmp_path)
    tx_payload = tmp_path / "tx-payload"
    rx_payload = tmp_path / "rx-payload"
    tx_payload.write_bytes(b"TX-ELF")
    rx_payload.write_bytes(b"RX-ELF")
    sender = replace(base, payload=tx_payload)
    receiver = replace(base, payload=rx_payload)
    snapshot_dir = tmp_path / "snapshots"
    config = RunConfig(
        deployment=Deployment(sender, receiver),
        output=tmp_path / "out",
        bytes=1000,
        capture="meta",
        timeout_s=5.0,
        schedule=None,
        snapshot_dir=snapshot_dir,
    )
    seen: list[Path] = []
    monkeypatch.setattr(
        launch,
        "prepare_snapshot",
        lambda endpoint_launch, timeout_s=None: (
            seen.append(endpoint_launch.result_image) or True
        ),
    )

    assert prepare_snapshots(config)
    expected_base = tmp_path / "out" / "results"
    assert seen == [expected_base / "tx.bin", expected_base / "rx.bin"]
    for path, payload in zip(seen, (b"TX-ELF", b"RX-ELF")):
        assert path.stat().st_size == DISK_IMAGE_SIZE
        with path.open("rb") as stream:
            stream.seek(LOADER_CONFIG_OFFSET)
            header = stream.read(512)
            stream.seek(LOADER_PAYLOAD_OFFSET)
            data = stream.read(len(payload))
        assert header[:8] == b"PROTOINI"
        assert data == payload


def test_run_config_parses_per_entry_mutation_strategy(
    tmp_path: Path,
) -> None:
    config = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--corrupt",
            "0.5",
            "--mutation-field",
            "frame.header frame.raw:length_mismatch",
        ]
    )
    policy = config.policy
    assert policy is not None
    assert [item.field for item in policy.mutations] == [
        "frame.header",
        "frame.raw",
    ]
    assert policy.mutations[1].strategy is MutationStrategy.LENGTH_MISMATCH


def test_target_protocol_limits_mutation_fields(tmp_path: Path) -> None:
    config = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--protocol",
            "tcp",
            "--corrupt",
            "0.5",
            "--target-protocol",
            "tcp",
        ]
    )
    policy = config.policy
    assert policy is not None
    assert policy.mutations
    assert all(item.field.startswith("tcp.") for item in policy.mutations)
    assert any(item.field == "tcp.payload" for item in policy.mutations)
    assert config.target_protocol == "tcp"


def test_hci_default_mutations_use_hci_and_l2cap_fields(
    tmp_path: Path,
) -> None:
    config = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--protocol",
            "hci",
            "--corrupt",
            "0.5",
        ]
    )
    policy = config.policy
    assert policy is not None
    fields = [item.field for item in policy.mutations]
    assert "hci.handle" in fields
    assert "l2cap.signaling_code" in fields
    assert policy.mutations[-1].strategy is MutationStrategy.LENGTH_MISMATCH


def test_target_protocol_rejects_dependency_field(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="不属于目标协议"):
        build_run_config(
            [
                "--output",
                str(tmp_path),
                "--corrupt",
                "0.5",
                "--target-protocol",
                "tcp",
                "--mutation-field",
                "ipv4.ttl:invert",
            ]
        )


def test_reliable_dependencies_disables_unreliable_link_actions(
    tmp_path: Path,
) -> None:
    config = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--loss",
            "4",
            "--reorder",
            "5",
            "--duplicate",
            "9",
            "--delay",
            "7",
            "--corrupt",
            "9",
            "--target-protocol",
            "tcp",
            "--reliable-dependencies",
        ]
    )
    policy = config.policy
    assert policy is not None
    assert policy.loss == 0.0
    assert policy.reorder == 0.0
    assert policy.duplicate == 0.0
    assert policy.delay == 7.0
    assert policy.corrupt == 9.0
    assert config.is_reliable_dependencies is True


def test_adaptive_policy_builds_one_arm_per_mutation(tmp_path: Path) -> None:
    config = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--corrupt",
            "0.5",
            "--policy-mode",
            "adaptive",
            "--mutation-field",
            "tcp.flags:invert",
            "--mutation-field",
            "tcp.payload:dependent",
        ]
    )
    policy = config.policy
    assert isinstance(policy, AdaptivePolicy)
    assert policy.arm_count == 2
    assert [item.field for item in policy.mutations] == [
        "tcp.flags",
        "tcp.payload",
    ]


def test_sequence_options_wrap_policy(tmp_path: Path) -> None:
    config = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--corrupt",
            "0.5",
            "--mutation-field",
            "tcp.flags:invert",
            "--sequence-replay",
            "0.5",
            "--sequence-burst",
            "0.25",
            "--sequence-window",
            "4",
        ]
    )
    policy = config.policy
    assert isinstance(policy, SequencePolicy)
    data = policy.to_json()
    assert data["mode"] == "sequence"
    assert data["replay_probability"] == 0.5
    assert data["burst_probability"] == 0.25
    assert data["window"] == 4


def test_multi_round_runs_same_payload_in_round_directories(
    tmp_path: Path,
    monkeypatch,
) -> None:
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")
    result = RunResult(
        sender=_endpoint("tx", tmp_path / "tx.log"),
        receiver=_endpoint("rx", tmp_path / "rx.log"),
        broker_log=tmp_path / "broker.jsonl.gz",
        broker_summary="",
        bytes=4,
        capture="meta",
        duration_ms=10,
        timed_out=False,
    )
    outputs: list[Path] = []

    def fake_run(self):
        outputs.append(self.config.output)
        return result

    monkeypatch.setattr(RunSession, "run", fake_run)
    output = tmp_path / "out"
    code = main(
        [
            "--output",
            str(output),
            "--rounds",
            "2",
            "--corrupt",
            "0.5",
            "--policy-mode",
            "adaptive",
            "--mutation-field",
            "tcp.flags:invert",
            "--tx-firmware",
            str(tmp_path / "fw"),
            "--rx-firmware",
            str(tmp_path / "fw"),
            "--tx-kernel",
            str(tmp_path / "kernel"),
            "--rx-kernel",
            str(tmp_path / "kernel"),
            "--tx-initrd",
            str(tmp_path / "initrd"),
            "--rx-initrd",
            str(tmp_path / "initrd"),
        ]
    )
    assert code == 0
    assert [path.name for path in outputs] == [
        ".current-round",
        ".current-round",
    ]
    assert not (output / ".current-round").exists()
    summary = json.loads((output / "rounds-summary.json").read_text())
    assert summary["rounds_run"] == 2
    assert summary["retained_rounds"] == []


def test_seed_from_corpus_wraps_policy(tmp_path: Path) -> None:
    corpus_dir = tmp_path / "corpus"
    corpus = CoverageCorpus(corpus_dir / "corpus.json")
    corpus.record(
        {"protocol": "tcp"},
        ("token",),
        seed=1,
        sequence=(SeedFrame("tx", b"seed-frame"),),
    )
    config = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--corpus-dir",
            str(corpus_dir),
            "--seed-from-corpus",
            "--seed-probability",
            "0.5",
        ]
    )
    policy = config.policy
    assert isinstance(policy, SeedSequencePolicy)
    data = policy.to_json()
    assert data["mode"] == "seed_sequence"
    assert data["probability"] == 0.5
    assert data["sequence_frames"] == 1


def test_seed_from_corpus_rejects_empty_corpus(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="种子序列"):
        build_run_config(
            [
                "--output",
                str(tmp_path),
                "--corpus-dir",
                str(tmp_path / "empty"),
                "--seed-from-corpus",
            ]
        )


def test_seed_from_corpus_collects_then_reloads_between_rounds(
    tmp_path: Path,
) -> None:
    corpus_dir = tmp_path / "corpus"
    config = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--corpus-dir",
            str(corpus_dir),
            "--rounds",
            "2",
            "--seed-from-corpus",
        ]
    )
    policy = config.policy
    assert isinstance(policy, SeedSequencePolicy)
    assert len(policy.sequence) == 0
    corpus = CoverageCorpus(corpus_dir / "corpus.json")
    corpus.record(
        {"protocol": "tcp"},
        ("token",),
        seed=1,
        sequence=(SeedFrame("tx", b"captured"),),
    )
    policy.start_round()
    assert [item.frame for item in policy.sequence.frames] == [b"captured"]


def test_layered_policy_builds_protocol_plugins(tmp_path: Path) -> None:
    config = build_run_config(
        [
            "--output",
            str(tmp_path),
            "--corrupt",
            "0.5",
            "--policy-mode",
            "layered",
            "--target-protocol",
            "tcp",
        ]
    )
    policy = config.policy
    assert isinstance(policy, LayerMutationPolicy)
    assert [plugin.protocol for plugin in policy.plugins] == ["tcp"]
    data = policy.to_json()
    assert data["mode"] == "layered"
    assert data["plugins"][0]["protocol"] == "tcp"


def test_run_result_marks_endpoint_crash(tmp_path: Path) -> None:
    crash = CrashInfo(
        is_crash=True,
        marker="Kernel panic",
        call_trace=("net_rx_action",),
        epc="0x80001234",
        comm="swapper",
    )
    sender = EndpointResult(
        role="tx",
        os="linux",
        log_path=tmp_path / "tx.log",
        returncode=0,
        is_ready=True,
        is_complete=True,
        crash=crash,
    )
    result = RunResult(
        sender=sender,
        receiver=_endpoint("rx", tmp_path / "rx.log"),
        broker_log=tmp_path / "broker.jsonl.gz",
        broker_summary="",
        bytes=4,
        capture="meta",
        duration_ms=10,
        timed_out=False,
    )
    assert result.is_crashed
    assert not result.is_success
    data = result.to_json()
    assert data["is_crashed"] is True
    assert data["sender"]["crash"]["marker"] == "Kernel panic"


def test_broker_metrics_print_uses_vectors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")
    metrics = {
        "frames_in": 10,
        "bytes_in": 180,
        "frames_out": 10,
        "bytes_out": 178,
        "actions": {"pass": 10},
        "corrupt_positions": {"offset=0,delete=15": 2},
        "latency": {
            "count": 2,
            "min_ms": 1,
            "max_ms": 3,
            "avg_ms": 2.0,
            "p50_ms": 1,
            "p95_ms": 3,
        },
        "delivered": 10,
        "dropped": 0,
        "in_flight": 0,
    }
    result = RunResult(
        sender=_endpoint("tx", tmp_path / "tx.log"),
        receiver=_endpoint("rx", tmp_path / "rx.log"),
        broker_log=tmp_path / "broker.jsonl.gz",
        broker_summary="",
        bytes=4,
        capture="meta",
        duration_ms=10,
        timed_out=False,
        broker_metrics=metrics,
    )
    monkeypatch.setattr(RunSession, "run", lambda self: result)
    code = main(
        [
            "--output",
            str(tmp_path / "out"),
            "--tx-firmware",
            str(tmp_path / "fw"),
            "--rx-firmware",
            str(tmp_path / "fw"),
            "--tx-kernel",
            str(tmp_path / "kernel"),
            "--rx-kernel",
            str(tmp_path / "kernel"),
            "--tx-initrd",
            str(tmp_path / "initrd"),
            "--rx-initrd",
            str(tmp_path / "initrd"),
        ]
    )
    assert code == 0
    output = capsys.readouterr().out
    assert "frames(in,bytes,out,bytes): 10,180,10,178" in output
    assert "latency_ms(cnt,min,max,avg,p50,p95): 2,1,3,2.0,1,3" in output
    assert "corrupt_positions" not in output
