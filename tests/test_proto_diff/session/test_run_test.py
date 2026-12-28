"""协议栈传输测试入口与结果汇总的用例."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import re
import threading
import time
from types import SimpleNamespace

import pytest

from bsp.trig_proto import launch
from bsp.trig_proto.args import get_image_builder, parse_launch_args
from bsp.trig_proto.config import (
    default_endpoints,
    DISK_IMAGE_SIZE,
    endpoint_platform_params,
    EndpointAddressing,
    ETH_PROTOCOLS,
    format_mac,
    LOADER_CONFIG_OFFSET,
    LOADER_PAYLOAD_OFFSET,
    parse_mac,
    protocol_endpoints,
    PROTOCOLS,
)
from bsp.trig_proto.deploy import Deployment
from bsp.trig_proto.prepare import prepare_snapshots
from bsp.trig_proto.run_test import build_run_config, dispatch, fuzz, main
from bsp.trig_proto.session import (
    deadlines,
    FRAME_PARSERS,
    RunSession,
    SEMANTIC_MODELS,
)
from bsp.trig_proto.types import (
    BrokerResult,
    CrashInfo,
    EndpointImage,
    EndpointResult,
    RunConfig,
    RunPaths,
    RunResult,
    TimeoutConfig,
    TransportConfig,
)
from pyremu.basic_types import AddrRangeSet
from pyremu.proto_diff.broker import BrokerServer
from pyremu.proto_diff.event_log import EventLogWriter, FrameRecord
from pyremu.proto_diff.fuzz.corpus import CoverageCorpus, CoverageSet
from pyremu.proto_diff.fuzz.mutation import MutationStrategy
from pyremu.proto_diff.fuzz.policy import (
    AdaptivePolicy,
    GuidedPolicy,
    LayerMutationPolicy,
    SeedSequencePolicy,
    SequencePolicy,
)
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrame, SeedSequence
from pyremu.proto_diff.ops import (
    Action,
    Patch,
)
from pyremu.proto_diff.protocols.tcp.frames import tcp_frame
from pyremu.trace import (
    BlockTraceArchive,
    BlockTraceData,
    BlockTraceRecord,
)
from tests.test_proto_diff.helpers import (
    TCP_ACK,
    TCP_SYN,
)


@pytest.fixture(autouse=True)
def _disable_network_filter(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        EndpointImage,
        "network_ranges",
        lambda self: AddrRangeSet(),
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


def _write_attribution_round(output: Path, round_number: int) -> BrokerResult:
    results = output / "results"
    results.mkdir(parents=True, exist_ok=True)
    (results / "tx.bin").write_bytes(b"ab")
    (results / "rx.bin").write_bytes(b"ab")
    trace = RunPaths(output).trace_path("tx")
    trace.parent.mkdir(parents=True, exist_ok=True)
    records = [BlockTraceRecord(0x8000_0000, 0x10, 0)]
    if round_number >= 2:
        records.append(BlockTraceRecord(0x8000_0010, 0x10, 0))
    BlockTraceArchive(trace).save(BlockTraceData(records=tuple(records)))
    writer = EventLogWriter(
        output / "broker.jsonl.gz",
        run_id=f"round-{round_number}",
    )
    patch = Patch(
        offset=22,
        delete=1,
        insert=b"\x01",
        operation="set",
        field="ipv4.ttl",
    )
    record = FrameRecord(
        direction="tx->rx",
        frame=1,
        action="corrupt",
        input={"status": "ok"},
        output={"status": "ok", "ipv4": {"ttl": 1}},
        patches=(patch,),
    )
    writer.write(record)
    writer.close()
    mutation = record.to_mutation_record()
    return BrokerResult(
        log_path=output / "broker.jsonl.gz",
        summary="",
        mutations=() if mutation is None else (mutation,),
    )


def test_bsd_pair_without_images_reports_missing_inputs(capsys) -> None:
    code = main(["--tx-os", "bsd"])
    assert code == 2
    assert "缺少测试输入" in capsys.readouterr().err


def test_bsd_pair_rejects_non_ethernet_protocol(capsys) -> None:
    code = main(["--tx-os", "bsd", "--protocol", "hci"])
    assert code == 2
    assert "不支持协议" in capsys.readouterr().err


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
    assert config.deployment.sender.initrd_path.name == (
        "initramfs-loader.cpio.gz"
    )
    assert config.deployment.receiver.initrd_path.name == (
        "initramfs-loader.cpio.gz"
    )
    assert config.deployment.sender.payload_path.name == (
        "init-tx-1048576-65536-tcp"
    )
    assert config.deployment.receiver.payload_path.name == (
        "init-rx-1048576-65536-tcp"
    )


def test_config_selects_protocol_images() -> None:
    """协议决定默认 initramfs 的文件名."""
    for protocol in ("hci", "tcp", "udp", "ipv4", "ipv6", "eth"):
        config = build_run_config(["--protocol", protocol, "--bytes", "4096"])
        assert config.transport.protocol == protocol
        chunk_size = {
            "tcp": 65536,
            "hci": 512,
            "ieee802154": 64,
        }.get(protocol, 1400)
        assert config.deployment.sender.initrd_path.name == (
            "initramfs-loader.cpio.gz"
        )
        assert config.deployment.sender.payload_path.name == (
            f"init-tx-4096-{chunk_size}-{protocol}"
        )
        assert config.deployment.receiver.payload_path.name == (
            f"init-rx-4096-{chunk_size}-{protocol}"
        )


def test_chunk_size_selects_initrd_and_config() -> None:
    config = build_run_config(
        ["--protocol", "ipv6", "--bytes", "4096", "--chunk-size", "512"]
    )
    assert config.transport.chunk_size == 512
    assert config.deployment.sender.initrd_path.name == (
        "initramfs-loader.cpio.gz"
    )
    assert config.deployment.sender.payload_path.name == (
        "init-tx-4096-512-ipv6"
    )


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
    assert config.transport.addressing == EndpointAddressing(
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
        firmware_path=tmp_path / "firmware",
        kernel_path=tmp_path / "kernel",
        initrd_path=tmp_path / "initrd",
    )
    config = RunConfig(
        deployment=Deployment(image, image),
        paths=RunPaths(
            output=tmp_path,
        ),
        transport=TransportConfig(
            payload_bytes=total_bytes,
            capture="meta",
            runner=_fake_run_endpoint,
            schedule=None,
        ),
        timeouts=TimeoutConfig(
            timeout_s=5.0,
        ),
    )

    result = RunSession(config).run()

    assert result.is_success
    assert result.mode == "shared"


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
        broker=BrokerResult(
            log_path=tmp_path / "broker.jsonl.gz",
            summary="",
        ),
        payload_bytes=4,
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
        broker=BrokerResult(
            log_path=tmp_path / "broker.jsonl.gz",
            summary="",
        ),
        payload_bytes=4,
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
    corpus_file = corpus_dir / CoverageCorpus.FILENAME
    corpus_file.write_text("old-corpus")

    def fake_run(self: RunSession) -> RunResult:
        out = self.config.paths.output
        (out / "tx.log").write_text("new")
        (out / "nested").mkdir()
        (out / "nested" / "rx.log").write_text("new")
        assert self.config.paths.snapshot_dir is not None
        (self.config.paths.snapshot_dir / "new.snap").write_text("new")
        disks = self.config.paths.snapshot_dir / "disks"
        disks.mkdir()
        (disks / "tx.bin").write_text("new")
        assert self.config.paths.corpus_dir is not None
        corpus_tmp = self.config.paths.corpus_dir / "corpus.tmp"
        corpus_tmp.write_text("new")
        corpus_tmp.replace(
            self.config.paths.corpus_dir / CoverageCorpus.FILENAME
        )
        crashes = self.config.paths.corpus_dir / "crashes"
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
        calls.append(self.config.paths.output)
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
    assert config.deployment.sender.platform.ram.size == 128 << 20
    assert config.deployment.receiver.platform.ram.size == 128 << 20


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
    assert config.fuzz.fuzz_time_s == 5.0
    assert isinstance(config.transport.policy, GuidedPolicy)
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
    assert isinstance(layered.transport.policy, LayerMutationPolicy)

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
    assert isinstance(adaptive.transport.policy, AdaptivePolicy)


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
    policy = config.transport.policy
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
    monkeypatch.setattr(fuzz, "time", fake_time)
    output = tmp_path / "out"
    calls: list[Path] = []

    def fake_run(self: RunSession) -> RunResult:
        calls.append(self.config.paths.output)
        clock[0] += 1.0
        results = self.config.paths.output / "results"
        results.mkdir(parents=True, exist_ok=True)
        (results / "tx.bin").write_bytes(b"abcdefgh")
        readable = b"cdefghij" if len(calls) == 1 else b"abcdefgh"
        (results / "rx.bin").write_bytes(readable)
        return RunResult(
            sender=_endpoint("tx", self.config.paths.output / "tx.log"),
            receiver=_endpoint("rx", self.config.paths.output / "rx.log"),
            broker=BrokerResult(
                log_path=self.config.paths.output / "broker.jsonl.gz",
                summary="",
            ),
            payload_bytes=4,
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
    retained_dir = output / retained["path"]
    assert (retained_dir / "summary.json").is_file()
    assert (retained_dir / "results" / "tx.bin").stat().st_size == 4
    assert (retained_dir / "results" / "rx.bin").stat().st_size == 4
    seed_path = retained_dir / "seed-sequence.json"
    assert seed_path.is_file()
    seed_data = json.loads(seed_path.read_text())
    assert seed_data["frames"] == [
        {item.direction: item.frame.hex()} for item in frames
    ]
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


def test_timed_fuzz_suppresses_semantic_only_update_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")
    clock = [0.0]
    fake_time = SimpleNamespace(monotonic=lambda: clock[0])
    monkeypatch.setattr(fuzz, "time", fake_time)
    coverage_updates = []
    original_on_block_coverage = RunConfig.on_block_coverage

    def record_coverage(self: RunConfig, update) -> None:
        coverage_updates.append(update)
        original_on_block_coverage(self, update)

    monkeypatch.setattr(
        RunConfig,
        "on_block_coverage",
        record_coverage,
    )

    def fake_run(self: RunSession) -> RunResult:
        clock[0] += 1.0
        output = self.config.paths.output
        results = output / "results"
        results.mkdir(parents=True, exist_ok=True)
        (results / "tx.bin").write_bytes(b"ab")
        (results / "rx.bin").write_bytes(b"ab")
        trace = RunPaths(output).trace_path("tx")
        trace.parent.mkdir(parents=True, exist_ok=True)
        BlockTraceArchive(trace).save(
            BlockTraceData(records=(BlockTraceRecord(0x8000_0000, 0x10, 0),))
        )
        return RunResult(
            sender=_endpoint("tx", output / "tx.log"),
            receiver=_endpoint("rx", output / "rx.log"),
            broker=BrokerResult(
                log_path=output / "broker.jsonl.gz",
                summary="",
                metrics={
                    "feedback": {
                        "invalid_response": 1,
                        "unexp_resp": 1,
                    },
                    "actions": {"drop": 2},
                },
            ),
            payload_bytes=4,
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
            "--bytes",
            "4",
            "--chunk-size",
            "512",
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
    assert "upd(status,sig):" not in capsys.readouterr().out
    assert len(coverage_updates) == 3
    assert any(update.blocks for update in coverage_updates)
    summary = json.loads((output / "rounds-summary.json").read_text())
    assert summary["rounds_run"] == 3
    assert len(summary["closure"]) == 1
    assert len(summary["retained_rounds"]) == 1
    assert summary["retained_rounds"][0]["kind"] == "semantic"
    attribution = json.loads(
        (output / "coverage-attribution.json").read_text(encoding="utf-8")
    )
    assert attribution["covered_block_count"] == 1
    assert [entry["round"] for entry in attribution["entries"]] == [1]


def test_rounds_writes_coverage_attribution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")
    calls: list[Path] = []

    def fake_run(self: RunSession) -> RunResult:
        output = self.config.paths.output
        calls.append(output)
        broker = _write_attribution_round(output, len(calls))
        return RunResult(
            sender=_endpoint("tx", output / "tx.log"),
            receiver=_endpoint("rx", output / "rx.log"),
            broker=broker,
            payload_bytes=4,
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
            "--bytes",
            "4",
            "--chunk-size",
            "512",
            "--rounds",
            "3",
            "--corrupt",
            "1",
            "--policy-mode",
            "layered",
            "--mutation-field",
            "ipv4.ttl",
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
    data = json.loads(
        (output / "coverage-attribution.json").read_text(encoding="utf-8")
    )
    entries = data["entries"]
    assert [entry["round"] for entry in entries] == [1, 2]
    assert entries[0]["policy"]["mode"] == "layered"
    assert entries[0]["policy"]["focus_phase"] == "start"
    assert entries[0]["fields"] == ["ipv4.ttl"]
    assert entries[0]["operations"] == ["set"]
    assert entries[0]["mutations"][0]["outcome"] == {
        "status": "ok",
        "field_count": 1,
    }
    assert entries[1]["blocks"] == ["0x0000000080000010"]
    assert entries[1]["edges"] == {
        "0x0000000080000000": "0x0000000080000010"
    }
    assert data["covered_block_count"] == 2
    assert data["covered_transition_count"] == 1


def test_single_round_keeps_output_on_semantic_anomaly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")

    def fake_run(self: RunSession) -> RunResult:
        output = self.config.paths.output
        output.mkdir(parents=True, exist_ok=True)
        (output / "tx.log").write_text("TX interface ready\n")
        (output / "rx.log").write_text("RX interface ready\n")
        return RunResult(
            sender=_endpoint("tx", output / "tx.log"),
            receiver=_endpoint("rx", output / "rx.log"),
            broker=BrokerResult(
                log_path=output / "broker.jsonl.gz",
                summary="",
                metrics={"feedback": {"miss_resp": 1}},
            ),
            payload_bytes=4,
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
            "--bytes",
            "4",
            "--chunk-size",
            "512",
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
    assert (output / "summary.json").is_file()


def test_timed_fuzz_stops_at_deadline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")
    clock = [0.0]
    fake_time = SimpleNamespace(monotonic=lambda: clock[0])
    monkeypatch.setattr(fuzz, "time", fake_time)
    calls: list[Path] = []

    def fake_run(self: RunSession) -> RunResult:
        calls.append(self.config.paths.output)
        clock[0] += 1.0
        return RunResult(
            sender=_endpoint("tx", self.config.paths.output / "tx.log"),
            receiver=_endpoint("rx", self.config.paths.output / "rx.log"),
            broker=BrokerResult(
                log_path=self.config.paths.output / "broker.jsonl.gz",
                summary="",
            ),
            payload_bytes=4,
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
        (self.config.paths.output / "rx.log").write_text(
            "[    1.000000] Kernel panic - not syncing: test\n",
            encoding="utf-8",
        )
        return RunResult(
            sender=_endpoint("tx", self.config.paths.output / "tx.log"),
            receiver=_endpoint("rx", self.config.paths.output / "rx.log"),
            broker=BrokerResult(
                log_path=self.config.paths.output / "broker.jsonl.gz",
                summary="",
            ),
            payload_bytes=4,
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
    seed_path = output / retained["path"] / "seed-sequence.json"
    assert seed_path.is_file()
    seed_data = json.loads(seed_path.read_text())
    assert seed_data["frames"] == [
        {item.direction: item.frame.hex()} for item in frames
    ]
    assert SeedSequence.from_json(seed_data).frames == frames


def test_early_exit_is_not_reported_as_timeout(tmp_path: Path) -> None:
    """端点提前退出时立即返回, 结果标记为失败而不是超时."""
    image = EndpointImage(
        os="linux",
        firmware_path=tmp_path / "firmware",
        kernel_path=tmp_path / "kernel",
        initrd_path=tmp_path / "initrd",
    )
    config = RunConfig(
        deployment=Deployment(image, image),
        paths=RunPaths(
            output=tmp_path,
        ),
        transport=TransportConfig(
            payload_bytes=4,
            capture="meta",
            runner=_failing_run_endpoint,
            schedule=None,
        ),
        timeouts=TimeoutConfig(
            timeout_s=5.0,
        ),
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
    policy = config.transport.policy
    assert policy is not None
    assert policy.seed == 7
    assert policy.loss == 0.25
    assert policy.corrupt == 0.5
    assert policy.delay_ms == (2, 9)
    assert policy.reorder == 0.05
    assert policy.duplicate == 0.2
    assert policy.mutations[0].field == "frame.header"
    assert config.transport.reorder_window == 64

    windowed = build_run_config(
        ["--output", str(tmp_path), "--reorder-window", "8"]
    )
    assert windowed.transport.reorder_window == 8

    clean = build_run_config(["--output", str(tmp_path)])
    assert clean.transport.policy is None


def test_run_config_carries_snapshot_dir(tmp_path: Path) -> None:
    snapshot_dir = tmp_path / "snapshots"
    config = build_run_config(
        ["--output", str(tmp_path), "--snapshot-dir", str(snapshot_dir)]
    )
    assert config.paths.snapshot_dir == snapshot_dir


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
    policy = config.transport.policy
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
        broker=BrokerResult(
            log_path=tmp_path / "broker.jsonl.gz",
            summary="broker: delivered=2 dropped=0 in_flight=0",
        ),
        payload_bytes=4,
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
        broker=BrokerResult(
            log_path=tmp_path / "broker.jsonl.gz",
            summary="",
        ),
        payload_bytes=4,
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
        firmware_path=tmp_path / "firmware",
        kernel_path=tmp_path / "kernel",
        initrd_path=tmp_path / "initrd",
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
        firmware_path=Path("fw.elf"),
        kernel_path=Path("Image"),
        initrd_path=Path("initrd"),
        platform=endpoint_platform_params(ram_mb=512),
        bootargs="console=ttySIF0",
    )
    args = get_image_builder(image.os).boot_arguments(image)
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
    assert config.timeouts.ready_timeout_s == 2.5
    assert config.timeouts.idle_timeout_s == 3.5
    assert config.timeouts.semantic_timeout_s == 0.25


def _ready_only_run_endpoint(endpoint_launch, _link) -> None:
    """共享传输替身: 只输出就绪标记后保持空闲."""
    marker = (
        "TX interface ready"
        if endpoint_launch.endpoint.role == "tx"
        else "RX interface ready"
    )
    print(marker, flush=True)
    threading.Event().wait()


def _silent_run_endpoint(_endpoint_launch, _link) -> None:
    """共享传输替身: 不输出就绪标记."""
    threading.Event().wait()


def _completed_tx_run_endpoint(endpoint_launch, _link) -> None:
    """共享传输替身: 发送端输出完成标记, 接收端只输出就绪标记."""
    if endpoint_launch.endpoint.role == "tx":
        print("TX interface ready", flush=True)
        print("TX bytes=4", flush=True)
    else:
        print("RX interface ready", flush=True)
    threading.Event().wait()


def _crash_during_ready_endpoint(endpoint_launch, _link) -> None:
    """接收端输出内核崩溃, 发送端保持未就绪."""
    if endpoint_launch.endpoint.role == "rx":
        print("RX interface ready", flush=True)
        print("[    1.000] Kernel panic - not syncing: test", flush=True)
    threading.Event().wait()


def _crash_after_complete_endpoint(endpoint_launch, _link) -> None:
    """两端完成标记之后接收端输出内核崩溃."""
    if endpoint_launch.endpoint.role == "tx":
        print("TX interface ready", flush=True)
        print("TX bytes=4", flush=True)
    else:
        print("RX interface ready", flush=True)
        print("RX bytes=4 verify=ok", flush=True)
        threading.Event().wait(0.1)
        print("[    1.000] Kernel panic - not syncing: test", flush=True)
    threading.Event().wait()


def _image_for(tmp_path: Path) -> EndpointImage:
    for name in ("fw", "kernel", "initrd"):
        (tmp_path / name).write_text("x")
    return EndpointImage(
        os="linux",
        firmware_path=tmp_path / "fw",
        kernel_path=tmp_path / "kernel",
        initrd_path=tmp_path / "initrd",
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
        timeouts=TimeoutConfig(timeout_s=1.0, ready_timeout_s=0.01)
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
        paths=RunPaths(
            output=tmp_path,
        ),
        transport=TransportConfig(
            payload_bytes=4,
            capture="meta",
            runner=_silent_run_endpoint,
            schedule=None,
        ),
        timeouts=TimeoutConfig(
            timeout_s=5.0,
            ready_timeout_s=0.1,
            idle_timeout_s=5.0,
        ),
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
        paths=RunPaths(
            output=tmp_path,
        ),
        transport=TransportConfig(
            payload_bytes=4,
            capture="meta",
            runner=_ready_only_run_endpoint,
            schedule=None,
        ),
        timeouts=TimeoutConfig(
            timeout_s=5.0,
            ready_timeout_s=5.0,
            idle_timeout_s=0.1,
        ),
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
    monkeypatch.setattr(deadlines, "COMPLETION_IDLE_GRACE_S", 0.2)
    config = RunConfig(
        deployment=Deployment(image, image),
        paths=RunPaths(
            output=tmp_path,
        ),
        transport=TransportConfig(
            payload_bytes=4,
            capture="meta",
            runner=_completed_tx_run_endpoint,
            schedule=None,
        ),
        timeouts=TimeoutConfig(
            timeout_s=10.0,
            ready_timeout_s=5.0,
            idle_timeout_s=5.0,
        ),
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
        paths=RunPaths(
            output=tmp_path,
        ),
        transport=TransportConfig(
            payload_bytes=4,
            capture="meta",
            runner=_ready_only_run_endpoint,
            schedule=None,
        ),
        timeouts=TimeoutConfig(
            timeout_s=0.2,
            ready_timeout_s=0.0,
            idle_timeout_s=0.0,
        ),
    )
    result = RunSession(config).run()
    assert result.timed_out
    assert result.timeout_layer == "total"


def test_session_stops_early_on_kernel_crash_during_ready(
    tmp_path: Path,
) -> None:
    image = _image_for(tmp_path)
    config = RunConfig(
        deployment=Deployment(image, image),
        paths=RunPaths(output=tmp_path),
        transport=TransportConfig(
            payload_bytes=4,
            runner=_crash_during_ready_endpoint,
        ),
        timeouts=TimeoutConfig(
            timeout_s=5.0,
            ready_timeout_s=5.0,
            idle_timeout_s=5.0,
        ),
    )
    started = time.monotonic()
    result = RunSession(config).run()
    assert result.is_crashed
    assert not result.timed_out
    assert time.monotonic() - started < 2.0


def test_session_stops_early_on_kernel_crash_after_complete(
    tmp_path: Path,
) -> None:
    image = _image_for(tmp_path)
    config = RunConfig(
        deployment=Deployment(image, image),
        paths=RunPaths(output=tmp_path),
        transport=TransportConfig(
            payload_bytes=4,
            runner=_crash_after_complete_endpoint,
        ),
        timeouts=TimeoutConfig(
            timeout_s=5.0,
            ready_timeout_s=5.0,
            idle_timeout_s=5.0,
        ),
    )
    started = time.monotonic()
    result = RunSession(config).run()
    assert result.is_crashed
    assert not result.timed_out
    assert time.monotonic() - started < 2.0


def test_idle_timeout_waits_for_scheduled_broker_wake() -> None:
    wake_at = time.monotonic() + 0.2

    def pending_state() -> dict:
        if time.monotonic() < wake_at:
            return {
                "pending_incoming": 0,
                "in_flight": 1,
                "queued_bytes": 0,
                "next_wake_ms": int(wake_at * 1000),
                "is_drained": False,
            }
        return {
            "pending_incoming": 0,
            "in_flight": 0,
            "queued_bytes": 0,
            "next_wake_ms": None,
            "is_drained": True,
        }

    session_obj = object.__new__(RunSession)
    session_obj.config = SimpleNamespace(
        timeouts=TimeoutConfig(timeout_s=1.0, idle_timeout_s=0.05)
    )
    session_obj.processes = {
        "tx": SimpleNamespace(
            is_complete=False,
            is_exited=False,
            crash_info=None,
        )
    }
    session_obj._result_images = {}
    session_obj.broker = SimpleNamespace(
        activity_count=lambda: 0,
        pending_state=pending_state,
    )
    session_obj.timed_out = False
    session_obj._timeout_layer = None
    started = time.monotonic()
    assert not session_obj._wait_completion(started + 1.0)
    elapsed = time.monotonic() - started
    assert elapsed >= 0.18
    assert session_obj.timed_out
    assert session_obj._timeout_layer == "idle"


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
        threading.Event().wait(0.1)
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
        paths=RunPaths(
            output=tmp_path,
        ),
        transport=TransportConfig(
            payload_bytes=4,
            capture="meta",
            protocol="tcp",
            runner=_semantic_run_endpoint,
            schedule=None,
        ),
        timeouts=TimeoutConfig(
            timeout_s=5.0,
            semantic_timeout_s=1.0,
        ),
    )
    result = RunSession(config).run()
    assert result.is_success
    feedback = result.broker.metrics["feedback"]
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
        dispatch,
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
        paths=RunPaths(
            output=tmp_path / "out",
            snapshot_dir=snapshot_dir,
        ),
        transport=TransportConfig(
            payload_bytes=1000,
            capture="meta",
            schedule=None,
        ),
        timeouts=TimeoutConfig(
            timeout_s=5.0,
            ready_timeout_s=2.5,
        ),
    )
    calls: list[tuple[str, Path, float | None, int]] = []

    def _fake_prepare(
        endpoint_launch: launch.EndpointLaunch,
        timeout_s: float | None = None,
    ) -> bool:
        path = endpoint_launch.result_image
        calls.append(
            (
                endpoint_launch.endpoint.role,
                path,
                timeout_s,
                path.stat().st_size,
            )
        )
        return True

    monkeypatch.setattr(launch, "prepare_snapshot", _fake_prepare)

    assert prepare_snapshots(config)
    assert [role for role, _path, _timeout, _size in calls] == ["tx", "rx"]
    for role, path, timeout_s, size in calls:
        assert path.name == f"{role}.bin"
        assert path.parent != tmp_path / "out" / "results"
        assert size == 1024
        assert timeout_s == 2.5
        assert not path.exists()
    assert not (tmp_path / "out" / "results").exists()


def test_prepare_snapshots_writes_loader_payload_to_fixed_disk(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = _image_for(tmp_path)
    tx_payload = tmp_path / "tx-payload"
    rx_payload = tmp_path / "rx-payload"
    tx_payload.write_bytes(b"TX-ELF")
    rx_payload.write_bytes(b"RX-ELF")
    sender = replace(base, payload_path=tx_payload)
    receiver = replace(base, payload_path=rx_payload)
    snapshot_dir = tmp_path / "snapshots"
    config = RunConfig(
        deployment=Deployment(sender, receiver),
        paths=RunPaths(
            output=tmp_path / "out",
            snapshot_dir=snapshot_dir,
        ),
        transport=TransportConfig(
            payload_bytes=1000,
            capture="meta",
            schedule=None,
        ),
        timeouts=TimeoutConfig(
            timeout_s=5.0,
        ),
    )
    seen: list[tuple[Path, int, bytes, bytes]] = []

    def _fake_prepare(
        endpoint_launch: launch.EndpointLaunch,
        timeout_s: float | None = None,
    ) -> bool:
        del timeout_s
        path = endpoint_launch.result_image
        with path.open("rb") as stream:
            stream.seek(LOADER_CONFIG_OFFSET)
            header = stream.read(512)
            stream.seek(LOADER_PAYLOAD_OFFSET)
            data = stream.read(16)
        seen.append((path, path.stat().st_size, header, data))
        return True

    monkeypatch.setattr(launch, "prepare_snapshot", _fake_prepare)

    assert prepare_snapshots(config)
    assert [path.name for path, _size, _header, _data in seen] == [
        "tx.bin",
        "rx.bin",
    ]
    for path, size, header, data in seen:
        assert path.parent != tmp_path / "out" / "results"
        assert size == DISK_IMAGE_SIZE
        assert header[:8] == b"PROTOINI"
        assert data.startswith(b"TX-ELF") or data.startswith(b"RX-ELF")
        assert not path.exists()
    assert not (tmp_path / "out" / "results").exists()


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
    policy = config.transport.policy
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
    policy = config.transport.policy
    assert policy is not None
    assert policy.mutations
    assert all(item.field.startswith("tcp.") for item in policy.mutations)
    assert any(item.field == "tcp.payload" for item in policy.mutations)
    assert config.fuzz.target_protocol == "tcp"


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
    policy = config.transport.policy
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
    policy = config.transport.policy
    assert policy is not None
    assert policy.loss == 0.0
    assert policy.reorder == 0.0
    assert policy.duplicate == 0.0
    assert policy.delay == 7.0
    assert policy.corrupt == 9.0
    assert config.fuzz.is_reliable_dependencies is True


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
    policy = config.transport.policy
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
    policy = config.transport.policy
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
        broker=BrokerResult(
            log_path=tmp_path / "broker.jsonl.gz",
            summary="",
        ),
        payload_bytes=4,
        capture="meta",
        duration_ms=10,
        timed_out=False,
    )
    outputs: list[Path] = []

    def fake_run(self):
        outputs.append(self.config.paths.output)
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
    corpus = CoverageCorpus(corpus_dir / CoverageCorpus.FILENAME)
    corpus.record(
        {"protocol": "tcp"},
        CoverageSet(actions={Action.PASS}),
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
    policy = config.transport.policy
    assert isinstance(policy, SeedSequencePolicy)
    data = policy.to_json()
    assert data["mode"] == "seed_sequence"
    assert data["weights"]["seed"] == 0.5
    assert data["weights"]["delegate"] == 0.5
    assert data["frames"] == 1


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
    policy = config.transport.policy
    assert isinstance(policy, SeedSequencePolicy)
    assert len(policy.sequence) == 0
    corpus = CoverageCorpus(corpus_dir / CoverageCorpus.FILENAME)
    corpus.record(
        {"protocol": "tcp"},
        CoverageSet(actions={Action.PASS}),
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
    policy = config.transport.policy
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
        broker=BrokerResult(
            log_path=tmp_path / "broker.jsonl.gz",
            summary="",
        ),
        payload_bytes=4,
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
        broker=BrokerResult(
            log_path=tmp_path / "broker.jsonl.gz",
            summary="",
            metrics=metrics,
        ),
        payload_bytes=4,
        capture="meta",
        duration_ms=10,
        timed_out=False,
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


def test_bsd_endpoint_image_uses_freebsd_defaults(tmp_path: Path) -> None:
    config = build_run_config(["--output", str(tmp_path), "--tx-os", "bsd"])
    sender = config.deployment.sender
    assert sender.os == "bsd"
    assert sender.disk_image_path is not None
    assert sender.disk_image_path.name == "freebsd-proto.img"
    assert sender.loader_path is not None
    assert sender.loader_path.name == "freebsd-init-loader"
    assert sender.kernel_path.name == "u-boot.bin"
    assert sender.initrd_path is None
    assert sender.platform.ram.size == 1024 << 20
    assert sender.payload_path is not None
    assert sender.payload_path.name.endswith("-bsd")
    assert config.deployment.receiver.os == "linux"
    assert config.deployment.receiver.initrd_path is not None


def test_bsd_launch_args_parse_endpoint_images(tmp_path: Path) -> None:
    endpoint_launch, link = parse_launch_args(
        [
            "--role",
            "tx",
            "--os",
            "bsd",
            "--disk",
            str(tmp_path / "freebsd.img"),
            "--loader",
            str(tmp_path / "loader"),
        ]
    )
    assert link is None
    image = endpoint_launch.image
    assert image.os == "bsd"
    assert image.initrd_path is None
    assert image.disk_image_path == tmp_path / "freebsd.img"
    assert image.loader_path == tmp_path / "loader"
    assert image.platform.ram.size == 1024 << 20
    assert image.bootargs == ""
