"""网络组件部署矩阵与端点配置的用例."""

from __future__ import annotations

from pathlib import Path

import pytest

from bsp.trig_proto import (
    default_endpoints,
    Deployment,
    deployment_matrix,
    endpoint_platform,
    EndpointImage,
    UnsupportedDeploymentError,
)
from bsp.trig_proto.args import parse_launch_args
from bsp.trig_proto.config import EndpointAddressing
from bsp.trig_proto.deploy import build_launch_command
from bsp.trig_proto.types import LaunchOptions


def _image(os_name: str, root: Path) -> EndpointImage:
    return EndpointImage(
        os=os_name,
        firmware=root / "fw.elf",
        kernel=root / "Image",
        initrd=root / "initramfs.cpio.gz",
    )


def test_default_endpoints_build_platform() -> None:
    tx, rx = default_endpoints()
    assert tx.role == "tx"
    assert rx.role == "rx"
    assert tx.mac != rx.mac
    config = endpoint_platform(tx)
    net0 = config.periph.slot_named("net0")
    net1 = config.periph.slot_named("net1")
    assert net0.base == tx.base
    assert net0.irq == tx.irq
    assert net0.option("mac") == tx.mac
    assert net1.base == 0


def test_deployment_matrix_covers_four_pairs() -> None:
    matrix = deployment_matrix()
    assert matrix[("linux", "linux")] == "supported"
    assert matrix[("linux", "bsd")] == "unsupported"
    assert matrix[("bsd", "linux")] == "unsupported"
    assert matrix[("bsd", "bsd")] == "unsupported"


def test_linux_linux_deployment_is_supported(tmp_path: Path) -> None:
    deployment = Deployment(
        _image("linux", tmp_path),
        _image("linux", tmp_path),
    )
    deployment.validate()


def test_bsd_pairs_are_rejected(tmp_path: Path) -> None:
    for pair in (("linux", "bsd"), ("bsd", "linux"), ("bsd", "bsd")):
        deployment = Deployment(
            _image(pair[0], tmp_path),
            _image(pair[1], tmp_path),
        )
        with pytest.raises(UnsupportedDeploymentError, match="FreeBSD"):
            deployment.validate()


def test_launch_command_carries_endpoint_paths(tmp_path: Path) -> None:
    image = _image("linux", tmp_path)
    link = tmp_path / "broker.sock"
    command = build_launch_command(image, "tx", link)
    assert command[0].endswith("python") or "python" in command[0]
    assert str(image.kernel) in command
    assert str(link) in command
    assert command[command.index("--role") + 1] == "tx"


def test_launch_command_uses_module_entry(tmp_path: Path) -> None:
    image = _image("linux", tmp_path)
    command = build_launch_command(image, "tx", tmp_path / "broker.sock")
    assert command[1:4] == ["-u", "-m", "bsp.trig_proto.launch"]


def test_launch_command_carries_custom_mac(tmp_path: Path) -> None:
    image = _image("linux", tmp_path)
    addressing = EndpointAddressing(
        tx_mac=bytes.fromhex("020000000011"),
        rx_mac=bytes.fromhex("020000000022"),
        tx_ip="10.1.0.1",
        rx_ip="10.2.0.2",
        netmask="255.255.0.0",
    )
    options = LaunchOptions(protocol="ipv6", addressing=addressing)
    sender = build_launch_command(
        image, "tx", tmp_path / "broker.sock", options
    )
    receiver = build_launch_command(
        image, "rx", tmp_path / "broker.sock", options
    )
    assert sender[sender.index("--mac") + 1] == "02:00:00:00:00:11"
    assert receiver[receiver.index("--mac") + 1] == "02:00:00:00:00:22"
    assert sender[sender.index("--protocol") + 1] == "ipv6"
    assert receiver[receiver.index("--link") + 1] == str(
        tmp_path / "broker.sock"
    )


def test_launch_command_carries_snapshot_dir(tmp_path: Path) -> None:
    image = _image("linux", tmp_path)
    snapshot_dir = tmp_path / "snapshots"
    options = LaunchOptions(snapshot_dir=snapshot_dir)

    command = build_launch_command(
        image,
        "tx",
        tmp_path / "broker.sock",
        options,
    )

    index = command.index("--snapshot-dir")
    assert command[index + 1] == str(snapshot_dir)


def test_launch_command_carries_trace_output(tmp_path: Path) -> None:
    image = _image("linux", tmp_path)
    trace_path = tmp_path / "traces" / "tx.trace"
    command = build_launch_command(
        image,
        "tx",
        tmp_path / "broker.sock",
        LaunchOptions(trace_path=trace_path),
    )
    index = command.index("--trace-output")
    assert command[index + 1] == str(trace_path)


def test_linux_launch_commands_use_roles(tmp_path: Path) -> None:
    deployment = Deployment(
        _image("linux", tmp_path),
        _image("linux", tmp_path),
    )
    sender, receiver = deployment.launch_commands(tmp_path / "broker.sock")
    assert sender[sender.index("--role") + 1] == "tx"
    assert receiver[receiver.index("--role") + 1] == "rx"
    assert sender[sender.index("--link") + 1] == str(tmp_path / "broker.sock")


def test_parse_launch_args_sets_trace_output(tmp_path: Path) -> None:
    trace_path = tmp_path / "traces" / "rx.trace"
    endpoint_launch, link = parse_launch_args(
        [
            "--role",
            "rx",
            "--initrd",
            str(tmp_path / "initrd"),
            "--trace-output",
            str(trace_path),
        ]
    )
    assert link is None
    assert endpoint_launch.trace_path == trace_path
