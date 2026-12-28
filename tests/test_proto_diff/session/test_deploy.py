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
from bsp.trig_proto.args import (
    build_launch_command,
    get_image_builder,
    launch_commands,
    parse_launch_args,
)
from bsp.trig_proto.config import (
    endpoint_platform_params,
    EndpointAddressing,
)
from bsp.trig_proto.consts import (
    FREEBSD_RESERVED_MEM_SIZE,
    UBOOT_LOAD_ADDR,
)
from bsp.trig_proto.types import LaunchOptions


def _image(os_name: str, root: Path) -> EndpointImage:
    return EndpointImage(
        os=os_name,
        firmware_path=root / "fw.elf",
        kernel_path=root / "Image",
        initrd_path=root / "initramfs.cpio.gz",
    )


def _bsd_image(os_name: str, root: Path) -> EndpointImage:
    return EndpointImage(
        os=os_name,
        firmware_path=root / "opensbi.elf",
        kernel_path=root / "u-boot.bin",
        platform=endpoint_platform_params(
            harts_num=2,
            ram_mb=1024,
            reserved_size=FREEBSD_RESERVED_MEM_SIZE,
        ),
        disk_image_path=root / "freebsd.img",
        loader_path=root / "freebsd-init-loader",
        kernel_load_addr=UBOOT_LOAD_ADDR,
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
    assert matrix[("linux", "bsd")] == "supported"
    assert matrix[("bsd", "linux")] == "supported"
    assert matrix[("bsd", "bsd")] == "supported"


def test_linux_linux_deployment_is_supported(tmp_path: Path) -> None:
    deployment = Deployment(
        _image("linux", tmp_path),
        _image("linux", tmp_path),
    )
    deployment.validate()


def test_bsd_pairs_are_supported_for_ethernet(tmp_path: Path) -> None:
    for pair in (("linux", "bsd"), ("bsd", "linux"), ("bsd", "bsd")):
        sender = (
            _bsd_image(pair[0], tmp_path)
            if pair[0] == "bsd"
            else _image(pair[0], tmp_path)
        )
        receiver = (
            _bsd_image(pair[1], tmp_path)
            if pair[1] == "bsd"
            else _image(pair[1], tmp_path)
        )
        deployment = Deployment(sender, receiver)
        deployment.validate("tcp")
        deployment.validate("eth")


def test_bsd_endpoint_rejects_non_ethernet_protocol(tmp_path: Path) -> None:
    deployment = Deployment(
        _bsd_image("bsd", tmp_path),
        _image("linux", tmp_path),
    )
    with pytest.raises(UnsupportedDeploymentError, match="不支持协议"):
        deployment.validate("hci")
    with pytest.raises(UnsupportedDeploymentError, match="不支持协议"):
        deployment.validate("ieee802154")


def test_unknown_os_is_rejected(tmp_path: Path) -> None:
    deployment = Deployment(
        _image("plan9", tmp_path),
        _image("linux", tmp_path),
    )
    with pytest.raises(UnsupportedDeploymentError, match="plan9"):
        deployment.validate("tcp")


def test_bsd_missing_inputs_report_disk_and_loader(
    tmp_path: Path,
) -> None:
    image = EndpointImage(
        os="bsd",
        firmware_path=tmp_path / "fw.elf",
        kernel_path=tmp_path / "u-boot.bin",
    )
    missing = Deployment(image, image).missing_inputs()
    assert any("根磁盘镜像" in item for item in missing)
    assert any("装载器" in item for item in missing)


def test_launch_command_carries_endpoint_paths(tmp_path: Path) -> None:
    image = _image("linux", tmp_path)
    link = tmp_path / "broker.sock"
    command = build_launch_command(image, "tx", link)
    assert command[0].endswith("python") or "python" in command[0]
    assert str(image.kernel_path) in command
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
    sender, receiver = launch_commands(deployment, tmp_path / "broker.sock")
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


def test_bsd_launch_command_carries_disk_loader_and_payload(
    tmp_path: Path,
) -> None:
    image = EndpointImage(
        os="bsd",
        firmware_path=tmp_path / "opensbi.elf",
        kernel_path=tmp_path / "u-boot.bin",
        disk_image_path=tmp_path / "freebsd.img",
        loader_path=tmp_path / "freebsd-init-loader",
        payload_path=tmp_path / "payload",
    )
    command = build_launch_command(image, "rx", tmp_path / "broker.sock")
    assert command[command.index("--os") + 1] == "bsd"
    assert command[command.index("--disk") + 1] == str(image.disk_image_path)
    assert command[command.index("--loader") + 1] == str(image.loader_path)
    assert command[command.index("--payload") + 1] == str(image.payload_path)
    assert "--initrd" not in command
    assert "--bootargs" not in command


def test_bsd_boot_args_load_uboot_and_root_disk(tmp_path: Path) -> None:
    image = _bsd_image("bsd", tmp_path)
    result = tmp_path / "result.bin"
    args = get_image_builder(image.os).boot_arguments(image, result)
    assert args[0] == str(image.firmware_path)
    assert args[args.index("--kernel") + 1] == (
        f"{image.kernel_path}:0x80200000"
    )
    assert args[args.index("--disk") + 1] == str(image.disk_image_path)
    assert (
        "--need-reserved-memory=0x80000000:0x200000:firmware:firmware" in args
    )
    assert "--harts=2" in args
    assert "--initrd" not in args
    assert not any(item.startswith("--bootargs") for item in args)


def test_nonstandard_kernel_load_addr_drives_network_ranges(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    image = EndpointImage(
        os="linux",
        firmware_path=tmp_path / "fw.elf",
        kernel_path=tmp_path / "Image",
        symbols_path=tmp_path / "vmlinux",
        kernel_load_addr=0x9000_0000,
    )
    monkeypatch.setattr(
        "bsp.trig_proto.types.network_symbol_offsets",
        lambda _path: "100 200\n400 500\n",
    )
    ranges = image.network_ranges()
    assert [(item.base_addr, item.size) for item in ranges] == [
        (0x9000_0100, 0x100),
        (0x9000_0400, 0x100),
    ]
    args = get_image_builder("linux").boot_arguments(image)
    assert args[args.index("--kernel") + 1] == (
        f"{image.kernel_path}:0x90000000"
    )
