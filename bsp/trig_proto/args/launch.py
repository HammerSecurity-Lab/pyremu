# SPDX-LICENSE-IDENTIFIER: MIT
"""端点启动命令行解析与启动参数构造."""

from __future__ import annotations

import argparse
from dataclasses import replace
from pathlib import Path
import sys

from bsp.trig_proto.args.endpoint import get_image_builder
from bsp.trig_proto.config import (
    EndpointAddressing,
    format_mac,
    parse_mac,
    protocol_endpoints,
)
from bsp.trig_proto.consts import PROTOCOLS, SUPPORTED_OS
from bsp.trig_proto.deploy import Deployment
from bsp.trig_proto.types import (
    EndpointImage,
    EndpointLaunch,
    LaunchOptions,
    LaunchPaths,
)


def _build_launch_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="boot one network endpoint")
    parser.add_argument("--role", choices=("tx", "rx"), default="tx")
    parser.add_argument("--os", choices=SUPPORTED_OS, default="linux")
    parser.add_argument("--protocol", choices=PROTOCOLS, default="tcp")
    parser.add_argument("--firmware", type=Path, default=None)
    parser.add_argument("--kernel", type=Path, default=None)
    parser.add_argument("--initrd", type=Path, default=None)
    parser.add_argument("--disk", type=Path, default=None)
    parser.add_argument("--loader", type=Path, default=None)
    parser.add_argument("--payload", type=Path, default=None)
    parser.add_argument("--ram-mb", type=int, default=None)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--link", type=Path, default=None)
    parser.add_argument("--bootargs", default=None)
    parser.add_argument("--mac", default=None, help="覆盖端点 MAC 地址")
    parser.add_argument(
        "--result-image",
        type=Path,
        default=None,
        help="端点写入载荷结果的块设备镜像",
    )
    parser.add_argument(
        "--snapshot-dir",
        type=Path,
        default=None,
        help="端点启动快照缓存目录",
    )
    parser.add_argument(
        "--trace-output",
        type=Path,
        default=None,
        help="基本块执行轨迹导出路径",
    )
    return parser


ParsedLaunch = tuple[EndpointLaunch, Path | None]
EndpointCommands = tuple[list[str], list[str]]


def parse_launch_args(
    argv: list[str] | None = None,
) -> ParsedLaunch:
    """解析启动单个端点的命令行参数."""
    parser = _build_launch_parser()
    args = parser.parse_args(argv)
    builder = get_image_builder(args.os)
    try:
        builder.validate_launch_inputs(args.initrd, args.disk, args.loader)
    except ValueError as exc:
        parser.error(str(exc))
    builder.firmware_path = args.firmware or builder.firmware_path
    builder.kernel_path = args.kernel or builder.kernel_path
    if builder.initrd_path is not None:
        builder.initrd_path = args.initrd or builder.initrd_path
    if builder.disk_image_path is not None:
        builder.disk_image_path = args.disk or builder.disk_image_path
    if builder.loader_path is not None:
        builder.loader_path = args.loader or builder.loader_path
    builder.payload_path = args.payload
    if args.bootargs is not None:
        builder.bootargs = args.bootargs
    if args.ram_mb is not None:
        builder.set_ram_size(args.ram_mb << 20)
    image = builder.build()
    endpoint = next(
        item
        for item in protocol_endpoints(args.protocol)
        if item.role == args.role
    )
    if args.mac is not None:
        endpoint = replace(endpoint, mac=parse_mac(args.mac))
    endpoint_launch = EndpointLaunch(
        image,
        endpoint,
        timeout_s=args.timeout,
        protocol=args.protocol,
        result_image=args.result_image,
        snapshot_dir=args.snapshot_dir,
        trace_path=args.trace_output,
    )
    return endpoint_launch, args.link


def build_launch_command(
    image: EndpointImage,
    role: str,
    link: Path,
    options: LaunchOptions | None = None,
) -> list[str]:
    """构造启动一个端点的命令."""
    options = options or LaunchOptions()
    addresses = options.addressing or EndpointAddressing()
    command = [
        sys.executable,
        "-u",
        "-m",
        "bsp.trig_proto.launch",
        "--role",
        role,
        "--os",
        image.os,
        "--protocol",
        options.protocol,
        "--mac",
        format_mac(addresses.mac_for(role)),
        "--firmware",
        str(image.firmware_path),
        "--kernel",
        str(image.kernel_path),
        "--ram-mb",
        str(image.platform.ram.size >> 20),
        "--link",
        str(link),
    ]
    if image.initrd_path is not None:
        command.extend(["--initrd", str(image.initrd_path)])
    if image.disk_image_path is not None:
        command.extend(["--disk", str(image.disk_image_path)])
    if image.loader_path is not None:
        command.extend(["--loader", str(image.loader_path)])
    if image.payload_path is not None:
        command.extend(["--payload", str(image.payload_path)])
    if image.bootargs:
        command.extend(["--bootargs", image.bootargs])
    if options.result_image is not None:
        command.extend(["--result-image", str(options.result_image)])
    if options.snapshot_dir is not None:
        command.extend(["--snapshot-dir", str(options.snapshot_dir)])
    if options.trace_path is not None:
        command.extend(["--trace-output", str(options.trace_path)])
    return command


def launch_commands(
    deployment: Deployment,
    link: Path,
    protocol: str = "tcp",
    addressing: EndpointAddressing | None = None,
    paths: LaunchPaths | None = None,
) -> EndpointCommands:
    """返回发送端与接收端的启动命令; 组合不受支持时抛出异常."""
    deployment.validate(protocol)
    addresses = addressing or EndpointAddressing()
    launch_paths = paths or LaunchPaths()
    sender, receiver = (
        build_launch_command(
            image,
            role,
            link,
            LaunchOptions(
                protocol=protocol,
                addressing=addresses,
                result_image=launch_paths.result_images.get(role),
                snapshot_dir=launch_paths.snapshot_dir,
                trace_path=launch_paths.trace_paths.get(role),
            ),
        )
        for role, image in (
            ("tx", deployment.sender),
            ("rx", deployment.receiver),
        )
    )
    return sender, receiver
