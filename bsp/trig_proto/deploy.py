"""三种部署情形的描述、校验与 Linux 启动命令构造.

Linux 与 Linux 的部署默认由共享内存链路连接两个端点与 Broker; 选择套接字
传输时经 ``launch.py`` 的 ``--link`` 连接 Broker 的 Unix 套接字. FreeBSD
目前没有可引导镜像与 pyremu 引导路径, 因此涉及 BSD 的组合在校验阶段直接
拒绝, 不伪造运行结果.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import sys

from bsp.trig_proto.config import EndpointAddressing, format_mac
from bsp.trig_proto.errors import UnsupportedDeploymentError
from bsp.trig_proto.types import EndpointImage, LaunchOptions
from pyremu import configs_gen


@dataclass(frozen=True, slots=True)
class LaunchPaths:
    """启动端点时使用的可写产物路径与快照目录."""

    result_images: dict[str, Path] = field(default_factory=dict)
    trace_paths: dict[str, Path] = field(default_factory=dict)
    snapshot_dir: Path | None = None


@dataclass(frozen=True, slots=True)
class Deployment:
    """发送端与接收端的组合."""

    sender: EndpointImage
    receiver: EndpointImage

    @property
    def pair(self) -> tuple[str, str]:
        return self.sender.os, self.receiver.os

    def validate(self) -> None:
        """拒绝当前无引导路径的组合."""
        pair = self.pair
        if pair == ("linux", "linux"):
            return
        raise UnsupportedDeploymentError(
            f"部署组合 {pair[0]} -> {pair[1]} 尚不受支持: "
            "缺少 FreeBSD 端点载荷与 trig_proto 的 FreeBSD 引导路径; "
            "当前仅支持 Linux -> Linux"
        )

    def missing_inputs(self) -> list[str]:
        """返回部署映像中缺失的输入文件."""
        images = (self.sender, self.receiver)
        missing: list[str] = []
        for image in images:
            paths = [image.firmware, image.kernel, image.initrd]
            if image.payload is not None:
                paths.append(image.payload)
            missing.extend(str(path) for path in paths if not path.is_file())
        return missing

    def launch_commands(
        self,
        link: Path,
        protocol: str = "tcp",
        addressing: EndpointAddressing | None = None,
        paths: LaunchPaths | None = None,
    ) -> tuple[list[str], list[str]]:
        """返回发送端与接收端的启动命令; 组合不受支持时抛出异常."""
        self.validate()
        addresses = addressing or EndpointAddressing()
        launch_paths = paths or LaunchPaths()
        return (
            build_launch_command(
                self.sender,
                "tx",
                link,
                LaunchOptions(
                    protocol=protocol,
                    addressing=addresses,
                    result_image=launch_paths.result_images.get("tx"),
                    snapshot_dir=launch_paths.snapshot_dir,
                    trace_path=launch_paths.trace_paths.get("tx"),
                ),
            ),
            build_launch_command(
                self.receiver,
                "rx",
                link,
                LaunchOptions(
                    protocol=protocol,
                    addressing=addresses,
                    result_image=launch_paths.result_images.get("rx"),
                    snapshot_dir=launch_paths.snapshot_dir,
                    trace_path=launch_paths.trace_paths.get("rx"),
                ),
            ),
        )


def deployment_matrix() -> dict[tuple[str, str], str]:
    """返回已考虑的组合及其状态."""
    return {
        ("linux", "linux"): "supported",
        ("linux", "bsd"): "unsupported",
        ("bsd", "linux"): "unsupported",
        ("bsd", "bsd"): "unsupported",
    }


def build_boot_args(
    image: EndpointImage,
    result_image: Path | None = None,
) -> list[str]:
    """构造端点模拟器启动参数."""
    arguments = [
        str(image.firmware),
        "--kernel",
        str(image.kernel),
        "--initrd",
        str(image.initrd),
        f"--ram-base=0x{configs_gen.RAM_BASE:x}",
        f"--ram-size={image.ram_mb}M",
        f"--rom-base=0x{configs_gen.ROM_BASE:x}",
        f"--rom-size=0x{configs_gen.ROM_SIZE:x}",
        "--fdt-addr=-1",
        "--harts=1",
        f"--need-reserved-memory="
        f"0x{configs_gen.FW_RESERVED_MEM_BASE:x}:"
        f"0x{configs_gen.FW_RESERVED_MEM_SIZE:x}:firmware:firmware",
        f"--bootargs={image.bootargs}",
    ]
    if result_image is not None:
        arguments.extend(["--disk", str(result_image)])
    return arguments


def build_launch_command(
    image: EndpointImage,
    role: str,
    link: Path,
    options: LaunchOptions | None = None,
) -> list[str]:
    """构造启动一个 Linux 端点的命令."""
    options = options or LaunchOptions()
    addresses = options.addressing or EndpointAddressing()
    command = [
        sys.executable,
        "-u",
        "-m",
        "bsp.trig_proto.launch",
        "--role",
        role,
        "--protocol",
        options.protocol,
        "--mac",
        format_mac(addresses.mac_for(role)),
        "--firmware",
        str(image.firmware),
        "--kernel",
        str(image.kernel),
        "--initrd",
        str(image.initrd),
        "--ram-mb",
        str(image.ram_mb),
        "--link",
        str(link),
        "--bootargs",
        image.bootargs,
    ]
    if options.result_image is not None:
        command.extend(["--result-image", str(options.result_image)])
    if options.snapshot_dir is not None:
        command.extend(["--snapshot-dir", str(options.snapshot_dir)])
    if options.trace_path is not None:
        command.extend(["--trace-output", str(options.trace_path)])
    return command
