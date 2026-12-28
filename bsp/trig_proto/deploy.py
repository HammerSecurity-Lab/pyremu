"""部署矩阵与端点映像校验."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from bsp.trig_proto.consts import ETH_PROTOCOLS, PROTOCOLS, SUPPORTED_OS
from bsp.trig_proto.errors import UnsupportedDeploymentError
from bsp.trig_proto.types import EndpointImage
from pyremu.basic_types import StrPair, StrValues

InputRequirement = tuple[Path | None, str]
InputRequirements = tuple[InputRequirement, ...]
DeploymentMatrix = dict[StrPair, str]


class OsProfile:
    """端点操作系统的部署属性与必需输入."""

    protocols: StrValues

    def required_inputs(
        self,
        image: EndpointImage,
    ) -> InputRequirements:
        raise NotImplementedError


class LinuxProfile(OsProfile):
    protocols = PROTOCOLS

    def required_inputs(
        self,
        image: EndpointImage,
    ) -> InputRequirements:
        return ((image.initrd_path, "initramfs"),)


class FreeBsdProfile(OsProfile):
    protocols = ETH_PROTOCOLS

    def required_inputs(
        self,
        image: EndpointImage,
    ) -> InputRequirements:
        return (
            (image.disk_image_path, "根磁盘镜像"),
            (image.loader_path, "装载器"),
        )


OS_PROFILES: dict[str, OsProfile] = {
    "linux": LinuxProfile(),
    "bsd": FreeBsdProfile(),
}


@dataclass(frozen=True, slots=True)
class Deployment:
    """发送端与接收端的组合."""

    sender: EndpointImage
    receiver: EndpointImage

    @property
    def pair(self) -> StrPair:
        return self.sender.os, self.receiver.os

    def validate(self, protocol: str | None = None) -> None:
        """校验操作系统组合与协议是否具备引导路径."""
        pair = self.pair
        profiles: list[OsProfile] = []
        for os_name in pair:
            profile = OS_PROFILES.get(os_name)
            if profile is not None:
                profiles.append(profile)
                continue
            raise UnsupportedDeploymentError(
                f"不支持的端点操作系统: {os_name}; "
                f"可用取值: {', '.join(SUPPORTED_OS)}"
            )
        if protocol is None:
            return
        for profile in profiles:
            if protocol in profile.protocols:
                continue
            raise UnsupportedDeploymentError(
                f"部署组合 {pair[0]} -> {pair[1]} 不支持协议 {protocol}: "
                f"端点只支持 {', '.join(profile.protocols)}"
            )

    def missing_inputs(self) -> list[str]:
        """返回部署映像中缺失的输入文件."""
        self.validate()
        missing: list[str] = []
        for image in (self.sender, self.receiver):
            profile = OS_PROFILES[image.os]
            paths = [image.firmware_path, image.kernel_path]
            if image.payload_path is not None:
                paths.append(image.payload_path)
            for path, label in profile.required_inputs(image):
                if path is None:
                    missing.append(f"{image.os}: {label}未指定")
                else:
                    paths.append(path)
            missing.extend(str(path) for path in paths if not path.is_file())
        return missing


def deployment_matrix() -> DeploymentMatrix:
    """返回全部已支持的操作系统组合及其状态."""
    return {
        (sender, receiver): "supported"
        for sender in SUPPORTED_OS
        for receiver in SUPPORTED_OS
    }
