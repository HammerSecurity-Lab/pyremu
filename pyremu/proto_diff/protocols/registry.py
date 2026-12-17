# SPDX-LICENSE-IDENTIFIER: MIT
"""帧类型到协议解析、归一化、语义模型与比较器的注册表."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from types import ModuleType

from pyremu.proto_diff.compare import Comparator, StrictComparator
from pyremu.proto_diff.frame_link.semantics import SemanticModel
from pyremu.proto_diff.packet import FrameParser
from pyremu.proto_diff.protocols import (
    ble,
    eth,
    ieee802154,
    lorawan,
    rfid,
)
from pyremu.proto_diff.trace import TraceNormalizer
from pyremu.utils.wrapper import raise_as


@dataclass(frozen=True)
class FrameProfile:
    """一种帧类型对应的协议模块与解析器工厂."""

    module: ModuleType
    parser_factory: Callable[[], FrameParser]

    def parser(self) -> FrameParser:
        """创建该帧类型的解析器."""
        return self.parser_factory()

    def normalizers(
        self,
        include_semantics: bool = False,
    ) -> tuple[TraceNormalizer, ...]:
        """返回该帧类型的轨迹归一化器."""
        result = tuple(self.module.default_normalizers())
        if include_semantics:
            extra = getattr(
                self.module,
                "default_semantic_normalizers",
                None,
            )
            if extra is not None:
                result += tuple(extra())
        return result

    def semantic_model(self) -> SemanticModel:
        """返回该帧类型的语义模型; 未提供时抛出 ValueError."""
        factory = getattr(
            self.module,
            "default_semantic_model",
            None,
        )
        if factory is None:
            raise ValueError("当前帧类型没有可用的语义模型")
        return factory()

    def comparators(self, profile: str) -> dict[str, Comparator]:
        """按比较模式返回该帧类型的比较器."""
        if profile == "semantic":
            return dict(self.module.default_comparators())
        return {
            name: StrictComparator(name)
            for name in self.module.default_comparators()
        }


FRAME_PROFILES: dict[str, FrameProfile] = {
    "eth": FrameProfile(eth, eth.default_frame_parser),
    "ble": FrameProfile(ble, ble.default_frame_parser),
    "ble-tun": FrameProfile(ble, ble.default_tunnel_parser),
    "ieee802154": FrameProfile(
        ieee802154,
        ieee802154.default_frame_parser,
    ),
    "lorawan": FrameProfile(lorawan, lorawan.default_frame_parser),
    "rfid": FrameProfile(rfid, rfid.default_frame_parser),
}
FRAME_CHOICES = tuple(FRAME_PROFILES)


def frame_profile(frame: str) -> FrameProfile:
    """按名称返回帧类型对应的协议配置."""
    with raise_as(KeyError, ValueError(f"未知帧类型: {frame}")):
        return FRAME_PROFILES[frame]


__all__ = [
    "FRAME_CHOICES",
    "FRAME_PROFILES",
    "FrameProfile",
    "frame_profile",
]
