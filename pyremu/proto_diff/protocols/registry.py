# SPDX-LICENSE-IDENTIFIER: MIT
"""帧类型到协议解析、归一化、语义模型与比较器的注册表."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from pyremu.proto_diff.differential.compare import StrictComparator
from pyremu.proto_diff.protocols import (
    ble,
    eth,
    ieee802154,
    lorawan,
    rfid,
)
from pyremu.proto_diff.types import (
    Comparator,
    FrameParser,
    SemanticModel,
    TraceNormalizers,
)
from pyremu.utils.wrapper import raise_as


@dataclass(frozen=True, slots=True)
class FrameProfile:
    """一种帧类型对应的解析、归一化、语义模型与比较器工厂."""

    parser_factory: Callable[[], FrameParser]
    normalizer_factory: Callable[[], TraceNormalizers]
    comparator_factory: Callable[[], dict[str, Comparator]]
    semantic_model_factory: Callable[[int | None], SemanticModel] | None = None
    semantic_normalizer_factory: (
        Callable[[int | None], TraceNormalizers] | None
    ) = None

    def parser(self) -> FrameParser:
        """创建该帧类型的解析器."""
        return self.parser_factory()

    def normalizers(
        self,
        include_semantics: bool = False,
        semantic_timeout_ms: int | None = None,
    ) -> TraceNormalizers:
        """返回该帧类型的轨迹归一化器."""
        result = tuple(self.normalizer_factory())
        if include_semantics and self.semantic_normalizer_factory is not None:
            result += tuple(
                self.semantic_normalizer_factory(semantic_timeout_ms)
            )
        return result

    def semantic_model(self) -> SemanticModel:
        """返回该帧类型的语义模型; 未提供时抛出 ValueError."""
        if self.semantic_model_factory is None:
            raise ValueError("当前帧类型没有可用的语义模型")
        return self.semantic_model_factory(None)

    def comparators(self, profile: str) -> dict[str, Comparator]:
        """按比较模式返回该帧类型的比较器."""
        comparators = self.comparator_factory()
        if profile == "semantic":
            return dict(comparators)
        return {name: StrictComparator(name) for name in comparators}


FRAME_PROFILES: dict[str, FrameProfile] = {
    "eth": FrameProfile(
        parser_factory=eth.default_frame_parser,
        normalizer_factory=eth.default_normalizers,
        comparator_factory=eth.default_comparators,
        semantic_model_factory=eth.default_semantic_model,
        semantic_normalizer_factory=eth.default_semantic_normalizers,
    ),
    "ble": FrameProfile(
        parser_factory=ble.default_frame_parser,
        normalizer_factory=ble.default_normalizers,
        comparator_factory=ble.default_comparators,
        semantic_model_factory=ble.default_semantic_model,
        semantic_normalizer_factory=ble.default_semantic_normalizers,
    ),
    "ble-tun": FrameProfile(
        parser_factory=ble.default_tunnel_parser,
        normalizer_factory=ble.default_normalizers,
        comparator_factory=ble.default_comparators,
        semantic_model_factory=ble.default_semantic_model,
        semantic_normalizer_factory=ble.default_semantic_normalizers,
    ),
    "ieee802154": FrameProfile(
        parser_factory=ieee802154.default_frame_parser,
        normalizer_factory=ieee802154.default_normalizers,
        comparator_factory=ieee802154.default_comparators,
    ),
    "lorawan": FrameProfile(
        parser_factory=lorawan.default_frame_parser,
        normalizer_factory=lorawan.default_normalizers,
        comparator_factory=lorawan.default_comparators,
    ),
    "rfid": FrameProfile(
        parser_factory=rfid.default_frame_parser,
        normalizer_factory=rfid.default_normalizers,
        comparator_factory=rfid.default_comparators,
    ),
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
