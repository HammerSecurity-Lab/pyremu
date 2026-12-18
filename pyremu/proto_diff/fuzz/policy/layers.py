# SPDX-LICENSE-IDENTIFIER: MIT
"""协议层堆叠变异策略: 按报文出现的协议层加权选择变异对象."""

from __future__ import annotations

from dataclasses import dataclass
import random

from pyremu.proto_diff.event_log import FrameRecord, Patch
from pyremu.proto_diff.frame_link.semantics import SemanticFeedback
from pyremu.proto_diff.fuzz.fields import field_locator
from pyremu.proto_diff.fuzz.mutation import MutationRequest
from pyremu.proto_diff.fuzz.policy.decision import LinkDecision
from pyremu.proto_diff.fuzz.policy.source import PolicyHooks, PolicySource
from pyremu.utils.rand import seeded_rng

_MAX_FRAME_LAYERS = 4096


@dataclass(frozen=True, slots=True)
class LayerPlugin:
    """一个协议层的识别与变异插件."""

    protocol: str
    fields: tuple[str, ...]
    mutations: tuple[MutationRequest, ...]

    def matches(self, frame: bytes) -> bool:
        """报文是否包含该协议层的任一已登记字段."""
        for path in self.fields:
            locator = field_locator(path)
            if locator is not None and locator(frame) is not None:
                return True
        return False

    def mutate(
        self,
        frame: bytes,
        rng: random.Random,
    ) -> tuple[Patch, ...]:
        """从该层当前可定位的变异请求中选择一项施加."""
        available = [
            request
            for request in self.mutations
            if self._can_resolve(frame, request)
        ]
        if not available:
            return ()
        start = rng.randrange(len(available))
        for offset in range(len(available)):
            request = available[(start + offset) % len(available)]
            patches = request.mutate_all(frame, rng)
            if patches:
                return patches
        return ()

    @staticmethod
    def _can_resolve(
        frame: bytes,
        request: MutationRequest,
    ) -> bool:
        locator = field_locator(request.field)
        if locator is None or locator(frame) is None:
            return False
        if request.end_field is None:
            return True
        end_locator = field_locator(request.end_field)
        return end_locator is not None and end_locator(frame) is not None


class LayerMutationPolicy(PolicyHooks):
    """在单个报文中按协议层权重选择变异层, 并允许跳过变异.

    每个协议插件负责识别该层是否存在以及生成该层的字段编辑. 权重由
    反馈与记录覆盖出现新签名时提高; ``skip_weight`` 表示保持原报文的
    权重, 对应 BLuEMan 中 ``w_x`` 的语义.
    """

    def __init__(
        self,
        base: PolicySource,
        plugins: tuple[LayerPlugin, ...],
        *,
        skip_weight: float = 1.0,
    ) -> None:
        if not plugins:
            raise ValueError("至少需要一个协议层插件")
        if skip_weight < 0.0:
            raise ValueError("skip_weight 必须为非负数")
        self._base = base
        self._plugins = plugins
        self._skip_weight = skip_weight
        self._weights = [1.0 for _ in plugins]
        self._rewards = [0 for _ in plugins]
        self._pulls = [0 for _ in plugins]
        self._seen_feedback: set[tuple] = set()
        self._seen_records: set[str] = set()
        self._seen_blocks: set[str] = set()
        self._frame_layers: dict[tuple[str, int], int] = {}
        self._active_layer: int | None = None
        self._round_layers: set[int] = set()

    @property
    def seed(self) -> int:
        return self._base.seed

    @property
    def plugins(self) -> tuple[LayerPlugin, ...]:
        return self._plugins

    @property
    def weights(self) -> tuple[float, ...]:
        return tuple(self._weights)

    @property
    def rewards(self) -> tuple[int, ...]:
        return tuple(self._rewards)

    @property
    def mutations(self) -> tuple[MutationRequest, ...]:
        return tuple(
            request for plugin in self._plugins for request in plugin.mutations
        )

    def start_round(self) -> None:
        self._frame_layers.clear()
        self._active_layer = None
        self._round_layers.clear()
        self._base.start_round()

    def event_for(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None:
        decision = self._base.event_for(direction, index, frame)
        if decision is None or decision.action != "corrupt":
            return decision
        candidates = [
            position
            for position, plugin in enumerate(self._plugins)
            if plugin.matches(frame)
        ]
        if not candidates:
            return None
        rng = seeded_rng(self.seed, direction, index, "layer")
        chosen = self._choose_layer(candidates, rng)
        if chosen is None:
            return None
        self._pulls[chosen] += 1
        patches = self._plugins[chosen].mutate(frame, rng)
        if not patches:
            return None
        self._frame_layers[(direction, index)] = chosen
        self._active_layer = chosen
        self._round_layers.add(chosen)
        if len(self._frame_layers) > _MAX_FRAME_LAYERS:
            oldest = next(iter(self._frame_layers))
            del self._frame_layers[oldest]
        return LinkDecision(
            "corrupt",
            patches=patches,
            delay_ms=decision.delay_ms,
        )

    def observe(
        self,
        direction: str,
        index: int,
        frame: bytes,
        records: tuple,
    ) -> None:
        self._base.observe(direction, index, frame, records)
        layer = self._frame_layers.get((direction, index))
        self._active_layer = layer
        if layer is None:
            return
        is_novel = False
        for record in records:
            for token in self._record_tokens(record):
                if token not in self._seen_records:
                    self._seen_records.add(token)
                    is_novel = True
        if is_novel:
            self._reward(layer)

    def on_feedback(self, feedback: SemanticFeedback) -> None:
        self._base.on_feedback(feedback)
        signature = (
            feedback.protocol,
            feedback.kind.value,
            feedback.rule,
            feedback.fields,
        )
        if signature in self._seen_feedback:
            return
        self._seen_feedback.add(signature)
        layer = self._feedback_layer(feedback)
        if layer is not None:
            self._reward(layer)

    def on_block_coverage(self, tokens: frozenset[str]) -> None:
        """按新一轮基本块覆盖奖励本轮实际变异过的协议层."""
        novel = tokens - self._seen_blocks
        if not novel:
            return
        self._seen_blocks.update(novel)
        rewarded = self._round_layers or (
            {self._active_layer} if self._active_layer is not None else set()
        )
        for layer in rewarded:
            self._reward(layer)

    def to_json(self) -> dict:
        base_json = self._base.to_json()
        return {
            "mode": "layered",
            "seed": self.seed,
            "skip_weight": self._skip_weight,
            "plugins": [
                {
                    "protocol": plugin.protocol,
                    "fields": list(plugin.fields),
                    "mutations": [
                        request.to_json() for request in plugin.mutations
                    ],
                    "weight": self._weights[position],
                    "rewards": self._rewards[position],
                    "pulls": self._pulls[position],
                }
                for position, plugin in enumerate(self._plugins)
            ],
            "block_coverage": len(self._seen_blocks),
            "base": base_json,
        }

    def _choose_layer(
        self,
        candidates: list[int],
        rng: random.Random,
    ) -> int | None:
        weights = [self._weights[position] for position in candidates]
        total = sum(weights) + self._skip_weight
        if total <= 0.0:
            return None
        unit = rng.random() * total
        cumulative = 0.0
        for position, weight in zip(candidates, weights):
            cumulative += weight
            if unit < cumulative:
                return position
        return None

    def _feedback_layer(self, feedback: SemanticFeedback) -> int | None:
        if (
            feedback.request_direction is not None
            and feedback.request_frame is not None
        ):
            layer = self._frame_layers.get(
                (feedback.request_direction, feedback.request_frame)
            )
            if layer is not None:
                return layer
        return self._active_layer

    def _reward(self, layer: int) -> None:
        self._rewards[layer] += 1
        self._weights[layer] = 1.0 + float(self._rewards[layer])

    @staticmethod
    def _record_tokens(record: FrameRecord):
        yield f"action:{record.action}"
        for patch in record.patches:
            yield f"patch:{patch.operation or 'unknown'}"
        if record.output is not None:
            yield from LayerMutationPolicy._flatten_tokens("", record.output)

    @staticmethod
    def _flatten_tokens(prefix: str, value):
        if isinstance(value, dict):
            for key in sorted(value):
                child = f"{prefix}.{key}" if prefix else str(key)
                yield from LayerMutationPolicy._flatten_tokens(
                    child, value[key]
                )
            return
        if isinstance(value, list):
            if not value:
                yield f"{prefix}=empty"
                return
            yield f"{prefix}=count:{min(len(value), 16)}"
            for index, item in enumerate(value[:16]):
                yield from LayerMutationPolicy._flatten_tokens(
                    f"{prefix}[{index}]", item
                )
            return
        if isinstance(value, bool):
            yield f"{prefix}={value}"
        elif isinstance(value, str):
            yield f"{prefix}={'text' if len(value) > 64 else value}"
        elif isinstance(value, int):
            token = value if -1 <= value <= 255 else "large"
            yield f"{prefix}={token}"
        else:
            yield f"{prefix}=other"


__all__ = ["LayerMutationPolicy", "LayerPlugin"]
