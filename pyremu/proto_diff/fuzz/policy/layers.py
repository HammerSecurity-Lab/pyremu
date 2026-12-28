# SPDX-LICENSE-IDENTIFIER: MIT
"""协议层堆叠变异策略: 按报文出现的协议层加权选择变异对象."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
import random

from pyremu.basic_types import (
    Counter,
    FloatValues,
    IntPair,
    IntValues,
    StrPair,
    StrValues,
)
from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.fuzz.fields import field_locator, protocol_present
from pyremu.proto_diff.fuzz.mutation import (
    MutationRequest,
    MutationRequests,
)
from pyremu.proto_diff.fuzz.outcome import parse_outcome, ParseOutcome
from pyremu.proto_diff.fuzz.phase import (
    frame_phase,
    phase_patches,
)
from pyremu.proto_diff.fuzz.policy.source import (
    LinkDecision,
    PolicyHooks,
    PolicySource,
)
from pyremu.proto_diff.fuzz.seed_sequence import SeedFrame, SeedSequence
from pyremu.proto_diff.ops import apply_patches, Patch, Patches
from pyremu.proto_diff.protocols.tcp.phase import is_tcp_frame
from pyremu.proto_diff.semantics import SemanticFeedback
from pyremu.proto_diff.types import FrameKey
from pyremu.trace.coverage import BlockTransition, CoverageUpdate
from pyremu.utils.rand import seeded_rng

LayerChoice = IntPair
PhaseKey = StrPair
CorruptionDecision = tuple[Patches | None, int]
MutationChoice = tuple[int, Patches]
LayerFields = StrValues
LayerWeights = FloatValues
LayerCounts = IntValues

_PHASE_LINK_ACTIONS = ("corrupt", "drop", "duplicate", "reorder")
_MAX_FRAME_LAYERS = 4096
_MAX_WEIGHT = 16.0
_MIN_WEIGHT = 0.05
_REJECT_DECAY = 0.5
_SURVIVAL_GAIN = 1.05


class LayerStat(IntEnum):
    """变异统计列顺序, 与 LayerPlugin 的各项计数一一对应."""

    WEIGHT = 0
    REWARDS = 1
    PULLS = 2
    SURVIVALS = 3
    REJECTS = 4


@dataclass(slots=True)
class LayerPlugin:
    """一个协议层的识别与变异插件."""

    protocol: str
    fields: LayerFields
    mutations: MutationRequests
    _weights: list[float] = field(default_factory=list, init=False)
    _rewards: list[int] = field(default_factory=list, init=False)
    _pulls: list[int] = field(default_factory=list, init=False)
    _survivals: list[int] = field(default_factory=list, init=False)
    _rejects: list[int] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        count = len(self.mutations)
        self._weights = [1.0 for _ in range(count)]
        self._rewards = [0] * count
        self._pulls = [0] * count
        self._survivals = [0] * count
        self._rejects = [0] * count

    @property
    def weights(self) -> LayerWeights:
        return tuple(self._weights)

    @property
    def rewards(self) -> LayerCounts:
        return tuple(self._rewards)

    @property
    def pulls(self) -> LayerCounts:
        return tuple(self._pulls)

    @property
    def survivals(self) -> LayerCounts:
        return tuple(self._survivals)

    @property
    def rejects(self) -> LayerCounts:
        return tuple(self._rejects)

    def stat_row(self, index: int) -> list[float | int]:
        """返回第 index 个变异的统计列, 列顺序见 LayerStat."""
        row: list[float | int] = [0] * len(LayerStat)
        row[LayerStat.WEIGHT] = self._weights[index]
        row[LayerStat.REWARDS] = self._rewards[index]
        row[LayerStat.PULLS] = self._pulls[index]
        row[LayerStat.SURVIVALS] = self._survivals[index]
        row[LayerStat.REJECTS] = self._rejects[index]
        return row

    def matches(self, frame: bytes) -> bool:
        """报文是否包含该协议层."""
        return protocol_present(self.protocol, frame)

    def mutate(
        self,
        frame: bytes,
        rng: random.Random,
    ) -> Patches:
        """从该层当前可定位的变异请求中选择一项施加."""
        result = self.mutate_choice(frame, rng)
        return () if result is None else result[1]

    def mutate_choice(
        self,
        frame: bytes,
        rng: random.Random,
    ) -> MutationChoice | None:
        """按权重选择一项变异请求并返回其下标与补丁."""
        available = [
            index
            for index, request in enumerate(self.mutations)
            if self._can_resolve(frame, request)
        ]
        if not available:
            return None
        chosen = (
            available[0]
            if len(available) == 1
            else self._choose_request(available, rng)
        )
        order = [chosen, *(index for index in available if index != chosen)]
        for index in order:
            patches = self.mutations[index].mutate_all(frame, rng)
            if patches:
                self._pulls[index] += 1
                return index, patches
        return None

    def reward(self, index: int) -> None:
        """按新反馈或新记录覆盖提高指定变异请求的权重."""
        if not 0 <= index < len(self._weights):
            return
        self._rewards[index] += 1
        self._weights[index] = min(_MAX_WEIGHT, self._weights[index] + 1.0)

    def note_parse_outcome(
        self,
        index: int,
        outcome: ParseOutcome | None,
        baseline: ParseOutcome | None,
    ) -> None:
        """按变异报文的解析结果调整指定变异请求的权重."""
        if outcome is None or not 0 <= index < len(self._weights):
            return
        if outcome.is_early_reject or (
            self.mutations[index].strategy.is_dependency_preserving
            and outcome.integrity_errors
        ):
            self._rejects[index] += 1
            self._weights[index] = max(
                _MIN_WEIGHT,
                self._weights[index] * _REJECT_DECAY,
            )
            return
        is_deep_survival = outcome.status == "ok" and (
            baseline is None or outcome.field_count >= baseline.field_count
        )
        if is_deep_survival:
            self._survivals[index] += 1
            self._weights[index] = min(
                _MAX_WEIGHT,
                self._weights[index] * _SURVIVAL_GAIN,
            )

    def _choose_request(
        self,
        available: list[int],
        rng: random.Random,
    ) -> int:
        total = sum(self._weights[index] for index in available)
        if total <= 0.0:
            return available[rng.randrange(len(available))]
        unit = rng.random() * total
        cumulative = 0.0
        for index in available:
            cumulative += self._weights[index]
            if unit < cumulative:
                return index
        return available[-1]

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


LayerPlugins = tuple[LayerPlugin, ...]


class LayerMutationPolicy(PolicyHooks):
    """在单个报文中按协议层权重选择变异层, 并允许跳过变异.

    每个协议插件负责识别该层是否存在以及生成该层的字段编辑. 权重由
    反馈与记录覆盖出现新签名时提高; ``skip_weight`` 表示保持原报文的
    权重, 对应 BLuEMan 中 ``w_x`` 的语义.
    """

    def __init__(
        self,
        base: PolicySource,
        plugins: LayerPlugins,
        *,
        skip_weight: float = 1.0,
        is_phase_mutation: bool = False,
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
        self._seen_blocks: set[int] = set()
        self._seen_transitions: set[BlockTransition] = set()
        self._frame_choices: dict[FrameKey, LayerChoice] = {}
        self._active_choice: LayerChoice | None = None
        self._round_choices: set[LayerChoice] = set()
        self._samples = SeedSequence()
        self._sample_cursor = 0
        self._has_applied_mutation = False
        self._round_counter = Counter()
        self._focus_phase = "start"
        self._focus_action = "corrupt"
        self._phase_applied: set[PhaseKey] = set()
        self._is_phase_mutation = is_phase_mutation

    @property
    def _round(self) -> int:
        """当前轮次编号; 首次调用 start_round 前与首次调用时均为 0."""
        return max(self._round_counter.value - 1, 0)

    @property
    def seed(self) -> int:
        return self._base.seed

    @property
    def plugins(self) -> LayerPlugins:
        return self._plugins

    @property
    def weights(self) -> LayerWeights:
        return tuple(self._weights)

    @property
    def rewards(self) -> LayerCounts:
        return tuple(self._rewards)

    @property
    def mutations(self) -> MutationRequests:
        return tuple(
            request for plugin in self._plugins for request in plugin.mutations
        )

    def start_round(self) -> None:
        self._frame_choices.clear()
        self._active_choice = None
        self._round_choices.clear()
        self._sample_cursor = 0
        self._has_applied_mutation = False
        self._phase_applied.clear()
        self._round_counter()
        self._focus_phase = "start" if self._round % 2 == 0 else "end"
        self._focus_action = _PHASE_LINK_ACTIONS[
            (self._round // 2) % len(_PHASE_LINK_ACTIONS)
        ]
        self._base.start_round()

    def add_sequence(self, sequence: SeedSequence) -> None:
        """保留新发现的协议流程样本; 后续破坏优先在样本上继续变异."""
        if sequence:
            self._samples = SeedSequence.merge(sequence, self._samples)
        self._base.add_sequence(sequence)

    def event_for(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None:
        phase_decision = self._phase_link_decision(direction, index, frame)
        if phase_decision is not None:
            return phase_decision
        decision = self._base.event_for(direction, index, frame)
        if decision is not None and decision.action != "corrupt":
            return decision
        patches, delay_ms = self._corruption_decision(
            direction,
            index,
            frame,
            decision,
        )
        if patches is None:
            return None
        self._has_applied_mutation = True
        return LinkDecision(
            "corrupt",
            patches=patches,
            delay_ms=delay_ms,
        )

    def _phase_link_decision(
        self,
        direction: str,
        index: int,
        frame: bytes,
    ) -> LinkDecision | None:
        if not self._is_phase_mutation or self._focus_action == "corrupt":
            return None
        phase = frame_phase(frame, index)
        if phase != self._focus_phase:
            return None
        if not self._is_phase_available(direction, phase):
            return None
        self._phase_applied.add((direction, phase))
        self._has_applied_mutation = True
        if self._focus_action == "drop":
            return LinkDecision("drop")
        if self._focus_action == "duplicate":
            return LinkDecision("duplicate")
        return LinkDecision("reorder", delay_ms=5)

    def _corruption_decision(
        self,
        direction: str,
        index: int,
        frame: bytes,
        decision: LinkDecision | None,
    ) -> CorruptionDecision:
        delay_ms = decision.delay_ms if decision is not None else 0
        if decision is None and self._has_applied_mutation:
            return None, delay_ms
        if self._is_phase_mutation:
            phase = frame_phase(frame, index)
            patches = self._phase_corruption(
                direction,
                index,
                frame,
                phase,
                decision,
            )
            return patches, delay_ms
        patches = self._mutation_patches(
            direction,
            index,
            frame,
            is_forced=decision is None,
        )
        return patches, delay_ms

    def _phase_corruption(
        self,
        direction: str,
        index: int,
        frame: bytes,
        phase: str | None,
        decision: LinkDecision | None,
    ) -> Patches | None:
        if decision is not None:
            return self._apply_phase(direction, index, frame, phase)
        if self._should_defer_for_end_phase(frame, phase):
            return None
        if phase != self._focus_phase:
            return None
        return self._apply_phase(direction, index, frame, phase)

    def _apply_phase(
        self,
        direction: str,
        index: int,
        frame: bytes,
        phase: str | None,
    ) -> Patches | None:
        if not self._is_phase_available(direction, phase):
            return None
        patches = self._phase_patches(
            direction,
            index,
            frame,
            phase,
        )
        if patches is None:
            return None
        self._phase_applied.add((direction, phase))
        return patches

    def _mutation_patches(
        self,
        direction: str,
        index: int,
        frame: bytes,
        is_forced: bool,
    ) -> Patches | None:
        rng = seeded_rng(self.seed, self._round, direction, index, "layer")
        sample_patch = self._sample_patch(direction, index, frame, rng)
        if sample_patch is not None:
            return (sample_patch,)
        candidates = [
            position
            for position, plugin in enumerate(self._plugins)
            if plugin.matches(frame)
        ]
        if not candidates:
            return None
        chosen = self._choose_layer(
            candidates,
            rng,
            allow_skip=not is_forced,
        )
        if chosen is None:
            return None
        result = self._plugins[chosen].mutate_choice(frame, rng)
        if result is None:
            return None
        request, patches = result
        self._record_choice(direction, index, chosen, request)
        return patches

    def _phase_patches(
        self,
        direction: str,
        index: int,
        frame: bytes,
        phase: str,
    ) -> Patches | None:
        rng = seeded_rng(
            self.seed,
            self._round,
            direction,
            index,
            phase,
            "phase",
        )
        patches = phase_patches(frame, phase, rng)
        return patches or None

    def _is_phase_available(
        self,
        direction: str,
        phase: str | None,
    ) -> bool:
        return (
            phase is not None and (direction, phase) not in self._phase_applied
        )

    def _should_defer_for_end_phase(
        self,
        frame: bytes,
        phase: str | None,
    ) -> bool:
        if self._focus_phase != "end" or phase == "end":
            return False
        return is_tcp_frame(frame)

    def _sample_patch(
        self,
        direction: str,
        index: int,
        frame: bytes,
        rng: random.Random,
    ) -> Patch | None:
        sample = self._next_sample(direction)
        if sample is None:
            return None
        candidates = [
            position
            for position, plugin in enumerate(self._plugins)
            if plugin.matches(sample.frame)
        ]
        if not candidates:
            return None
        chosen = self._choose_layer(candidates, rng, allow_skip=False)
        if chosen is None:
            return None
        result = self._plugins[chosen].mutate_choice(sample.frame, rng)
        if result is None:
            return None
        request_index, patches = result
        mutated = apply_patches(sample.frame, patches)
        if mutated == frame:
            return None
        self._record_choice(direction, index, chosen, request_index)
        request = self._plugins[chosen].mutations[request_index]
        return Patch(
            offset=0,
            delete=len(frame),
            insert=mutated,
            operation="seed",
            field=request.field_span_label,
        )

    def _record_choice(
        self,
        direction: str,
        index: int,
        chosen: int,
        request: int,
    ) -> None:
        self._pulls[chosen] += 1
        choice = (chosen, request)
        self._frame_choices[(direction, index)] = choice
        self._active_choice = choice
        self._round_choices.add(choice)
        if len(self._frame_choices) > _MAX_FRAME_LAYERS:
            oldest = next(iter(self._frame_choices))
            del self._frame_choices[oldest]

    def _next_sample(self, direction: str) -> SeedFrame | None:
        if not self._samples:
            return None
        source = direction.split("->", 1)[0]
        frames = self._samples.frames
        for offset in range(len(frames)):
            position = (self._sample_cursor + offset) % len(frames)
            item = frames[position]
            if item.direction == source:
                self._sample_cursor = (position + 1) % len(frames)
                return item
        return None

    def observe(
        self,
        direction: str,
        index: int,
        frame: bytes,
        records: tuple,
    ) -> None:
        self._base.observe(direction, index, frame, records)
        choice = self._frame_choices.get((direction, index))
        self._active_choice = choice
        if choice is None:
            return
        layer, request = choice
        is_novel = False
        is_rejected = False
        for record in records:
            if record.action == "corrupt":
                outcome = parse_outcome(record.output)
                baseline = parse_outcome(record.input)
                self._plugins[layer].note_parse_outcome(
                    request, outcome, baseline
                )
                if outcome is not None and outcome.is_early_reject:
                    is_rejected = True
            for token in self._record_tokens(record):
                if token in self._seen_records:
                    continue
                self._seen_records.add(token)
                is_novel = True
        if is_novel and not is_rejected:
            self._reward_choice(choice)
        if is_rejected:
            self._penalize_layer(layer)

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
        choice = self._feedback_choice(feedback)
        if choice is not None:
            self._reward_choice(choice)

    def on_round_outcome(self, is_changed: bool) -> None:
        """本轮出现新结果时提高最后实际变异方案的权重."""
        if is_changed and self._active_choice is not None:
            self._reward_choice(self._active_choice)
        self._base.on_round_outcome(is_changed)

    def on_block_coverage(self, update: CoverageUpdate) -> None:
        """按新一轮基本块与迁移覆盖奖励本轮实际变异过的协议层与字段."""
        novel_blocks = update.blocks - self._seen_blocks
        novel_transitions = update.transitions - self._seen_transitions
        if not novel_blocks and not novel_transitions:
            return
        self._seen_blocks.update(novel_blocks)
        self._seen_transitions.update(novel_transitions)
        rewarded = self._round_choices or (
            {self._active_choice} if self._active_choice is not None else set()
        )
        for choice in rewarded:
            self._reward_choice(choice)

    def to_json(self) -> dict:
        base_json = self._base.to_json()
        return {
            "mode": "layered",
            "seed": self.seed,
            "round": self._round,
            "focus_phase": self._focus_phase,
            "focus_action": self._focus_action,
            "phase_mutation": self._is_phase_mutation,
            "skip_weight": self._skip_weight,
            "plugins": [
                {
                    "protocol": plugin.protocol,
                    "fields": list(plugin.fields),
                    "mutations": [
                        request.to_spec() for request in plugin.mutations
                    ],
                    "stats": [
                        plugin.stat_row(index)
                        for index in range(len(plugin.mutations))
                    ],
                    "layer": [
                        self._weights[position],
                        self._rewards[position],
                        self._pulls[position],
                    ],
                }
                for position, plugin in enumerate(self._plugins)
            ],
            "block_coverage": len(self._seen_blocks),
            "transition_coverage": len(self._seen_transitions),
            "sequence_samples": len(self._samples),
            "base": base_json,
        }

    def _choose_layer(
        self,
        candidates: list[int],
        rng: random.Random,
        *,
        allow_skip: bool = True,
    ) -> int | None:
        weights = [self._weights[position] for position in candidates]
        total = sum(weights) + (self._skip_weight if allow_skip else 0.0)
        if total <= 0.0:
            return None
        unit = rng.random() * total
        cumulative = 0.0
        for position, weight in zip(candidates, weights):
            cumulative += weight
            if unit < cumulative:
                return position
        return None

    def _feedback_choice(
        self,
        feedback: SemanticFeedback,
    ) -> LayerChoice | None:
        if (
            feedback.request_direction is not None
            and feedback.request_frame is not None
        ):
            choice = self._frame_choices.get(
                (feedback.request_direction, feedback.request_frame)
            )
            if choice is not None:
                return choice
        return self._active_choice

    def _reward_choice(self, choice: LayerChoice) -> None:
        layer, request = choice
        self._reward(layer)
        self._plugins[layer].reward(request)

    def _reward(self, layer: int) -> None:
        self._rewards[layer] += 1
        self._weights[layer] = min(_MAX_WEIGHT, self._weights[layer] + 1.0)

    def _penalize_layer(self, layer: int) -> None:
        self._weights[layer] = max(
            _MIN_WEIGHT, self._weights[layer] * _REJECT_DECAY
        )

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
