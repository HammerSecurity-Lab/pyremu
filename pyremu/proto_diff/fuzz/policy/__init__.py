"""由种子驱动的链路时序与字段变异策略.

每个 (方向, 帧序号) 使用独立的随机流, 因此同一 seed 与同一帧序列可以精确
重放; 显式动作表优先于本策略.
"""

from __future__ import annotations

from pyremu.proto_diff.fuzz.policy.adaptive import AdaptivePolicy
from pyremu.proto_diff.fuzz.policy.decision import LinkDecision
from pyremu.proto_diff.fuzz.policy.feedback import FeedbackPolicy
from pyremu.proto_diff.fuzz.policy.guided import GuidedPolicy
from pyremu.proto_diff.fuzz.policy.layers import (
    LayerMutationPolicy,
    LayerPlugin,
)
from pyremu.proto_diff.fuzz.policy.link import LinkPolicy
from pyremu.proto_diff.fuzz.policy.random_walk import RandomWalkPolicy
from pyremu.proto_diff.fuzz.policy.seed_policy import SeedSequencePolicy
from pyremu.proto_diff.fuzz.policy.sequence import SequencePolicy
from pyremu.proto_diff.fuzz.policy.source import PolicySource
from pyremu.proto_diff.fuzz.policy.weights import WEIGHT_FIELDS

__all__ = [
    "AdaptivePolicy",
    "FeedbackPolicy",
    "GuidedPolicy",
    "LayerMutationPolicy",
    "LayerPlugin",
    "LinkDecision",
    "LinkPolicy",
    "PolicySource",
    "RandomWalkPolicy",
    "SeedSequencePolicy",
    "SequencePolicy",
    "WEIGHT_FIELDS",
]
