"""协议字段变异包: 请求定义、取值生成与依赖修复."""

from __future__ import annotations

from pyremu.proto_diff.fuzz.mutation.request import (
    MutationRequest,
    MutationRequests,
    validate_target_mutations,
)
from pyremu.proto_diff.fuzz.mutation.values import MutationStrategy

__all__ = [
    "MutationRequest",
    "MutationRequests",
    "MutationStrategy",
    "validate_target_mutations",
]
