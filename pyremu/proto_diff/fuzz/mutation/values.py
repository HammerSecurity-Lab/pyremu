"""字段变异策略与取值生成."""

from __future__ import annotations

from collections.abc import Callable
from enum import StrEnum
import random

from pyremu.basic_types import BytesStrPair
from pyremu.proto_diff.fuzz.mutation.bytes import ByteMutator

MutationOption = tuple[Callable[[bytes], bytes], str]


class MutationStrategy(StrEnum):
    """字段变异策略."""

    SET = "set"
    RANDOM = "random"
    FLIP_BIT = "flip_bit"
    FLIP_BYTE = "flip_byte"
    INVERT = "invert"
    BOUNDARY = "boundary"
    LENGTH_MISMATCH = "length_mismatch"
    HEURISTIC = "heuristic"
    DEPENDENT = "dependent"

    @property
    def is_dependency_preserving(self) -> bool:
        """是否在修改字段后修复长度与校验和依赖."""
        return self is MutationStrategy.DEPENDENT


def make_value(
    strategy: MutationStrategy,
    value: int | bytes | None,
    old: bytes,
    rng: random.Random,
) -> BytesStrPair:
    """按策略生成字段的新字节与操作名称."""
    if strategy is MutationStrategy.SET:
        return encode_value(value, len(old)), MutationStrategy.SET.value
    if strategy is MutationStrategy.HEURISTIC:
        return heuristic_value(old, rng)
    mutator = ByteMutator(rng)
    handlers: dict[
        MutationStrategy,
        Callable[[bytes], bytes],
    ] = {
        MutationStrategy.RANDOM: mutator.random,
        MutationStrategy.FLIP_BIT: mutator.flip_bit,
        MutationStrategy.FLIP_BYTE: mutator.flip_byte_run,
        MutationStrategy.INVERT: mutator.invert,
        MutationStrategy.BOUNDARY: mutator.boundary,
        MutationStrategy.LENGTH_MISMATCH: mutator.length_mismatch,
    }
    handler = handlers.get(strategy)
    if handler is None:
        raise ValueError(f"未知变异策略: {strategy}")
    return handler(old), strategy.value


def heuristic_value(
    old: bytes,
    rng: random.Random,
) -> BytesStrPair:
    """按字段宽度选择破坏方式."""
    mutator = ByteMutator(rng)
    if len(old) <= 1:
        options: tuple[MutationOption, ...] = (
            (mutator.flip_bit, "flip_bit"),
            (mutator.boundary, "boundary"),
            (mutator.invert, "invert"),
        )
    else:
        options = (
            (mutator.flip_bit, "flip_bit"),
            (mutator.flip_byte_run, "flip_byte"),
            (mutator.shift, "shift"),
            (mutator.boundary, "boundary"),
            (mutator.invert, "invert"),
            (mutator.random, "random"),
        )
    handler, label = options[rng.randrange(len(options))]
    return handler(old), label


def encode_value(value: int | bytes | None, size: int) -> bytes:
    if value is None:
        return bytes(size)
    if isinstance(value, bytes):
        if len(value) != size:
            raise ValueError("字段取值长度与字段宽度不一致")
        return value
    if value < 0 or value >= 1 << (size * 8):
        raise ValueError("字段取值超出字段宽度")
    return value.to_bytes(size, "big")


__all__ = [
    "MutationStrategy",
    "encode_value",
    "heuristic_value",
    "make_value",
]
