"""确定性随机数发生器与种子派生."""

from __future__ import annotations

import hashlib
import random


def derive_seed(*parts: object) -> int:
    """按冒号分隔的文本分量派生 64 位种子."""
    raw = ":".join(str(part) for part in parts).encode()
    return int.from_bytes(hashlib.blake2s(raw).digest()[:8], "big")


class Rand(random.Random):
    """确定性随机数发生器, 可由文本分量派生种子."""

    @classmethod
    def from_parts(cls, *parts: object) -> Rand:
        return cls(derive_seed(*parts))


def seeded_rng(*parts: object) -> Rand:
    """返回由文本分量派生的独立随机数发生器."""
    return Rand.from_parts(*parts)


__all__ = ["Rand", "derive_seed", "seeded_rng"]
