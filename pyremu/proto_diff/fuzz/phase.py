# SPDX-LICENSE-IDENTIFIER: MIT
"""阶段结构变异的协议分发与候选整理."""

from __future__ import annotations

from collections.abc import Sequence
import random

from pyremu.basic_types import NamedBytes
from pyremu.proto_diff.ops import (
    Patch,
    Patches,
)
from pyremu.proto_diff.protocols.arp.phase import (
    arp_mutations,
    arp_phase,
)
from pyremu.proto_diff.protocols.eth.phase import (
    ip_mutations,
    ip_phase,
)
from pyremu.proto_diff.protocols.eth.repair import (
    repair_ethernet_dependencies,
)
from pyremu.proto_diff.protocols.icmp.phase import (
    icmp_mutations,
    icmp_phase,
)
from pyremu.proto_diff.protocols.tcp.phase import (
    tcp_mutations,
    tcp_phase,
)
from pyremu.proto_diff.protocols.udp.phase import (
    udp_mutations,
    udp_phase,
)

_PHASE_HANDLERS = (
    (tcp_phase, tcp_mutations),
    (icmp_phase, icmp_mutations),
    (ip_phase, ip_mutations),
    (arp_phase, arp_mutations),
    (udp_phase, udp_mutations),
)


def frame_phase(frame: bytes, index: int = 0) -> str | None:
    """返回帧所属的协议阶段: ``start``、``end`` 或 None."""
    for phase_of, _mutations in _PHASE_HANDLERS:
        phase = phase_of(frame, index)
        if phase is not None:
            return phase
    return None


def phase_candidates(
    frame: bytes,
    phase: str,
) -> Sequence[NamedBytes]:
    """返回各协议给出的阶段结构变异候选 ``(标签, 新帧)``."""
    raw = []
    for _phase_of, mutations in _PHASE_HANDLERS:
        raw.extend(mutations(frame, phase))
    return _finalize_candidates(frame, raw)


def phase_patches(
    frame: bytes,
    phase: str,
    rng: random.Random,
) -> Patches:
    """从阶段结构变异候选中随机选择一项并生成字节编辑."""
    candidates = phase_candidates(frame, phase)
    if not candidates:
        return ()
    label, mutated = candidates[rng.randrange(len(candidates))]
    patch = _diff_patch(frame, mutated, f"phase:{phase}:{label}")
    return () if patch is None else (patch,)


def _finalize_candidates(
    frame: bytes,
    raw: Sequence[NamedBytes],
) -> Sequence[NamedBytes]:
    seen: set[bytes] = set()
    result = []
    for label, mutated in raw:
        if mutated == frame:
            continue
        repaired = repair_ethernet_dependencies(frame, mutated)
        if repaired == frame or repaired in seen:
            continue
        seen.add(repaired)
        result.append((label, repaired))
    return tuple(result)


def _diff_patch(
    original: bytes,
    mutated: bytes,
    operation: str,
) -> Patch | None:
    start = 0
    limit = min(len(original), len(mutated))
    while start < limit and original[start] == mutated[start]:
        start += 1
    end_original = len(original)
    end_mutated = len(mutated)
    while (
        end_original > start
        and end_mutated > start
        and original[end_original - 1] == mutated[end_mutated - 1]
    ):
        end_original -= 1
        end_mutated -= 1
    if (
        start == end_original
        and start == end_mutated
        and len(original) == len(mutated)
    ):
        return None
    return Patch(
        offset=start,
        delete=end_original - start,
        insert=mutated[start:end_mutated],
        expect=original[start:end_original],
        operation=operation,
    )


__all__ = [
    "frame_phase",
    "phase_candidates",
    "phase_patches",
]
