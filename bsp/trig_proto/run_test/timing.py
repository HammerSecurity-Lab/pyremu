# SPDX-LICENSE-IDENTIFIER: MIT
"""运行耗时累计与轮均统计."""

from __future__ import annotations


def accumulate_timings(
    totals: dict[str, float],
    value: object,
    prefix: str = "",
) -> None:
    if not isinstance(value, dict):
        return
    for key, item in value.items():
        name = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(item, dict):
            accumulate_timings(totals, item, name)
        elif isinstance(item, (int, float)):
            totals[name] = totals.get(name, 0.0) + float(item)


def timing_summary(
    totals: dict[str, float],
    rounds: int,
) -> dict:
    divisor = max(rounds, 1)
    return {
        "rounds": rounds,
        "total_ms": dict(sorted(totals.items())),
        "avg_ms": {
            key: value / divisor for key, value in sorted(totals.items())
        },
    }


__all__ = ["accumulate_timings", "timing_summary"]
