"""链路策略权重字段的登记表."""

from __future__ import annotations

# 权重字段的 JSON 键、属性名与对应动作名; 顺序即归一化与随机游走所用顺序.
WEIGHT_FIELDS: tuple[tuple[str, str, str], ...] = (
    ("pass", "pass_weight", "pass"),
    ("loss", "loss", "drop"),
    ("corrupt", "corrupt", "corrupt"),
    ("delay", "delay", "delay"),
    ("reorder", "reorder", "reorder"),
    ("duplicate", "duplicate", "duplicate"),
    ("replay", "replay", "replay"),
)
