# SPDX-LICENSE-IDENTIFIER: MIT
"""快照错误类型."""

from __future__ import annotations


class SnapshotError(RuntimeError):
    """快照格式非法、版本不匹配或恢复失败."""


__all__ = ["SnapshotError"]
