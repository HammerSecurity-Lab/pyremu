# SPDX-LICENSE-IDENTIFIER: MIT
"""协议测试自定义错误类型."""

from __future__ import annotations


class UnsupportedDeploymentError(RuntimeError):
    """当前部署组合尚不受支持."""


__all__ = ["UnsupportedDeploymentError"]
