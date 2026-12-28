"""命令行入口的公共参数与日志初始化."""

from __future__ import annotations

import argparse
import sys

from loguru import logger

from pyremu.basic_types import StrValues

LOG_LEVELS: StrValues = (
    "TRACE",
    "DEBUG",
    "INFO",
    "SUCCESS",
    "WARNING",
    "ERROR",
    "CRITICAL",
)


def build_parser(
    description: str | None = None,
    epilog: str | None = None,
) -> argparse.ArgumentParser:
    """构建使用原始帮助文本格式的参数解析器."""
    return argparse.ArgumentParser(
        description=description,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=epilog,
    )


def add_log_level(
    parser: argparse.ArgumentParser,
    default: str = "INFO",
) -> None:
    """登记 ``--log-level`` 参数."""
    parser.add_argument(
        "--log-level",
        type=str,
        default=default,
        choices=LOG_LEVELS,
        help="日志级别",
    )


def setup_logger(level: str, *, sink=None) -> None:
    """配置 loguru: 彩色输出到 *sink*, 默认为 stdout."""
    logger.remove()
    logger.add(
        sink or sys.stdout,
        format=(
            "<green>{time:HH:mm:ss}</green> "
            "[<yellow>{file}:{line}</yellow>|<level>{level}</level>] "
            "<level>{message}</level>"
        ),
        colorize=True,
        level=level,
    )
