# SPDX-LICENSE-IDENTIFIER: MIT
"""读取一轮 Broker 事件日志中的变异记录."""

from __future__ import annotations

from pathlib import Path

from pyremu.basic_types.exceptions import LogFormatError
from pyremu.proto_diff.event_log import MutationRecords, read_log


def read_round_mutations(path: Path) -> MutationRecords:
    """返回事件日志中的变异记录; 日志无法读取或校验时返回空."""
    if not path.is_file():
        return ()
    try:
        log = read_log(path)
    except (
        OSError,
        EOFError,
        LogFormatError,
        UnicodeDecodeError,
        ValueError,
    ):
        return ()
    return log.mutation_records()


__all__ = ["read_round_mutations"]
