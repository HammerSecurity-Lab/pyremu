# SPDX-LICENSE-IDENTIFIER: MIT
"""Emulator 完整状态的快照保存与恢复."""

from pyremu.snapshot.archive import SnapshotArchive, SnapshotTemplate
from pyremu.snapshot.errors import SnapshotError
from pyremu.snapshot.header import (
    HEADER,
    HEADER_SIZE,
    MAGIC,
    MAX_METADATA_BYTES,
    SnapshotHeader,
    VERSION,
)
from pyremu.snapshot.platform import (
    PlatformDifference,
    SnapshotPlatformMismatchError,
)
from pyremu.utils.compression import CODECS

__all__ = [
    "CODECS",
    "HEADER",
    "HEADER_SIZE",
    "MAGIC",
    "MAX_METADATA_BYTES",
    "PlatformDifference",
    "SnapshotArchive",
    "SnapshotError",
    "SnapshotHeader",
    "SnapshotPlatformMismatchError",
    "SnapshotTemplate",
    "VERSION",
]
