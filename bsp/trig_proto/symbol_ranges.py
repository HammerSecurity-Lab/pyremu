# SPDX-LICENSE-IDENTIFIER: MIT
"""通过外壳脚本读取网络协议栈符号偏移文本.

偏移量文本的文法:
    offsets   := line*
    line      := hex-start " " hex-end "\n"
    hex-start := [0-9a-f]+
    hex-end   := [0-9a-f]+

每行的两个十六进制数均不带 0x 前缀, 且满足 hex-start < hex-end. 文本仅包含
相对于 ELF 首个 LOAD 段虚地址的偏移量.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
import subprocess
import tempfile

from bsp.trig_proto.consts import (
    NET_SYM_OFFSET_FILE,
    PROTO_RANGE_SCRIPT,
    WORK_DIR_PREFIX,
)
from pyremu.basic_types import AddrRange, AddrRangeSet
from pyremu.utils.type_aux.string import parse_int


@lru_cache(maxsize=64)
def parse_offset_ranges(text: str, base: int) -> AddrRangeSet:
    """解析偏移量文本并加上基址, 返回合并后的物理地址区间集合."""
    ranges: list[AddrRange] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        try:
            start = parse_int(f"0x{parts[0]}")
            end = parse_int(f"0x{parts[1]}")
        except ValueError:
            continue
        if end > start:
            ranges.append(AddrRange(base + start, end - start))
    return AddrRangeSet(ranges)


@lru_cache(maxsize=32)
def network_symbol_offsets(elf_path: Path) -> str:
    """运行提取脚本并返回临时文件中的网络协议栈符号偏移文本."""
    if not PROTO_RANGE_SCRIPT.is_file():
        return ""
    with tempfile.TemporaryDirectory(prefix=WORK_DIR_PREFIX) as work_dir:
        output_path = Path(work_dir) / NET_SYM_OFFSET_FILE
        result = subprocess.run(
            [str(PROTO_RANGE_SCRIPT), str(elf_path), str(output_path)],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0 or not output_path.is_file():
            return ""
        return output_path.read_text(encoding="utf-8")


__all__ = ["network_symbol_offsets"]
