"""按字节编辑修改帧内容."""

from __future__ import annotations

from pyremu.proto_diff.event_log import Patch


def apply_patches(frame: bytes, patches: tuple[Patch, ...]) -> bytes:
    """按偏移顺序应用字节编辑; 每个编辑的偏移相对原始帧."""
    if not patches:
        return frame
    output = bytearray()
    cursor = 0
    for patch in sorted(patches, key=lambda item: item.offset):
        if patch.offset < cursor or patch.offset < 0:
            raise ValueError("字节编辑区间重叠或偏移为负")
        if patch.delete < 0:
            raise ValueError("删除长度不能为负")
        end = patch.offset + patch.delete
        if end > len(frame):
            raise ValueError("字节编辑超出帧范围")
        if patch.expect is not None:
            expected = frame[patch.offset : end]
            if patch.expect != expected:
                raise ValueError("字节编辑的原字节不匹配")
        output.extend(frame[cursor : patch.offset])
        output.extend(patch.insert)
        cursor = end
    output.extend(frame[cursor:])
    return bytes(output)
