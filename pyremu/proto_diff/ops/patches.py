"""字节补丁类型与按补丁修改帧内容的操作."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pyremu.basic_types.exceptions import LogFormatError
from pyremu.utils.cast import cast_hex_bytes, cast_int, cast_str


@dataclass(frozen=True, slots=True)
class Patch:
    """对原始帧的一次字节编辑; 偏移相对原始帧."""

    offset: int
    delete: int = 0
    insert: bytes = b""
    expect: bytes | None = None
    # 生成该编辑的变异操作名; 日志未记录时为空.
    operation: str | None = None
    # 被变异的协议字段路径; 日志未记录时为空.
    field: str | None = None

    def to_json(self) -> dict:
        fields: dict[str, Any] = {
            "offset": self.offset,
            "delete": self.delete,
            "insert": self.insert.hex(),
        }
        if self.expect is not None:
            fields["expect"] = self.expect.hex()
        if self.operation is not None:
            fields["operation"] = self.operation
        if self.field is not None:
            fields["field"] = self.field
        return fields

    @classmethod
    def from_json(cls, fields: dict) -> Patch:
        operation = fields.get("operation")
        if operation is not None:
            operation = cast_str(operation, error_type=LogFormatError)
        field = fields.get("field")
        if field is not None:
            field = cast_str(field, error_type=LogFormatError)
        return cls(
            offset=cast_int(fields.get("offset"), error_type=LogFormatError),
            delete=cast_int(fields.get("delete", 0), error_type=LogFormatError),
            insert=cast_hex_bytes(
                fields.get("insert", ""), error_type=LogFormatError
            ),
            expect=(
                cast_hex_bytes(fields["expect"], error_type=LogFormatError)
                if fields.get("expect") is not None
                else None
            ),
            operation=operation,
            field=field,
        )


Patches = tuple[Patch, ...]


def apply_patches(frame: bytes, patches: Patches) -> bytes:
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
