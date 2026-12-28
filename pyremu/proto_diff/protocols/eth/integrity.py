# SPDX-LICENSE-IDENTIFIER: MIT
"""报文首部与校验和的完整性语义模型."""

from __future__ import annotations

from pyremu.proto_diff.event_log import FrameRecord
from pyremu.proto_diff.semantics import (
    FeedbackKind,
    SemanticFeedback,
    SemanticFeedbacks,
)
from pyremu.proto_diff.types import (
    SemanticModel,
)


class PacketIntegrityModel(SemanticModel):
    """把非损坏记录中的完整性错误转换为语义反馈."""

    protocol = "packet"

    def observe(self, record: FrameRecord) -> SemanticFeedbacks:
        if record.action == "corrupt":
            return ()
        output = record.output
        if not isinstance(output, dict):
            return ()
        errors = output.get("integrity_errors")
        if not isinstance(errors, list) or not errors:
            return ()
        return (
            SemanticFeedback(
                protocol=self.protocol,
                kind=FeedbackKind.INVALID_RESPONSE,
                direction=record.direction,
                rule="packet.integrity",
                response_frame=record.frame,
                fields=(("errors", ",".join(str(item) for item in errors)),),
                record_seq=record.seq,
            ),
        )


__all__ = ["PacketIntegrityModel"]
