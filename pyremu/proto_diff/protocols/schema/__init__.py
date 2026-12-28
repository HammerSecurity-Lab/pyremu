# SPDX-LICENSE-IDENTIFIER: MIT
"""由 assets/yaml/protocols 中的协议定义驱动的通用报文头解析器."""

from pyremu.basic_types.exceptions import SchemaError
from pyremu.proto_diff.protocols.schema.encoder import LayerEncoder
from pyremu.proto_diff.protocols.schema.formula import eval_formula
from pyremu.proto_diff.protocols.schema.loader import (
    load_protocol_schema,
    PROTOCOL_ASSET_DIR,
)
from pyremu.proto_diff.protocols.schema.runtime import (
    parse_named_layer,
    parse_protocol_chain,
    repair_protocol_chain,
    SchemaFrameParser,
    SchemaTransportParser,
)
from pyremu.proto_diff.protocols.schema.specs import (
    BitFieldSpec,
    ChecksumSpec,
    ComputedSpec,
    DerivedSpec,
    FieldSpec,
    LayerResult,
    NextSpec,
    ProtocolSchema,
    RuleSpec,
)

__all__ = [
    "BitFieldSpec",
    "ChecksumSpec",
    "ComputedSpec",
    "DerivedSpec",
    "FieldSpec",
    "LayerEncoder",
    "LayerResult",
    "NextSpec",
    "PROTOCOL_ASSET_DIR",
    "ProtocolSchema",
    "RuleSpec",
    "SchemaError",
    "SchemaFrameParser",
    "SchemaTransportParser",
    "eval_formula",
    "load_protocol_schema",
    "parse_named_layer",
    "parse_protocol_chain",
    "repair_protocol_chain",
]
