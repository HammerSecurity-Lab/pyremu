# SPDX-LICENSE-IDENTIFIER: MIT
"""稀疏页缓冲区的压缩编解码与恢复."""

from pyremu.utils.compression.codec import (
    CodecError,
    CODECS,
    PAGE_SIZE,
)
from pyremu.utils.compression.encode import encode_pages
from pyremu.utils.compression.restore import (
    apply_pages,
    decode_pages,
    restore_pages,
)

__all__ = [
    "CODECS",
    "CodecError",
    "PAGE_SIZE",
    "apply_pages",
    "decode_pages",
    "encode_pages",
    "restore_pages",
]
