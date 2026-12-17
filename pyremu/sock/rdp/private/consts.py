# SPDX-LICENSE-IDENTIFIER: MIT
"""私有调试协议版本与字段名."""

VERSION = 1
KIND_REQUEST = "request"
KIND_RESPONSE = "response"

# 单次 recv 的上限; 与帧长上限无关, 读取循环会继续取完一帧.
RECV_CHUNK_BYTES = 64 * 1024
