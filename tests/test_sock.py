#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""长度前缀帧与远程调试安全配置."""

from __future__ import annotations

import ssl

import pytest

from pyremu.sock.errors import (
    BIND_NOT_EXPLICIT,
    FRAME_BAD_CHECKSUM,
    FRAME_BAD_MAGIC,
    FRAME_BAD_VERSION,
    FRAME_TOO_LARGE,
    TLS_CONFIG_INVALID,
    TOKEN_INVALID,
    TOKEN_MISSING,
)
from pyremu.sock.frame import (
    decode_frame,
    DEFAULT_MAX_PAYLOAD_BYTES,
    encode_frame,
    Frame,
    FrameError,
    HEADER_BYTES,
    MAGIC,
    VERSION,
)
from pyremu.sock.frame.layout import (
    checksum,
    CHECKSUM_STRUCT,
    HEADER_STRUCT,
)
from pyremu.sock.sec import (
    create_client_tls_context,
    create_server_tls_context,
    DEFAULT_TOKEN_ENV,
    is_loopback_host,
    load_expected_token,
    resolve_bind_host,
    SecurityError,
    TokenGuard,
)


def _broken_frame_builder(
    version: int,
    payload: bytes,
    crc: int | None = None,
) -> bytes:
    """按布局拼出一个帧, 供构造非法帧使用."""
    header = HEADER_STRUCT.pack(MAGIC, version, len(payload))
    if crc is None:
        crc = checksum(header, payload)
    return header + payload + CHECKSUM_STRUCT.pack(crc)


class TestEncodeFrame:
    def test_layout(self):
        encoded = encode_frame(Frame(b"abc"))
        magic, version, length = HEADER_STRUCT.unpack_from(encoded)
        assert (magic, version, length) == (MAGIC, VERSION, 3)
        assert len(encoded) == HEADER_BYTES + 3 + 4

    def test_empty_payload(self):
        encoded = encode_frame(Frame(b""))
        assert decode_frame(encoded) == (Frame(b""), HEADER_BYTES + 4)

    def test_payload_at_limit(self):
        payload = b"x" * DEFAULT_MAX_PAYLOAD_BYTES
        decoded = decode_frame(encode_frame(Frame(payload)))
        assert decoded is not None
        assert decoded[0].payload == payload

    def test_payload_over_limit(self):
        with pytest.raises(FrameError) as info:
            encode_frame(Frame(b"x" * (DEFAULT_MAX_PAYLOAD_BYTES + 1)))
        assert info.value.code == FRAME_TOO_LARGE

    def test_unknown_version_rejected(self):
        with pytest.raises(FrameError) as info:
            encode_frame(Frame(b"", version=2))
        assert info.value.code == FRAME_BAD_VERSION


class TestDecodeFrame:
    def test_round_trip(self):
        result = decode_frame(encode_frame(Frame(b"payload")))
        assert result == (Frame(b"payload"), HEADER_BYTES + 7 + 4)

    def test_incomplete_magic_returns_none(self):
        assert decode_frame(b"") is None
        assert decode_frame(MAGIC[:2]) is None

    def test_incomplete_header_returns_none(self):
        encoded = encode_frame(Frame(b"abc"))
        assert decode_frame(encoded[: HEADER_BYTES - 1]) is None

    def test_incomplete_payload_returns_none(self):
        encoded = encode_frame(Frame(b"abc"))
        assert decode_frame(encoded[:-1]) is None

    def test_two_frames_decoded_one_at_a_time(self):
        first = encode_frame(Frame(b"one"))
        second = encode_frame(Frame(b"two"))
        result = decode_frame(first + second)
        assert result is not None
        frame, consumed = result
        assert frame.payload == b"one"
        assert consumed == len(first)
        remainder = (first + second)[consumed:]
        assert decode_frame(remainder) == (Frame(b"two"), len(second))

    def test_bad_magic(self):
        encoded = bytearray(encode_frame(Frame(b"abc")))
        encoded[0] ^= 0xFF
        with pytest.raises(FrameError) as info:
            decode_frame(encoded)
        assert info.value.code == FRAME_BAD_MAGIC

    def test_unknown_version(self):
        with pytest.raises(FrameError) as info:
            decode_frame(_broken_frame_builder(2, b""))
        assert info.value.code == FRAME_BAD_VERSION

    def test_length_over_limit(self):
        with pytest.raises(FrameError) as info:
            decode_frame(
                _broken_frame_builder(VERSION, b"x" * 9),
                max_payload_bytes=8,
            )
        assert info.value.code == FRAME_TOO_LARGE

    def test_checksum_mismatch(self):
        encoded = bytearray(encode_frame(Frame(b"abc")))
        encoded[-1] ^= 0xFF
        with pytest.raises(FrameError) as info:
            decode_frame(encoded)
        assert info.value.code == FRAME_BAD_CHECKSUM


class TestBindPolicy:
    @pytest.mark.parametrize(
        "host",
        [
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "[::1]",
            "0:0:0:0:0:0:0:1",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]",
            "localhost",
            "localhost.",
        ],
    )
    def test_loopback_hosts(self, host):
        assert is_loopback_host(host)

    @pytest.mark.parametrize(
        "host",
        [
            "0.0.0.0",
            "192.168.1.2",
            "2001:db8::1",
            "[2001:db8::1]",
            "example.com",
        ],
    )
    def test_non_loopback_hosts(self, host):
        assert not is_loopback_host(host)

    def test_default_host(self):
        assert resolve_bind_host(None) == "127.0.0.1"

    def test_ipv6_brackets_are_removed(self):
        assert resolve_bind_host("[::1]") == "::1"

    def test_non_loopback_requires_explicit_request(self):
        with pytest.raises(SecurityError) as info:
            resolve_bind_host("2001:db8::1")
        assert info.value.code == BIND_NOT_EXPLICIT

    def test_explicit_non_loopback_accepted(self):
        host = resolve_bind_host("2001:db8::1", is_explicit=True)
        assert host == "2001:db8::1"


class TestLoadExpectedToken:
    def test_environment(self, monkeypatch):
        monkeypatch.setenv(DEFAULT_TOKEN_ENV, "0102")
        assert load_expected_token() == b"\x01\x02"

    def test_file(self, tmp_path):
        path = tmp_path / "token"
        path.write_text("0aff\n", encoding="ascii")
        assert load_expected_token(path=path) == b"\x0a\xff"

    def test_file_takes_precedence(self, monkeypatch, tmp_path):
        monkeypatch.setenv(DEFAULT_TOKEN_ENV, "01")
        path = tmp_path / "token"
        path.write_text("02", encoding="ascii")
        assert load_expected_token(path=path) == b"\x02"

    def test_missing_sources(self, monkeypatch):
        monkeypatch.delenv(DEFAULT_TOKEN_ENV, raising=False)
        assert load_expected_token() is None

    def test_invalid_text(self, monkeypatch):
        monkeypatch.setenv(DEFAULT_TOKEN_ENV, "not-hex")
        with pytest.raises(SecurityError) as info:
            load_expected_token()
        assert info.value.code == TOKEN_INVALID

    def test_missing_file(self, tmp_path):
        with pytest.raises(SecurityError) as info:
            load_expected_token(path=tmp_path / "missing")
        assert info.value.code == TOKEN_MISSING


class TestTokenGuard:
    def test_correct_token(self):
        guard = TokenGuard(b"\x01\x02")
        assert guard.verify(b"\x01\x02")
        assert guard.verify("0102")
        assert guard.failures == 0

    def test_wrong_token_counts(self):
        guard = TokenGuard(b"\x01\x02", max_failures=2)
        assert not guard.verify(b"\x01\x03")
        assert guard.failures == 1
        assert not guard.is_locked

    def test_locked_after_max_failures(self):
        guard = TokenGuard(b"\x01", max_failures=2)
        assert not guard.verify(b"\x00")
        assert not guard.verify(b"\x00")
        assert guard.is_locked
        assert not guard.verify(b"\x01")

    def test_success_resets_failures(self):
        guard = TokenGuard(b"\x01", max_failures=2)
        assert not guard.verify(b"\x00")
        assert guard.verify(b"\x01")
        assert guard.failures == 0

    def test_empty_expected_rejected(self):
        with pytest.raises(SecurityError) as info:
            TokenGuard(b"")
        assert info.value.code == TOKEN_INVALID


class TestTlsContexts:
    def test_server_context_requires_readable_certificate(self, tmp_path):
        with pytest.raises(SecurityError) as info:
            create_server_tls_context(
                tmp_path / "missing.pem",
                tmp_path / "missing.key",
            )
        assert info.value.code == TLS_CONFIG_INVALID

    def test_client_context_requires_readable_ca(self, tmp_path):
        with pytest.raises(SecurityError) as info:
            create_client_tls_context(cafile=tmp_path / "missing.pem")
        assert info.value.code == TLS_CONFIG_INVALID

    def test_client_context_without_ca(self):
        context = create_client_tls_context()
        assert isinstance(context, ssl.SSLContext)
