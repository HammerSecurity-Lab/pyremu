#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""访问令牌的生成、解析与校验."""

from __future__ import annotations

import pytest

from pyremu.crypto import generate_token, parse_token, verify_token
from pyremu.crypto.token import TOKEN_LEN


class TestGenerateToken:
    def test_default_length_is_hex_of_token_bytes(self):
        token = generate_token()
        assert len(token) == TOKEN_LEN * 2
        assert len(bytes.fromhex(token)) == TOKEN_LEN

    def test_tokens_differ(self):
        assert generate_token() != generate_token()

    def test_requested_length(self):
        token = generate_token(8)
        assert len(token) == 16

    def test_non_positive_length_rejected(self):
        with pytest.raises(ValueError):
            generate_token(0)
        with pytest.raises(ValueError):
            generate_token(-1)


class TestParseToken:
    def test_valid_hex(self):
        assert parse_token("0aff") == b"\x0a\xff"

    def test_surrounding_whitespace_stripped(self):
        assert parse_token("  0AFF\n") == b"\x0a\xff"

    def test_odd_length(self):
        assert parse_token("abc") is None

    def test_non_hex(self):
        assert parse_token("zz") is None

    def test_empty_text(self):
        assert parse_token("") == b""


class TestVerifyToken:
    def test_matching_bytes(self):
        assert verify_token(b"\x01\x02", b"\x01\x02")

    def test_matching_text(self):
        assert verify_token(b"\x01\x02", "0102")

    def test_different_values(self):
        assert not verify_token(b"\x01\x02", b"\x01\x03")
        assert not verify_token(b"\x01\x02", "0103")

    def test_different_lengths(self):
        assert not verify_token(b"\x01", b"\x01\x00")
        assert not verify_token(b"\x01\x02", "01")

    def test_malformed_text(self):
        assert not verify_token(b"\x01", "not-hex")
