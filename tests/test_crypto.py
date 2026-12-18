#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""访问令牌的生成、解析与校验."""

from __future__ import annotations

import pytest

from pyremu.crypto import (
    blake2s_hex,
    generate_token,
    hash_bytes,
    hash_hex,
    parse_token,
    secure_bytes,
    secure_hex,
    sha256_hex,
    verify_token,
)
from pyremu.crypto.token import TOKEN_LEN


class TestGenerateToken:
    def test_default_length_is_hex_of_token_bytes(self):
        token = generate_token()
        assert len(token) == TOKEN_LEN * 2
        assert len(bytes.fromhex(token)) == TOKEN_LEN
        assert len(generate_token(8)) == 16

    def test_tokens_differ(self):
        assert generate_token() != generate_token()

    def test_non_positive_length_rejected(self):
        with pytest.raises(ValueError):
            generate_token(0)
        with pytest.raises(ValueError):
            generate_token(-1)


class TestParseToken:
    @pytest.mark.parametrize(
        "inp, exp",
        [
            ("0aff", b"\x0a\xff"),
            ("", b""),
            ("  0AFF\n", b"\x0a\xff"),
            ("abc", None),
            ("zz", None),
        ],
    )
    def test_parse_token(self, inp: str, exp: bytes | None):
        if exp is None:
            assert parse_token(inp) is None
            return
        assert parse_token(inp) == exp


class TestVerifyToken:
    @pytest.mark.parametrize(
        "inp, exp",
        [
            (b"\x01\x02", b"\x01\x02"),
            (b"\x01\x02", "0102"),
        ],
    )
    def test_ok_side(self, inp: bytes, exp: bytes | str):
        assert verify_token(inp, exp)

    @pytest.mark.parametrize(
        "inp, exp",
        [
            (b"\x01\x02", b"\x01\x03"),
            (b"\x01\x02", "0103"),
            (b"\x01", b"\x01\x00"),
            (b"\x01\x02", "01"),
            (b"\x01", "not-hex"),
        ],
    )
    def test_fail_side(self, inp: bytes, exp: bytes | str):
        assert not verify_token(inp, exp)


class TestHashAndRandom:
    def test_hash_hex_matches_known_values(self) -> None:
        assert sha256_hex(b"abc") == (
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )
        assert hash_hex("abc") == sha256_hex(b"abc")
        assert blake2s_hex("abc", 8) == "972e9d2cd6de6402"
        assert hash_bytes("abc", "sha256", 4) == bytes.fromhex("ba7816bf")

    def test_secure_random_lengths_and_validation(self) -> None:
        assert len(secure_bytes(0)) == 0
        assert len(secure_bytes(16)) == 16
        assert len(secure_hex(8)) == 16
        with pytest.raises(ValueError):
            secure_bytes(-1)
        with pytest.raises(ValueError):
            secure_hex(0)
