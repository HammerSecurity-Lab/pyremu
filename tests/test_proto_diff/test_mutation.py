"""字段级变异策略的用例."""

from __future__ import annotations

import random

import pytest

from pyremu.proto_diff.frame_link import apply_patches
from pyremu.proto_diff.fuzz.fields import field_locator
from pyremu.proto_diff.fuzz.mutation import (
    MutationRequest,
    MutationStrategy,
)
from pyremu.proto_diff.protocols import ble, eth
from pyremu.utils.checksum import checksum16


def test_eth_fields_are_registered() -> None:
    assert eth.default_frame_parser() is not None


def _ipv4_tcp_frame() -> bytes:
    eth = bytes(12) + b"\x08\x00"
    ip = (
        b"\x45\x00"
        + (40).to_bytes(2, "big")
        + b"\x00\x00\x00\x00"
        + b"\x40\x06\x00\x00"
        + bytes([10, 0, 0, 1])
        + bytes([10, 0, 0, 2])
    )
    tcp = (
        (1234).to_bytes(2, "big")
        + (80).to_bytes(2, "big")
        + bytes(8)
        + b"\x50\x12"
        + (1024).to_bytes(2, "big")
        + bytes(6)
    )
    return eth + ip + tcp


def test_set_ipv4_ttl_replaces_field() -> None:
    frame = _ipv4_tcp_frame()
    patch = MutationRequest("ipv4.ttl", MutationStrategy.SET, 1).mutate(
        frame, random.Random(0)
    )

    assert patch is not None
    assert patch.offset == 22
    assert patch.delete == 1
    assert apply_patches(frame, (patch,))[22] == 1


def test_flip_tcp_flags_changes_only_flag_byte() -> None:
    frame = _ipv4_tcp_frame()
    patch = MutationRequest("tcp.flags", MutationStrategy.FLIP_BIT).mutate(
        frame, random.Random(7)
    )

    assert patch is not None
    mutated = apply_patches(frame, (patch,))
    assert mutated[:47] == frame[:47]
    assert mutated[48:] == frame[48:]
    assert mutated[47] != frame[47]


def test_unknown_field_rejected() -> None:
    with pytest.raises(ValueError):
        MutationRequest("no.such.field").mutate(
            _ipv4_tcp_frame(), random.Random(0)
        )


def test_absent_field_returns_none() -> None:
    frame = bytes(12) + b"\x08\x00" + bytes(20)
    assert MutationRequest("tcp.seq").mutate(frame, random.Random(0)) is None


def test_eth_dst_random_uses_six_bytes() -> None:
    frame = _ipv4_tcp_frame()
    patch = MutationRequest("eth.dst", MutationStrategy.RANDOM).mutate(
        frame, random.Random(3)
    )

    assert patch is not None
    assert (patch.offset, patch.delete) == (0, 6)
    assert len(patch.insert) == 6
    assert patch.expect == frame[:6]


def test_cross_field_span_covers_tcp_flags() -> None:
    """跨字段区间从起点字段首字节覆盖到终点字段末字节."""
    frame = _ipv4_tcp_frame()
    patch = MutationRequest(
        "ipv4.ttl",
        MutationStrategy.INVERT,
        end_field="tcp.flags",
    ).mutate(frame, random.Random(0))

    assert patch is not None
    # ipv4.ttl 位于偏移 22, tcp.flags 位于偏移 47.
    assert (patch.offset, patch.delete) == (22, 26)
    mutated = apply_patches(frame, (patch,))
    assert mutated[:22] == frame[:22]
    assert mutated[48:] == frame[48:]
    assert mutated[22:48] == bytes(byte ^ 0xFF for byte in frame[22:48])


def test_cross_field_rejects_unknown_end_field() -> None:
    with pytest.raises(ValueError):
        MutationRequest(
            "ipv4.ttl",
            MutationStrategy.RANDOM,
            end_field="no.such.field",
        ).mutate(_ipv4_tcp_frame(), random.Random(0))


def test_cross_field_rejects_reversed_span() -> None:
    with pytest.raises(ValueError):
        MutationRequest(
            "tcp.flags",
            MutationStrategy.RANDOM,
            end_field="ipv4.ttl",
        ).mutate(_ipv4_tcp_frame(), random.Random(0))


def test_cross_field_absent_field_returns_none() -> None:
    frame = bytes(12) + b"\x08\x00" + bytes(20)
    assert (
        MutationRequest(
            "ipv4.ttl",
            MutationStrategy.INVERT,
            end_field="tcp.flags",
        ).mutate(frame, random.Random(0))
        is None
    )


def test_invert_changes_all_bytes_in_field() -> None:
    frame = _ipv4_tcp_frame()
    patch = MutationRequest("eth.dst", MutationStrategy.INVERT).mutate(
        frame, random.Random(0)
    )
    assert patch is not None
    mutated = apply_patches(frame, (patch,))
    assert mutated[:6] == bytes(0xFF for _ in range(6))
    assert patch.delete == 6


def test_mutation_request_round_trips_end_field() -> None:
    request = MutationRequest(
        "ipv4.ttl",
        MutationStrategy.INVERT,
        end_field="tcp.flags",
    )
    assert MutationRequest.from_json(request.to_json()) == request
    assert request.field_span_label == "ipv4.ttl..tcp.flags"


def test_flip_byte_changes_multiple_bytes_in_multi_byte_field() -> None:
    """多字节字段的 flip_byte 翻转连续多个字节而不是单个字节."""
    frame = _ipv4_tcp_frame()
    for seed in range(20):
        patch = MutationRequest("tcp.seq", MutationStrategy.FLIP_BYTE).mutate(
            frame, random.Random(seed)
        )
        assert patch is not None
        assert patch.offset == 38
        assert patch.delete == 4
        changed = [
            index
            for index in range(4)
            if patch.insert[index] != patch.expect[index]
        ]
        assert 2 <= len(changed) <= 4
        assert changed == list(range(changed[0], changed[-1] + 1))


def test_heuristic_default_and_behavior() -> None:
    """默认策略为启发式; 多字节字段可产生多字节改写."""
    assert MutationRequest("tcp.flags").strategy is MutationStrategy.HEURISTIC
    frame = _ipv4_tcp_frame()
    changed_counts = []
    for seed in range(20):
        patch = MutationRequest("tcp.seq").mutate(frame, random.Random(seed))
        assert patch is not None
        assert (patch.offset, patch.delete) == (38, 4)
        changed_counts.append(
            sum(1 for old, new in zip(patch.expect, patch.insert) if old != new)
        )
    assert any(count >= 2 for count in changed_counts)


def test_heuristic_single_byte_field_changes_value() -> None:
    """单字节字段的启发式破坏仍限制在该字段内."""
    frame = _ipv4_tcp_frame()
    for seed in range(10):
        patch = MutationRequest("tcp.flags").mutate(frame, random.Random(seed))
        assert patch is not None
        assert (patch.offset, patch.delete) == (47, 1)
        assert patch.insert != patch.expect


def test_length_mismatch_changes_actual_frame_length() -> None:
    """length_mismatch 策略让实际帧长度与报头声明长度不符."""
    frame = _ipv4_tcp_frame()
    lengths = set()
    for seed in range(20):
        patch = MutationRequest(
            "frame.raw", MutationStrategy.LENGTH_MISMATCH
        ).mutate(frame, random.Random(seed))
        assert patch is not None
        assert patch.operation == "length_mismatch"
        mutated = apply_patches(frame, (patch,))
        assert len(mutated) != len(frame)
        lengths.add(len(mutated))
    assert any(length < len(frame) for length in lengths)
    assert any(length > len(frame) for length in lengths)


def test_frame_header_span_covers_network_and_transport_headers() -> None:
    frame = _ipv4_tcp_frame()
    locator = field_locator("frame.header")
    assert locator is not None
    assert locator(frame) == (0, 14 + 20 + 20)


def _ipv4_frame(protocol: int, transport: bytes) -> bytes:
    eth = bytes(12) + b"\x08\x00"
    total = 20 + len(transport)
    ip = (
        b"\x45\x00"
        + total.to_bytes(2, "big")
        + b"\x00\x00\x00\x00"
        + bytes([0x40, protocol, 0x00, 0x00])
        + bytes([10, 0, 0, 1])
        + bytes([10, 0, 0, 2])
    )
    return eth + ip + transport


def _ipv6_frame(protocol: int, transport: bytes) -> bytes:
    eth = bytes(12) + b"\x86\xdd"
    header = (
        b"\x60\x00\x00\x00"
        + len(transport).to_bytes(2, "big")
        + bytes([protocol, 64])
        + bytes([0] * 15 + [1])
        + bytes([0] * 15 + [2])
    )
    return eth + header + transport


def _verify_ipv4_header(frame: bytes) -> bool:
    return checksum16(frame[14:34]) == 0


def _verify_ipv4_transport(
    frame: bytes,
    protocol: int,
    start: int,
    end: int,
    pseudo: bool,
) -> bool:
    prefix = b""
    if pseudo:
        prefix = (
            frame[26:34]
            + bytes([0, protocol])
            + (end - start).to_bytes(2, "big")
        )
    return checksum16(prefix + frame[start:end]) == 0


def test_dependent_strategy_recomputes_tcp_and_ipv4_checksums() -> None:
    frame = _ipv4_tcp_frame()
    patch = MutationRequest("tcp.seq", MutationStrategy.DEPENDENT).mutate(
        frame, random.Random(1)
    )

    assert patch is not None
    mutated = apply_patches(frame, (patch,))
    assert len(mutated) == len(frame)
    assert mutated[38:42] != frame[38:42]
    assert _verify_ipv4_header(mutated)
    assert _verify_ipv4_transport(mutated, 6, 34, 54, True)


def test_dependent_strategy_updates_pseudo_header_checksum() -> None:
    frame = _ipv4_frame(17, bytes(8))
    patch = MutationRequest("ipv4.src", MutationStrategy.DEPENDENT).mutate(
        frame, random.Random(2)
    )

    assert patch is not None
    mutated = apply_patches(frame, (patch,))
    assert mutated[26:30] != frame[26:30]
    assert _verify_ipv4_header(mutated)
    assert _verify_ipv4_transport(mutated, 17, 34, 42, True)


def test_dependent_strategy_recomputes_icmp_checksum() -> None:
    icmp = b"\x08\x00\x00\x00\x12\x34\x00\x07"
    frame = _ipv4_frame(1, icmp)
    patch = MutationRequest("icmp.seq", MutationStrategy.DEPENDENT).mutate(
        frame, random.Random(3)
    )

    assert patch is not None
    mutated = apply_patches(frame, (patch,))
    assert mutated[40:42] != frame[40:42]
    assert _verify_ipv4_header(mutated)
    assert _verify_ipv4_transport(mutated, 1, 34, 42, False)


def test_dependent_strategy_recomputes_ipv6_udp_checksum() -> None:
    udp = b"\x04\x57\x08\xae\x00\x08\x00\x00"
    frame = _ipv6_frame(17, udp)
    patch = MutationRequest("udp.src_port", MutationStrategy.DEPENDENT).mutate(
        frame, random.Random(4)
    )

    assert patch is not None
    mutated = apply_patches(frame, (patch,))
    assert mutated[54:56] != frame[54:56]
    pseudo = (
        mutated[22:38]
        + mutated[38:54]
        + (8).to_bytes(4, "big")
        + b"\x00\x00\x00"
        + bytes([17])
    )
    assert checksum16(pseudo + mutated[54:62]) == 0


def test_dependent_strategy_restores_length_fields() -> None:
    """依赖策略不保留长度字段的独立改写, 保持其与帧结构一致."""
    udp = b"\x04\x57\x08\xae\x00\x08\x00\x00"
    ipv4 = _ipv4_frame(17, udp)
    ipv6 = _ipv6_frame(17, udp)
    cases = (
        (ipv4, "ipv4.length", 16),
        (ipv4, "udp.length", 38),
        (ipv6, "ipv6.payload_length", 18),
        (ipv6, "udp.length", 58),
    )
    for frame, field, offset in cases:
        patch = MutationRequest(field, MutationStrategy.DEPENDENT).mutate(
            frame, random.Random(5)
        )
        assert patch is not None
        mutated = apply_patches(frame, (patch,))
        assert mutated[offset : offset + 2] == frame[offset : offset + 2]


def test_dependent_mutation_splits_field_and_checksum_patches() -> None:
    """依赖策略按连续变化区间拆分补丁, 不合并为跨首部的单个补丁."""
    frame = _ipv4_tcp_frame()
    request = MutationRequest("tcp.seq", MutationStrategy.DEPENDENT)
    patches = request.mutate_all(frame, random.Random(1))

    spans = {(patch.offset, patch.delete) for patch in patches}
    assert (24, 2) in spans
    assert (50, 2) in spans
    assert any(38 <= offset < 42 for offset, _size in spans)
    assert all(size <= 4 for _offset, size in spans)
    mutated = apply_patches(frame, patches)
    assert _verify_ipv4_header(mutated)
    assert _verify_ipv4_transport(mutated, 6, 34, 54, True)


def _tcp_with_options_frame() -> bytes:
    eth = bytes(12) + b"\x08\x00"
    ip = (
        b"\x46\x00"
        + (48).to_bytes(2, "big")
        + b"\x00\x01\x40\x00"
        + bytes([64, 6, 0, 0])
        + bytes([10, 0, 0, 1])
        + bytes([10, 0, 0, 2])
        + b"\x01\x01\x08\x0a"
    )
    tcp = (
        (1234).to_bytes(2, "big")
        + (80).to_bytes(2, "big")
        + bytes(8)
        + b"\x60\x12"
        + (1024).to_bytes(2, "big")
        + b"\x00\x00"
        + (5).to_bytes(2, "big")
        + b"\x02\x04\x05\xb4"
    )
    return eth + ip + tcp


def test_new_transport_and_ip_option_fields_are_registered() -> None:
    frame = _tcp_with_options_frame()
    assert field_locator("tcp.data_offset")(frame) == (50, 1)
    assert field_locator("tcp.urgent")(frame) == (56, 2)
    assert field_locator("tcp.options")(frame) == (58, 4)
    assert field_locator("ipv4.options")(frame) == (34, 4)
    assert field_locator("ipv4.frag_offset")(frame) == (20, 2)


def test_dependent_mutation_updates_options_and_checksums() -> None:
    frame = _tcp_with_options_frame()
    patch = MutationRequest("tcp.options", MutationStrategy.DEPENDENT).mutate(
        frame, random.Random(1)
    )
    assert patch is not None
    mutated = apply_patches(frame, (patch,))
    assert mutated[58:62] != frame[58:62]
    assert checksum16(mutated[14:38]) == 0
    pseudo = mutated[26:34] + bytes([0, 6]) + (24).to_bytes(2, "big")
    assert checksum16(pseudo + mutated[38:62]) == 0


def _ipv6_extension_frame() -> bytes:
    eth = bytes(12) + b"\x86\xdd"
    header = (
        b"\x60\x00\x00\x00"
        + (16).to_bytes(2, "big")
        + bytes([0, 64])
        + bytes([0] * 15 + [1])
        + bytes([0] * 15 + [2])
    )
    hop_by_hop = bytes([17, 0]) + bytes(6)
    udp = b"\x04\x57\x08\xae\x00\x08\x00\x00"
    return eth + header + hop_by_hop + udp


def test_ipv6_extension_and_fragment_fields_are_registered() -> None:
    frame = _ipv6_extension_frame()
    assert field_locator("ipv6.extension_headers")(frame) == (54, 8)
    assert field_locator("ipv6.fragment_header")(frame) is None
    assert field_locator("ipv6.fragment_offset")(frame) is None
    fragment = (
        bytes(12)
        + b"\x86\xdd"
        + b"\x60\x00\x00\x00"
        + (16).to_bytes(2, "big")
        + bytes([44, 64])
        + bytes([0] * 15 + [1])
        + bytes([0] * 15 + [2])
        + bytes([17, 0, 0, 1])
        + b"\x00\x00\x00\x07"
        + b"\x04\x57\x08\xae\x00\x08\x00\x00"
    )
    assert field_locator("ipv6.extension_headers")(fragment) == (54, 8)
    assert field_locator("ipv6.fragment_header")(fragment) == (54, 8)
    assert field_locator("ipv6.fragment_offset")(fragment) == (56, 2)


def test_mutating_ipv6_fragment_offset_keeps_udp_checksum_valid() -> None:
    frame = (
        bytes(12)
        + b"\x86\xdd"
        + b"\x60\x00\x00\x00"
        + (16).to_bytes(2, "big")
        + bytes([44, 64])
        + bytes([0] * 15 + [1])
        + bytes([0] * 15 + [2])
        + bytes([17, 0, 0, 1])
        + b"\x00\x00\x00\x07"
        + b"\x04\x57\x08\xae\x00\x08\x00\x00"
    )
    patch = MutationRequest(
        "ipv6.fragment_offset", MutationStrategy.DEPENDENT
    ).mutate(frame, random.Random(2))
    assert patch is not None
    mutated = apply_patches(frame, (patch,))
    assert mutated[56:58] != frame[56:58]
    pseudo = (
        mutated[22:38]
        + mutated[38:54]
        + (8).to_bytes(4, "big")
        + b"\x00\x00\x00"
        + bytes([17])
    )
    assert checksum16(pseudo + mutated[62:70]) == 0


def _hci_acl_frame() -> bytes:
    return bytes.fromhex("0240200a00060001000a0102000200")


def test_dependent_hci_mutation_preserves_length_fields() -> None:
    assert ble.default_frame_parser() is not None
    frame = _hci_acl_frame()
    patch = MutationRequest("hci.handle", MutationStrategy.DEPENDENT).mutate(
        frame, random.Random(1)
    )
    assert patch is not None
    mutated = apply_patches(frame, (patch,))
    assert mutated[3:5] == frame[3:5]
    assert mutated[5:7] == frame[5:7]
    assert mutated[11:13] == frame[11:13]
    assert mutated != frame


def test_dependent_l2cap_mutation_keeps_signaling_lengths() -> None:
    frame = _hci_acl_frame()
    patch = MutationRequest(
        "l2cap.signaling_code", MutationStrategy.DEPENDENT
    ).mutate(frame, random.Random(1))
    assert patch is not None
    mutated = apply_patches(frame, (patch,))
    assert mutated[9] != frame[9]
    assert mutated[3:5] == frame[3:5]
    assert mutated[5:7] == frame[5:7]
    assert mutated[11:13] == frame[11:13]


def test_heuristic_multi_byte_field_can_flip_single_bit() -> None:
    """多字节字段的启发式变异也包含按位翻转."""
    frame = _ipv4_tcp_frame()
    operations = set()
    for seed in range(50):
        patch = MutationRequest("tcp.seq").mutate(frame, random.Random(seed))
        if patch is not None:
            operations.add(patch.operation)
    assert "flip_bit" in operations
