# SPDX-LICENSE-IDENTIFIER: MIT
"""端点地址模型、校验与命令行参数转换."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import ipaddress

from bsp.trig_proto.consts import (
    DEFAULT_NETMASK,
    DEFAULT_RX_IP,
    DEFAULT_RX_MAC,
    DEFAULT_TX_IP,
    DEFAULT_TX_MAC,
)
from pyremu.utils.wrapper import raise_as


@dataclass(frozen=True)
class EndpointAddressing:
    """两个端点的 MAC、IPv4 地址与子网掩码."""

    tx_mac: bytes = DEFAULT_TX_MAC
    rx_mac: bytes = DEFAULT_RX_MAC
    tx_ip: str = DEFAULT_TX_IP
    rx_ip: str = DEFAULT_RX_IP
    netmask: str = DEFAULT_NETMASK

    def __post_init__(self) -> None:
        validate_mac(self.tx_mac)
        validate_mac(self.rx_mac)
        validate_ipv4(self.tx_ip)
        validate_ipv4(self.rx_ip)
        validate_netmask(self.netmask)

    def mac_for(self, role: str) -> bytes:
        return self.tx_mac if role == "tx" else self.rx_mac

    def ip_for(self, role: str) -> str:
        return self.tx_ip if role == "tx" else self.rx_ip

    def peer_ip_for(self, role: str) -> str:
        return self.rx_ip if role == "tx" else self.tx_ip


def validate_mac(mac: bytes) -> None:
    """校验 MAC 长度、非组播与非零地址."""
    if len(mac) != 6:
        raise ValueError("MAC 地址长度必须为 6 字节")
    if mac[0] & 1:
        raise ValueError(f"MAC 地址必须是单播地址: {format_mac(mac)}")
    if not any(mac):
        raise ValueError("MAC 地址不能全为零")


def parse_mac(text: str) -> bytes:
    """解析冒号分隔的 6 字节单播 MAC 地址."""
    parts = text.split(":")
    if len(parts) != 6:
        raise ValueError(f"MAC 地址须为 6 组十六进制数: {text}")
    try:
        values = [int(part, 16) for part in parts]
    except ValueError as exc:
        raise ValueError(f"MAC 地址含非法十六进制数: {text}") from exc
    if any(
        value < 0 or value > 0xFF or not part
        for value, part in zip(values, parts)
    ):
        raise ValueError(f"MAC 地址超出字节范围: {text}")
    mac = bytes(values)
    validate_mac(mac)
    return mac


def validate_ipv4(text: str) -> str:
    """校验接口使用的单播 IPv4 地址."""
    try:
        address = ipaddress.IPv4Address(text)
    except ValueError as exc:
        raise ValueError(f"无效的 IPv4 地址: {text}") from exc
    is_broadcast = str(address) == "255.255.255.255"
    if address.is_multicast or address.is_unspecified or is_broadcast:
        raise ValueError(f"IPv4 地址必须是单播地址: {text}")
    return str(address)


def validate_netmask(text: str) -> str:
    """校验连续的子网掩码."""
    try:
        mask = ipaddress.IPv4Address(text)
    except ValueError as exc:
        raise ValueError(f"无效的子网掩码: {text}") from exc
    if int(mask) == 0:
        raise ValueError("子网掩码不能为 0.0.0.0")
    inverted = int(mask) ^ 0xFFFFFFFF
    if inverted & (inverted + 1):
        raise ValueError(f"子网掩码不连续: {text}")
    return str(mask)


def parse_mac_arg(text: str) -> bytes:
    """argparse 的 MAC 地址参数转换."""
    with raise_as(
        ValueError,
        argparse.ArgumentTypeError(f"无效的 MAC 地址: {text}"),
    ):
        return parse_mac(text)


def parse_ipv4_arg(text: str) -> str:
    """argparse 的 IPv4 参数转换."""
    with raise_as(
        ValueError,
        argparse.ArgumentTypeError(f"无效的 IPv4 地址: {text}"),
    ):
        return validate_ipv4(text)


def parse_netmask_arg(text: str) -> str:
    """argparse 的 IPv4 子网掩码参数转换."""
    with raise_as(
        ValueError,
        argparse.ArgumentTypeError(f"无效的子网掩码: {text}"),
    ):
        return validate_netmask(text)


def format_mac(mac: bytes) -> str:
    """把 6 字节 MAC 地址格式化为冒号分隔文本."""
    return ":".join(f"{byte:02x}" for byte in mac)
