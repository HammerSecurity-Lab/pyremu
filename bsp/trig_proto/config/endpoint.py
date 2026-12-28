# SPDX-LICENSE-IDENTIFIER: MIT
"""端点参数与默认端点构造."""

from __future__ import annotations

from dataclasses import dataclass

from bsp.trig_proto.config.addressing import EndpointAddressing
from bsp.trig_proto.consts import (
    DEFAULT_BYTES,
    DEFAULT_CHUNK_SIZES,
    DEFAULT_ETH_CHUNK_SIZE,
    DEFAULT_NETMASK,
    DEFAULT_PORT,
    ETH_PROTOCOLS,
    PROTOCOLS,
    SERIAL_BASE,
    SPI_BASE,
    VIRTIO_NET0_BASE,
    VIRTIO_NET0_IRQ,
)


def default_chunk_size(protocol: str) -> int:
    """按协议给出载荷默认的分块字节数."""
    return DEFAULT_CHUNK_SIZES.get(protocol, DEFAULT_ETH_CHUNK_SIZE)


@dataclass(frozen=True)
class EndpointConfig:
    name: str
    role: str
    base: int
    irq: int
    mac: bytes
    ip: str
    peer_ip: str
    peer_mac: bytes = b""
    port: int = DEFAULT_PORT
    total_bytes: int = DEFAULT_BYTES
    # 端点使用的协议; 决定链路的接入方式与默认载荷.
    protocol: str = "tcp"
    # 串行外设串口与 SPI 射频的 MMIO 基址; 取 0 表示不启用.
    serial_base: int = 0
    spi_base: int = 0
    netmask: str = DEFAULT_NETMASK

    @property
    def is_sender(self) -> bool:
        return self.role == "tx"


EndpointConfigPair = tuple[EndpointConfig, EndpointConfig]


def default_endpoints(
    total_bytes: int = DEFAULT_BYTES,
    protocol: str = "tcp",
    addressing: EndpointAddressing | None = None,
) -> EndpointConfigPair:
    """发送端与接收端都使用宿主侧 virtio-net 设计."""
    addresses = addressing or EndpointAddressing()
    return (
        EndpointConfig(
            name="tx",
            role="tx",
            base=VIRTIO_NET0_BASE,
            irq=VIRTIO_NET0_IRQ,
            mac=addresses.tx_mac,
            peer_mac=addresses.rx_mac,
            ip=addresses.tx_ip,
            peer_ip=addresses.rx_ip,
            total_bytes=total_bytes,
            protocol=protocol,
            serial_base=SERIAL_BASE,
            spi_base=SPI_BASE,
            netmask=addresses.netmask,
        ),
        EndpointConfig(
            name="rx",
            role="rx",
            base=VIRTIO_NET0_BASE,
            irq=VIRTIO_NET0_IRQ,
            mac=addresses.rx_mac,
            peer_mac=addresses.tx_mac,
            ip=addresses.rx_ip,
            peer_ip=addresses.tx_ip,
            total_bytes=total_bytes,
            protocol=protocol,
            serial_base=SERIAL_BASE,
            spi_base=SPI_BASE,
            netmask=addresses.netmask,
        ),
    )


def protocol_endpoints(
    protocol: str,
    total_bytes: int = DEFAULT_BYTES,
    addressing: EndpointAddressing | None = None,
) -> EndpointConfigPair:
    """按协议给出发送端与接收端的端点参数."""
    if protocol in ETH_PROTOCOLS:
        return default_endpoints(total_bytes, protocol, addressing)
    if protocol not in PROTOCOLS:
        raise ValueError(f"未知协议: {protocol}")
    addresses = addressing or EndpointAddressing()
    return (
        EndpointConfig(
            name="tx",
            role="tx",
            base=VIRTIO_NET0_BASE,
            irq=VIRTIO_NET0_IRQ,
            mac=addresses.tx_mac,
            peer_mac=addresses.rx_mac,
            ip="",
            peer_ip="",
            total_bytes=total_bytes,
            protocol=protocol,
            serial_base=SERIAL_BASE,
            spi_base=SPI_BASE,
            netmask=addresses.netmask,
        ),
        EndpointConfig(
            name="rx",
            role="rx",
            base=VIRTIO_NET0_BASE,
            irq=VIRTIO_NET0_IRQ,
            mac=addresses.rx_mac,
            peer_mac=addresses.tx_mac,
            ip="",
            peer_ip="",
            total_bytes=total_bytes,
            protocol=protocol,
            serial_base=SERIAL_BASE,
            spi_base=SPI_BASE,
            netmask=addresses.netmask,
        ),
    )
