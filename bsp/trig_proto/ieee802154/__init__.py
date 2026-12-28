#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
"""IEEE 802.15.4 端点侧的 SPI 射频链路接线."""

from __future__ import annotations

from pyremu.emulator import Emulator
from pyremu.peripheral.link import LinkClientBackend
from pyremu.peripheral.spi import SpiMaster
from pyremu.peripheral.spi.at86rf230 import At86rf230
from pyremu.sock.net_link import NetLink


def attach_radio(
    emu: Emulator,
    link: NetLink,
    cs: int = 0,
) -> LinkClientBackend:
    """把帧级链路接入 SPI 片选上的 AT86RF230."""
    spi = emu.peripherals.get("spi")
    if not isinstance(spi, SpiMaster):
        raise RuntimeError("SPI 主控制器未注册")
    radio = spi.slave(cs)
    if not isinstance(radio, At86rf230):
        raise RuntimeError(f"片选 {cs} 上没有 AT86RF230")
    backend = LinkClientBackend(link, wake=emu.request_host_service)
    backend.bind(radio)
    radio.set_transmit(backend.transmit)
    spi.set_link_backend(backend)
    return backend


__all__ = ["attach_radio"]
