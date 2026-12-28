# SPDX-LICENSE-IDENTIFIER: MIT
"""端点映像构造器与模拟器启动参数生成."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType

from bsp.trig_proto.config import endpoint_platform_params
from bsp.trig_proto.consts import (
    DEFAULT_BOOTARGS,
    DEFAULT_BSD_HARTS,
    DEFAULT_BSD_RAM_MB,
    DEFAULT_FIRMWARE,
    DEFAULT_FREEBSD_DISK,
    DEFAULT_FREEBSD_FIRMWARE,
    DEFAULT_FREEBSD_KERNEL,
    DEFAULT_FREEBSD_KERNEL_SYMBOLS,
    DEFAULT_FREEBSD_LOADER,
    DEFAULT_HARTS,
    DEFAULT_KERNEL,
    DEFAULT_KERNEL_LOAD_ADDR,
    DEFAULT_KERNEL_SYMBOLS,
    DEFAULT_RAM_MB,
    FREEBSD_RESERVED_MEM_SIZE,
    LOADER_INITRD,
    OUTPUT_DIR,
    UBOOT_LOAD_ADDR,
)
from bsp.trig_proto.types import EndpointImage
from pyremu.basic_types import AddrRange
from pyremu.platform import PlatformParams

_OS_PRESETS: Mapping[str, Mapping[str, object]] = MappingProxyType(
    {
        "linux": MappingProxyType(
            {
                "platform": endpoint_platform_params(
                    harts_num=DEFAULT_HARTS,
                    ram_mb=DEFAULT_RAM_MB,
                ),
                "firmware_path": DEFAULT_FIRMWARE,
                "kernel_path": DEFAULT_KERNEL,
                "kernel_load_addr": DEFAULT_KERNEL_LOAD_ADDR,
                "symbols_path": DEFAULT_KERNEL_SYMBOLS,
                "initrd_path": LOADER_INITRD,
                "bootargs": DEFAULT_BOOTARGS,
            }
        ),
        "bsd": MappingProxyType(
            {
                "platform": endpoint_platform_params(
                    harts_num=DEFAULT_BSD_HARTS,
                    ram_mb=DEFAULT_BSD_RAM_MB,
                    reserved_size=FREEBSD_RESERVED_MEM_SIZE,
                ),
                "firmware_path": DEFAULT_FREEBSD_FIRMWARE,
                "kernel_path": DEFAULT_FREEBSD_KERNEL,
                "kernel_load_addr": UBOOT_LOAD_ADDR,
                "symbols_path": DEFAULT_FREEBSD_KERNEL_SYMBOLS,
                "disk_image_path": DEFAULT_FREEBSD_DISK,
                "loader_path": DEFAULT_FREEBSD_LOADER,
            }
        ),
    }
)


class EndpointImageBuilder:
    """通用的端点映像构造器与启动参数生成器."""

    def __init__(self, os_name: str) -> None:
        preset = _OS_PRESETS.get(os_name)
        if preset is None:
            supported = ", ".join(_OS_PRESETS)
            raise ValueError(
                f"不支持的端点操作系统: {os_name}; 可用取值: {supported}"
            )
        self.os_name = os_name
        self.platform: PlatformParams = preset["platform"]
        self.firmware_path: Path | None = preset.get("firmware_path")
        self.kernel_path: Path | None = preset.get("kernel_path")
        self.symbols_path: Path | None = preset.get("symbols_path")
        self.initrd_path: Path | None = preset.get("initrd_path")
        self.disk_image_path: Path | None = preset.get("disk_image_path")
        self.loader_path: Path | None = preset.get("loader_path")
        self.payload_path: Path | None = None
        self.bootargs = str(preset.get("bootargs", ""))
        load_addr = preset.get("kernel_load_addr")
        self.kernel_load_addr: int | None = (
            None if load_addr is None else int(load_addr)
        )

    def default_payload_path(
        self,
        role: str,
        protocol: str,
        total_bytes: int,
        chunk_size: int,
    ) -> Path:
        suffix = "" if self.os_name == "linux" else f"-{self.os_name}"
        name = f"init-{role}-{total_bytes}-{chunk_size}-{protocol}{suffix}"
        return OUTPUT_DIR / name

    def set_ram_size(self, ram_size: int) -> None:
        self.platform = replace(
            self.platform,
            ram=AddrRange(self.platform.ram.base_addr, ram_size),
        )

    def validate_launch_inputs(
        self,
        initrd_path: Path | None,
        disk_image_path: Path | None,
        loader_path: Path | None,
    ) -> None:
        missing: list[str] = []
        if self.initrd_path is not None and initrd_path is None:
            missing.append("--initrd")
        if self.disk_image_path is not None and disk_image_path is None:
            missing.append("--disk")
        if self.loader_path is not None and loader_path is None:
            missing.append("--loader")
        if missing:
            raise ValueError(f"{self.os_name} 端点需要 {' 与 '.join(missing)}")

    def build(self) -> EndpointImage:
        if self.firmware_path is None or self.kernel_path is None:
            raise ValueError("端点映像缺少固件或内核路径")
        return EndpointImage(
            os=self.os_name,
            firmware_path=self.firmware_path,
            kernel_path=self.kernel_path,
            symbols_path=self.symbols_path,
            initrd_path=self.initrd_path,
            platform=self.platform,
            kernel_load_addr=self.kernel_load_addr,
            bootargs=self.bootargs,
            payload_path=self.payload_path,
            disk_image_path=self.disk_image_path,
            loader_path=self.loader_path,
        )

    def boot_arguments(
        self,
        image: EndpointImage,
        result_image: Path | None = None,
    ) -> list[str]:
        requests = image.platform.reserved_memory or ()
        kernel = str(image.kernel_path)
        if image.kernel_load_addr is not None:
            kernel = f"{kernel}:{image.kernel_load_addr:#x}"
        arguments = [
            str(image.firmware_path),
            "--kernel",
            kernel,
            f"--ram-base=0x{image.platform.ram.base_addr:x}",
            f"--ram-size={image.platform.ram.size >> 20}M",
            f"--rom-base=0x{image.platform.rom.base_addr:x}",
            f"--rom-size=0x{image.platform.rom.size:x}",
            "--fdt-addr=-1",
            f"--harts={image.platform.harts_num}",
        ]
        if requests:
            ranges = ",".join(
                f"0x{item.base:x}:0x{item.size:x}:{item.name}:{item.purpose}"
                for item in requests
            )
            arguments.append(f"--need-reserved-memory={ranges}")
        if image.initrd_path is not None:
            arguments.extend(["--initrd", str(image.initrd_path)])
        if image.bootargs:
            arguments.append(f"--bootargs={image.bootargs}")
        disk = (
            image.disk_image_path
            if image.disk_image_path is not None
            else result_image
        )
        if disk is not None:
            arguments.extend(["--disk", str(disk)])
        return arguments


def get_image_builder(os_name: str) -> EndpointImageBuilder:
    """按操作系统名称返回端点映像构造器."""
    return EndpointImageBuilder(os_name)
