# SPDX-LICENSE-IDENTIFIER: MIT
"""virtio-net 的 PCIe 功能与传输层挂接."""

from __future__ import annotations

from dataclasses import dataclass

from pyremu.peripheral.consts import (
    VIRTIO_MMIO_SIZE,
    VIRTIO_NET_DEVICE_ID,
)
from pyremu.peripheral.pci.config import (
    PciFunctionConfig,
)
from pyremu.peripheral.pci.ecam import PciHostBridge
from pyremu.peripheral.pci.sriov import PciSRIOVController
from pyremu.peripheral.pci.types import (
    PciBarSpec,
    PciBdf,
    PciDeviceSpec,
    PciMsiXSpec,
    PciSRIOVSpec,
)
from pyremu.peripheral.virtio.net import NetBackend, VirtIONet

VIRTIO_PCI_VENDOR_ID = 0x1AF4
VIRTIO_PCI_NET_CLASS_CODE = 0x020000
VIRTIO_PCI_BAR0_SIZE = 0x4000
VIRTIO_PCI_MSIX_TABLE_OFFSET = 0x1000
VIRTIO_PCI_MSIX_PBA_OFFSET = 0x2000
VIRTIO_PCI_MSIX_VECTORS = 2


AttachedVirtio = tuple[PciFunctionConfig, "PciVirtioNetRuntime"]


class PciVirtioNetRuntime:
    """PCIe virtio-net 功能与 VirtIONet 设备语义之间的运行时绑定."""

    def __init__(
        self,
        bridge: PciHostBridge,
        bdf: PciBdf,
        mac: bytes,
        backend: NetBackend | None = None,
    ) -> None:
        self._bridge = bridge
        self._bdf = bdf
        self._function: PciFunctionConfig | None = None
        self._net = VirtIONet(
            mem_read=self._read_dma,
            mem_write=self._write_dma,
            mac=mac,
            backend=backend,
            irq_sink=(1, self._on_irq),
        )

    @property
    def net(self) -> VirtIONet:
        return self._net

    @property
    def mac(self) -> bytes:
        return self._net.mac

    def bind_function(self, function: PciFunctionConfig) -> None:
        self._function = function

    def _read_dma(self, addr: int, size: int) -> bytes:
        return self._bridge.dma_read(self._bdf.requester_id, addr, size)

    def _write_dma(self, addr: int, data: bytes) -> None:
        self._bridge.dma_write(self._bdf.requester_id, addr, data)

    def _on_irq(self, source: int, is_high: bool) -> None:
        del source
        if is_high and self._function is not None:
            self._function.raise_msix(0)

    def read_bar(
        self,
        bar_index: int,
        offset: int,
        size: int,
    ) -> bytes | None:
        if bar_index != 0 or offset + size > VIRTIO_MMIO_SIZE:
            return None
        return self._net.read(offset, size)

    def write_bar(self, bar_index: int, offset: int, data: bytes) -> bool:
        if bar_index != 0 or offset + len(data) > VIRTIO_MMIO_SIZE:
            return False
        self._net.write(offset, data)
        return True

    def reset(self) -> None:
        self._net.reset()

    @classmethod
    def device_spec(
        cls,
        name: str = "virtio-net",
        total_vfs: int = 0,
        vf_device_id: int = 0x1042,
        first_vf_offset: int = 1,
        vf_stride: int = 1,
    ) -> PciDeviceSpec:
        """构造 virtio-net 的 PCIe 功能定义."""
        bars = (
            PciBarSpec(
                index=0,
                size=VIRTIO_PCI_BAR0_SIZE,
                is_prefetchable=True,
            ),
        )
        msix = PciMsiXSpec(
            bar_index=0,
            table_offset=VIRTIO_PCI_MSIX_TABLE_OFFSET,
            pba_offset=VIRTIO_PCI_MSIX_PBA_OFFSET,
            vector_count=VIRTIO_PCI_MSIX_VECTORS,
        )
        sriov = (
            PciSRIOVSpec(
                total_vfs=total_vfs,
                vf_device_id=vf_device_id,
                vf_bars=bars,
                first_vf_offset=first_vf_offset,
                vf_stride=vf_stride,
            )
            if total_vfs > 0
            else None
        )
        return PciDeviceSpec(
            name=name,
            kind="virtio_net",
            vendor_id=VIRTIO_PCI_VENDOR_ID,
            device_id=VIRTIO_NET_DEVICE_ID,
            class_code=VIRTIO_PCI_NET_CLASS_CODE,
            revision_id=0,
            bars=bars,
            msix=msix,
            sriov=sriov,
        )

    @staticmethod
    def _vf_mac(mac: bytes, index: int) -> bytes:
        return mac[:5] + bytes(((mac[5] + index + 1) & 0xFF,))

    @classmethod
    def attach(
        cls,
        bridge: PciHostBridge,
        bdf: PciBdf,
        mac: bytes,
        options: VirtioPciOptions | None = None,
    ) -> AttachedVirtio:
        """在主机桥上挂接 virtio-net 的 PCIe 功能并返回其运行时."""
        options = options or VirtioPciOptions()
        spec = cls.device_spec(
            total_vfs=options.total_vfs,
            vf_device_id=options.vf_device_id,
            first_vf_offset=options.first_vf_offset,
            vf_stride=options.vf_stride,
        )
        runtime = cls(
            bridge,
            bdf,
            mac,
            backend=options.backend,
        )
        function = bridge.add_function(bdf, spec, runtime=runtime)
        if options.total_vfs > 0:
            controller = PciSRIOVController(
                bridge,
                bdf,
                spec,
                runtime_factory=lambda vf_bdf, index: cls(
                    bridge,
                    vf_bdf,
                    cls._vf_mac(mac, index),
                ),
            )
            function.set_sriov_handler(controller)
        return function, runtime


@dataclass(frozen=True, slots=True)
class VirtioPciOptions:
    """virtio-net PCIe 功能的挂接选项."""

    backend: NetBackend | None = None
    total_vfs: int = 0
    vf_device_id: int = 0x1042
    first_vf_offset: int = 1
    vf_stride: int = 1


__all__ = [
    "PciVirtioNetRuntime",
    "VirtioPciOptions",
]
