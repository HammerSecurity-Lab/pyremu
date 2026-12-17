#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT

"""virtio 的加速执行上下文与编组."""

from __future__ import annotations

from pyremu.lib import defs_gen
from pyremu.nexus.parts import FfiParts
from pyremu.nexus.peripheral.types import VirtIOInfo

# 引擎侧的设备类别, 与 Rust 的 FFI_DEV_KIND_* 一致.
FFI_DEV_KIND_VIRTIO = 2
# 与 Rust 侧 FfiVirtIoCtx 的数组长度一致.
VIRTIO_MAX_QUEUES = 2
VIRTIO_CFG_SPACE_BYTES = 32


def build_virtio_ffi(
    virtio: VirtIOInfo | None,
    plic_ctx: int = 0,
) -> FfiParts:
    ffi = defs_gen.FfiVirtIoCtx()
    if virtio is None or virtio.base == 0:
        return FfiParts(ffi, is_present=False, kind=FFI_DEV_KIND_VIRTIO)
    ffi.base = virtio.base
    ffi.device_id = virtio.device_id
    ffi.dev_feats = virtio.dev_feats
    ffi.queue_num_max = virtio.queue_num_max
    ffi.num_queues = min(len(virtio.queues), VIRTIO_MAX_QUEUES)
    for index, byte in enumerate(virtio.cfg_space[:VIRTIO_CFG_SPACE_BYTES]):
        ffi.cfg_space[index] = byte
    ffi.device_features_sel = virtio.device_features_sel
    ffi.driver_features_sel = virtio.driver_features_sel
    ffi.driver_features = virtio.driver_features
    ffi.queue_sel = virtio.queue_sel
    for index, queue in enumerate(virtio.queues[:VIRTIO_MAX_QUEUES]):
        ffi.queue_num[index] = queue.num
        ffi.queue_ready[index] = int(queue.ready)
        ffi.queue_desc[index] = queue.desc
        ffi.queue_driver[index] = queue.driver
        ffi.queue_device[index] = queue.device
        ffi.last_avail_idx[index] = queue.last_avail_idx
    ffi.status = virtio.status
    ffi.interrupt_status = virtio.interrupt_status
    if virtio.offload is not None:
        ffi.ram = virtio.ram_ptr
        ffi.ram_size = virtio.ram_size
        ffi.ram_base = virtio.ram_base
        ffi.plic = plic_ctx
        ffi.ext_irq = virtio.ext_irq
        ffi.irq = virtio.irq
        virtio.offload.fill_ffi(ffi)
    return FfiParts(ffi, kind=FFI_DEV_KIND_VIRTIO, base=ffi.base)
