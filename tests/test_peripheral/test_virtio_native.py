# SPDX-LICENSE-IDENTIFIER: MIT
"""virtio 设备进入加速执行引擎的 FFI 编组与状态回写."""

from __future__ import annotations

import pytest

from pyremu.configs_gen import VIRTIO_NET0_IRQ
from pyremu.nexus import DeviceRunConfig
from pyremu.nexus.peripheral import FFI_DEV_KIND_VIRTIO
from pyremu.nexus.peripheral.build import build_device_ffi
from pyremu.peripheral.consts import (
    VIRTIO_NET_DEVICE_FEATURES,
    VIRTIO_NET_DEVICE_ID,
    VIRTIO_NET_NUM_QUEUES,
    VIRTIO_NET_QUEUE_NUM_MAX,
)
from tests.conftest import make_test_config

NET_BASE = 0x1000_7000
MAC = bytes.fromhex("020000000001")


def _net_config():
    cfg = make_test_config(uart_base=0)
    cfg.periph.configure_slot(
        "net0",
        base=NET_BASE,
        irq=VIRTIO_NET0_IRQ,
        options=(("mac", MAC),),
    )
    cfg.validate()
    return cfg


@pytest.fixture
def net_virtio_ffi(emu_factory):
    """启用单个 virtio-net 设备的模拟器与编组产物."""
    emu = emu_factory(_net_config())
    infos = emu._native_marshall_virtio()
    parts = build_device_ffi(DeviceRunConfig(virtio=infos))
    return emu, infos, parts.find(FFI_DEV_KIND_VIRTIO).ctx


def test_net_info_enters_device_ffi_table(net_virtio_ffi):
    """virtio-net 的身份、配置空间与两条队列编组为引擎上下文."""
    _emu, infos, ctx = net_virtio_ffi
    assert len(infos) == 1
    info = infos[0]
    assert info.name == "net0"
    assert info.base == NET_BASE
    assert info.device_id == VIRTIO_NET_DEVICE_ID
    assert info.dev_feats == VIRTIO_NET_DEVICE_FEATURES
    assert bytes(info.cfg_space[:6]) == MAC
    assert len(info.queues) == VIRTIO_NET_NUM_QUEUES
    assert ctx.device_id == VIRTIO_NET_DEVICE_ID
    assert ctx.num_queues == VIRTIO_NET_NUM_QUEUES
    assert ctx.queue_num_max == VIRTIO_NET_QUEUE_NUM_MAX
    assert ctx.queue_num[0] == VIRTIO_NET_QUEUE_NUM_MAX
    assert ctx.queue_num[1] == VIRTIO_NET_QUEUE_NUM_MAX
    assert bytes(ctx.cfg_space[:6]) == MAC


def test_engine_writes_sync_back_to_net_device(net_virtio_ffi):
    """引擎改写寄存器与队列字段后回写到对应的设备与队列."""
    net_emu, infos, ctx = net_virtio_ffi
    ctx.device_features_sel = 1
    ctx.driver_features_sel = 0
    ctx.driver_features = 0xAB
    ctx.queue_sel = 1
    ctx.queue_num[1] = 128
    ctx.queue_ready[1] = 1
    ctx.queue_desc[1] = 0x1000
    ctx.queue_driver[1] = 0x2000
    ctx.queue_device[1] = 0x3000
    ctx.status = 0x0F
    ctx.interrupt_status = 1

    net_emu._native_unmarshall_virtio((ctx,), infos)

    mmio = net_emu.peripherals["net0"].mmio
    assert mmio.device_features_sel == 1
    assert mmio.driver_features == 0xAB
    assert mmio.queue_sel == 1
    assert mmio.status == 0x0F
    assert mmio.interrupt_status == 1
    tx = mmio.queues[1]
    assert tx.num == 128
    assert tx.ready
    assert tx.desc == 0x1000
    assert tx.driver == 0x2000
    assert tx.device == 0x3000
    rx = mmio.queues[0]
    assert not rx.ready
    assert rx.desc == 0


def test_net_notify_leaves_queue_to_replayed_store(net_virtio_ffi):
    """网卡 QueueNotify 挂起标志被清除, 队列由随后的存储指令重放处理."""
    net_emu, infos, ctx = net_virtio_ffi
    ctx.notify_pending = 1
    ctx.notify_queue = 1

    net_emu._native_unmarshall_virtio((ctx,), infos)

    assert ctx.notify_pending == 0
