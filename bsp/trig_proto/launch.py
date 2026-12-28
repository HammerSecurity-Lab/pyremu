#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
协议通信端启动器.

标准 S 模式 Linux, 单张 virtio_net. 链路由调用方传入: 共享内存方式由
``session`` 在 fork 之前建立队列, 套接字方式由本模块连接 Broker.
"""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
import sys
import time

from bsp.trig_proto import boot_snapshot
from bsp.trig_proto.args import get_image_builder, parse_launch_args
from bsp.trig_proto.config import (
    configure_endpoint_peripherals,
    EndpointConfig,
)
from bsp.trig_proto.consts import (
    DEFAULT_KERNEL_LOAD_ADDR,
    ETH_PROTOCOLS,
    EXTRA_VIRTIO_BLK_BASE,
    EXTRA_VIRTIO_BLK_IRQ,
)
from bsp.trig_proto.hci import attach_hci_serial, HciSerialLink
from bsp.trig_proto.ieee802154 import attach_radio
from bsp.trig_proto.types import (
    EndpointImage,
    EndpointLaunch,
    SnapshotTarget,
)
from pyremu.basic_types.exceptions import ElfFormatError, TimeoutError
from pyremu.cli import setup_logger
from pyremu.debug.cli.args import ArgParserBuilder
from pyremu.debug.cli.boot import BootLoader
from pyremu.debug.cli.context import BootContext
from pyremu.debug.cli.images import ImageLoader
from pyremu.debug.cli.platform import PlatformLoader
from pyremu.debug.local.backend import LocalBackend
from pyremu.debug.remote import DebugServer, DebugService
from pyremu.emulator import Emulator, RunStopReason
from pyremu.peripheral.link import LinkClientBackend
from pyremu.peripheral.virtio.net import VirtIONet
from pyremu.platform import PlatformConfig, VirtioBlkConfig
from pyremu.proto_diff.protocols.ble.controller import MinimalController
from pyremu.snapshot import SnapshotArchive, SnapshotError
from pyremu.sock.net_link import NetLink, SocketNetLink
from pyremu.sock.rdp.private.adapter import PrivateAdapter
from pyremu.trace import BlockTracer

EmulatorBoot = tuple[Emulator, BootContext]
SnapshotAddress = tuple[Path, int]
OpenedEndpoint = tuple[Emulator, bool]
AttachedLink = tuple[VirtIONet, LinkClientBackend]
QueryServicePair = tuple[DebugServer, DebugService]


def _prepare_emulator(
    image: EndpointImage,
    endpoint: EndpointConfig,
    result_image: Path | None = None,
) -> EmulatorBoot:
    boot_args = get_image_builder(image.os).boot_arguments(
        image,
        result_image,
    )
    ns = ArgParserBuilder.build().parse_args(boot_args)
    setup_logger(ns.log_level)
    ctx = BootContext(ns=ns)
    PlatformLoader.prepare_platform(ctx)
    ImageLoader.prepare_firmware(ctx)
    PlatformLoader.prepare_peripherals(ctx)
    configure_endpoint_peripherals(ctx.periph, endpoint)
    _configure_extra_blk(ctx.periph, image, result_image)
    ctx.bootargs = image.bootargs
    ns.bootargs = image.bootargs
    platform = PlatformLoader.platform_config(ctx)
    emu = Emulator(platform, bootargs=ctx.bootargs)
    return emu, ctx


def _configure_extra_blk(
    periph,
    image: EndpointImage,
    result_image: Path | None,
) -> None:
    """根磁盘引导的端点把结果盘挂到第二个 virtio-blk."""
    if image.disk_image_path is None or result_image is None:
        return
    periph.extra_virtio_blks = (
        VirtioBlkConfig(
            base=EXTRA_VIRTIO_BLK_BASE,
            irq=EXTRA_VIRTIO_BLK_IRQ,
            image=str(result_image),
            name="virtio_blk1",
        ),
    )


def apply_result_image(
    config: PlatformConfig,
    image: EndpointImage,
    result_image: Path | None,
) -> None:
    """把快照恢复后的平台配置指向本次运行的结果盘."""
    if image.disk_image_path is not None:
        if result_image is None:
            return
        blocks = list(config.periph.extra_virtio_blks)
        if blocks:
            blocks[0] = replace(blocks[0], image=str(result_image))
        else:
            blocks.append(
                VirtioBlkConfig(
                    base=EXTRA_VIRTIO_BLK_BASE,
                    irq=EXTRA_VIRTIO_BLK_IRQ,
                    image=str(result_image),
                    name="virtio_blk1",
                )
            )
        config.periph.extra_virtio_blks = tuple(blocks)
        return
    config.disk_image = None if result_image is None else str(result_image)


def _boot(
    image: EndpointImage,
    endpoint: EndpointConfig,
    result_image: Path | None = None,
) -> Emulator:
    emu, ctx = _prepare_emulator(image, endpoint, result_image)
    ns = ctx.ns
    emu.load_firmware(
        ctx.image,
        load_offset=ctx.load_offset,
        source=ns.firmware,
    )
    for hart in emu.harts:
        hart.pc = ctx.prog_cnt
    BootLoader.load_boot_images(ctx, emu)
    BootLoader.apply_entry(ctx, emu)
    ImageLoader.load_kernel_image(
        emu,
        ns.kernel,
        default_addr=(
            image.kernel_load_addr
            if image.kernel_load_addr is not None
            else DEFAULT_KERNEL_LOAD_ADDR
        ),
    )
    return emu


def snapshot_target(
    launch: EndpointLaunch,
) -> SnapshotAddress | None:
    """返回端点快照文件路径与 /init 入口地址."""
    target = _snapshot_target(launch)
    if target is None:
        return None
    return target.path, target.init_entry


def _snapshot_target(launch: EndpointLaunch) -> SnapshotTarget | None:
    if launch.snapshot_path is not None:
        return SnapshotTarget(launch.snapshot_path, launch.snapshot_init_entry)
    if launch.snapshot_dir is None:
        return None
    try:
        if launch.image.loader_path is not None:
            entry, init_digest = boot_snapshot.loader_identity(
                launch.image.loader_path
            )
        elif launch.image.initrd_path is not None:
            entry, init_digest = boot_snapshot.initrd_identity(
                launch.image.initrd_path
            )
        else:
            print("snapshot unavailable: 缺少引导输入", flush=True)
            return None
        key = boot_snapshot.cache_key(launch, init_digest)
    except (OSError, ValueError, ElfFormatError) as exc:
        print(f"snapshot unavailable: {exc}", flush=True)
        return None
    directory = launch.snapshot_dir.expanduser().resolve()
    return SnapshotTarget(directory / f"{key}.snap", entry)


def _restore_snapshot(
    launch: EndpointLaunch,
    snapshot_path: Path,
) -> Emulator:
    archive = SnapshotArchive(snapshot_path)
    metadata = archive.read_metadata()
    platform = metadata.get("platform")
    platform_data = (
        platform.get("config") if isinstance(platform, dict) else None
    )
    if not isinstance(platform_data, dict):
        raise ValueError("快照缺少平台配置")
    config = PlatformConfig.from_dict(platform_data)
    apply_result_image(config, launch.image, launch.result_image)
    emu = Emulator(config, bootargs=launch.image.bootargs)
    try:
        archive.load(emu)
    except BaseException:
        emu.close()
        raise
    return emu


def _open_endpoint(
    launch: EndpointLaunch,
    target: SnapshotTarget | None,
) -> OpenedEndpoint:
    if target is not None and target.path.is_file():
        try:
            emu = _restore_snapshot(launch, target.path)
            print(f"snapshot restored: {target.path.name}", flush=True)
            return emu, True
        except (OSError, SnapshotError, ValueError) as exc:
            print(f"snapshot restore failed: {exc}", flush=True)
            target.path.unlink(missing_ok=True)
    emu = _boot(launch.image, launch.endpoint, launch.result_image)
    if target is not None:
        print(f"snapshot miss: {target.path.name}", flush=True)
    return emu, False


def _save_startup_snapshot(
    emu: Emulator,
    target: SnapshotTarget,
) -> None:
    try:
        target.path.parent.mkdir(parents=True, exist_ok=True)
        SnapshotArchive(target.path).save(emu, codec="zlib")
        print(f"snapshot saved: {target.path.name}", flush=True)
    except (OSError, SnapshotError, ValueError) as exc:
        print(f"snapshot save failed: {exc}", flush=True)
        target.path.unlink(missing_ok=True)


def _advance_to_init(
    emu: Emulator,
    target: SnapshotTarget,
    timeout_s: float,
) -> bool:
    """运行到 /init 入口断点; 未命中断点时返回 False."""
    emu.add_breakpoint(target.init_entry)
    try:
        emu.run(timeout=timeout_s, yield_every=0)
    finally:
        emu.remove_breakpoint(target.init_entry)
    return emu.stop_reason == RunStopReason.BREAKPOINT


def prepare_snapshot(
    launch: EndpointLaunch,
    timeout_s: float | None = None,
) -> bool:
    """建立指定端点在 /init 入口的启动快照; 已有快照时直接复用."""
    target = _snapshot_target(launch)
    if target is None:
        return False
    if target.path.is_file():
        return True
    emu = _boot(launch.image, launch.endpoint, launch.result_image)
    try:
        timeout = launch.timeout_s if timeout_s is None else timeout_s
        if _advance_to_init(emu, target, timeout):
            _save_startup_snapshot(emu, target)
            return target.path.is_file()
        print(
            "snapshot prepare failed: /init breakpoint not reached",
            flush=True,
        )
        return False
    finally:
        emu.close()


def attach_link(
    emu: Emulator,
    link: NetLink,
) -> AttachedLink:
    """把帧级链路接入 virtio_net, 返回设备与后端."""
    net = emu.peripherals.get("net0")
    if not isinstance(net, VirtIONet):
        raise RuntimeError("virtio_net is not registered")
    plic = emu.interrupts.plic
    is_native = (
        emu._native.hart_states is not None
        and emu.harts_num == 1
        and plic is not None
        and plic.base_addr != 0
    )
    offload = net.enable_native_offload() if is_native else None
    backend = LinkClientBackend(
        link,
        wake=(
            emu.request_device_service
            if offload is not None
            else emu.request_host_service
        ),
        direct_sink=offload.feed_rx if offload is not None else None,
    )
    net.set_backend(backend)
    return net, backend


def attach_protocol_link(
    emu: Emulator,
    link: NetLink,
    launch: EndpointLaunch,
) -> HciSerialLink | LinkClientBackend | None:
    """按端点协议把链路接入对应设备; 返回须保持存活并可停止的对象."""
    if launch.protocol in ETH_PROTOCOLS:
        _net, backend = attach_link(emu, link)
        return backend
    if launch.protocol == "hci":
        # HCI 事件的 BD_ADDR 字段按小端字节序传输.
        controller = MinimalController(
            address=launch.endpoint.mac[::-1],
            peer_address=(
                launch.endpoint.peer_mac[::-1]
                if launch.endpoint.peer_mac
                else None
            ),
            defer_unconnected_acl=True,
        )
        return attach_hci_serial(emu, link, controller)
    if launch.protocol == "ieee802154":
        return attach_radio(emu, link)
    raise ValueError(f"未知协议: {launch.protocol}")


def _prepare_endpoint_timeout(
    emu: Emulator,
    launch: EndpointLaunch,
    target: SnapshotTarget | None,
    is_restored: bool,
) -> float | None:
    if is_restored or target is None:
        return launch.timeout_s
    started = time.monotonic()
    if not _advance_to_init(emu, target, launch.timeout_s):
        return None
    _save_startup_snapshot(emu, target)
    return max(0.001, launch.timeout_s - (time.monotonic() - started))


def start_query_service(
    emu: Emulator,
    launch: EndpointLaunch,
) -> QueryServicePair | None:
    """启动端点查询服务; 未配置端口或绑定失败时返回 None."""
    if not launch.query_port:
        return None
    service = DebugService(LocalBackend(emu))
    server = DebugServer(
        service,
        PrivateAdapter(),
        port=launch.query_port,
    )
    try:
        server.start()
    except OSError as exc:
        print(f"query service failed: {exc}", flush=True)
        return None
    return server, service


def stop_query_service(
    service_pair: QueryServicePair | None,
) -> None:
    if service_pair is None:
        return
    server, service = service_pair
    service.set_state("exiting")
    server.stop()


def _start_query_server(
    emu: Emulator,
    launch: EndpointLaunch,
    stack: ExitStack,
) -> None:
    service_pair = start_query_service(emu, launch)
    if service_pair is None:
        return
    stack.callback(stop_query_service, service_pair)


def _start_tracer(
    emu: Emulator,
    trace_path: Path | None,
) -> BlockTracer | None:
    """按需把基本块追踪器挂到端点上; 未指定导出路径时返回 None."""
    if trace_path is None:
        return None
    tracer = BlockTracer()
    tracer.attach(emu)
    return tracer


def _run_endpoint_session(
    emu: Emulator,
    launch: EndpointLaunch,
    link: NetLink | None,
    timeout: float,
    stack: ExitStack,
) -> None:
    if link is not None:
        protocol_link = attach_protocol_link(emu, link, launch)
        if protocol_link is not None:
            stack.callback(protocol_link.stop)
    _start_query_server(emu, launch, stack)
    # 端点为独立进程且只有一个 hart, 不需要让出处理器; 默认让出等待
    # 会把每次设备队列通知的往返延后 yield_interval.
    try:
        emu.run(timeout=timeout, yield_every=0)
    except TimeoutError:
        print("endpoint: timeout", flush=True)


def run_endpoint(
    launch: EndpointLaunch,
    link: NetLink | None,
) -> None:
    """引导并运行端点; 链路为 ``None`` 时不接入网络后端."""
    target = _snapshot_target(launch)
    with ExitStack() as stack:
        emu, is_restored = _open_endpoint(launch, target)
        if link is not None:
            stack.callback(link.close)
        stack.callback(emu.close)
        tracer = _start_tracer(emu, launch.trace_path)
        try:
            timeout = _prepare_endpoint_timeout(
                emu,
                launch,
                target,
                is_restored,
            )
            if timeout is not None:
                _run_endpoint_session(emu, launch, link, timeout, stack)
        finally:
            if tracer is not None:
                tracer.export(launch.trace_path)


def main() -> int:
    endpoint_launch, link_path = parse_launch_args(sys.argv[1:])
    link = SocketNetLink(path=link_path) if link_path is not None else None
    run_endpoint(endpoint_launch, link)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
