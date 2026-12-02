#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""virtio-net MMIO 网络设备 (virtio v1.2 规范).

只承载设备语义: feature 集合、0x100 起的配置空间以及接收与发送两条
virtqueue 的处理。配置空间含 MAC、链路状态、队列对数、MTU。
MMIO 寄存器堆与 virtqueue 遍历由
[virtio_mmio](pyremu/peripheral/virtio_mmio.py) 提供。

特性:
- virtio v1.0+ MMIO 传输层 (modern, 非 legacy)
- 双 virtqueue (queue 0 接收, queue 1 发送)
- 只声明 VIRTIO_F_VERSION_1 与 VIRTIO_NET_F_MAC
- 以太帧的收发经 NetBackend 交给后端, 本轮唯一实现是回环
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import deque
from collections.abc import Callable

from pyremu.memory.bus import Device
from pyremu.peripheral.consts import (
    DEFAULT_VIRTIO_NET_S_MAC,
    ETHERNET_FRAME_MAX,
    ETHERNET_HEADER_SIZE,
    ETHERNET_MTU,
    VIRTIO_MMIO_INT_VRING,
    VIRTIO_MMIO_QUEUE_NOTIFY,
    VIRTIO_MMIO_SIZE,
    VIRTIO_NET_CFG_MAC,
    VIRTIO_NET_CFG_MAX_VQ_PAIRS,
    VIRTIO_NET_CFG_MTU,
    VIRTIO_NET_CFG_SIZE,
    VIRTIO_NET_CFG_STATUS,
    VIRTIO_NET_CHAIN_MAX_DESC,
    VIRTIO_NET_DEVICE_FEATURES,
    VIRTIO_NET_DEVICE_ID,
    VIRTIO_NET_HDR_SIZE,
    VIRTIO_NET_NUM_QUEUES,
    VIRTIO_NET_QUEUE_NUM_MAX,
    VIRTIO_NET_RX_QUEUE,
    VIRTIO_NET_RX_QUEUE_LIMIT,
    VIRTIO_NET_S_LINK_UP,
    VIRTIO_NET_TX_QUEUE,
    VRING_DESC_F_WRITE,
)
from pyremu.peripheral.virtio_mmio import (
    VirtioMMIO,
    VirtioMMIOConfig,
    VirtqDesc,
    VirtQueue,
)


class NetBackend(ABC):
    """以太帧的收发后端 — 设备与链路之间的接缝.

    设备只把待发帧交给后端, 并从后端接收到达帧; 帧的走向 (回环、tap 设备、
    双端口互联) 全由后端决定。本轮唯一实现是 LoopbackBackend。

    后端由设备持有, 故后端不得强引用设备: 二者互相持有, 该环使设备及其持有的主存
    不经引用计数释放。
    """

    def bind(self, device: VirtIONet) -> None:
        """绑定收发帧的设备. 设备构造时调用一次.

        默认实现为空操作: 同步回环的帧经 transmit 的返回值交回调用方,
        后端不必保存设备. 帧从宿主异步到达的后端覆写本方法,
        覆写实现只能保存设备的弱引用.
        """

    @abstractmethod
    def transmit(self, tx_frame: bytes) -> bytes | None:
        """发送一个以太帧, 并给出应交给本设备接收路径的帧.

        Args:
            tx_frame: 待发送的完整以太帧, 不含 virtio_net_hdr.

        Returns:
            待交给本设备接收路径的帧; 不回环的后端返回 None.
        """


class LoopbackBackend(NetBackend):
    """回环后端 — 帧原样送回调用方的接收路径, 不做任何首部改写.

    由此 "飞地内 UDP 自收自发" 无需特例即可成立: 发往本机 IP 的报文先触发 ARP
    请求, 该请求回环回来后由本机协议栈应答, 应答再回环回来填入 ARP 表, 之后 UDP
    报文以本机 MAC 为目的发出并回环到本机的接收路径。

    终止性: 接收路径不发送帧, 故回环的帧不会再进入发送路径;
    协议栈对 ARP 应答不再回以应答。
    """

    def transmit(self, tx_frame: bytes) -> bytes | None:
        """把待发帧原样作为待投递到接收路径的帧交回调用方."""
        return tx_frame


class VirtIONet(Device):
    """virtio-net MMIO 网络设备.

    通过 MMIO 寄存器接口暴露一个 virtio-net 设备, 受调试程序内核与飞地运行时
    各自以标准 virtio-net 驱动收发以太帧。帧的投递目标由 NetBackend 决定。

    Usage::

        net = VirtIONet(
            mem_read=bus.read,
            mem_write=bus.write,
            mac=DEFAULT_VIRTIO_NET_S_MAC,
            irq_sink=(VIRTIO_NET_S_IRQ, irq_sink),
        )
        bus.add_device(0x1000_7000, net)
    """

    def __init__(
        self,
        mem_read: Callable[[int, int], bytes],
        mem_write: Callable[[int, bytes], None],
        mac: bytes = DEFAULT_VIRTIO_NET_S_MAC,
        backend: NetBackend | None = None,
        irq_sink: tuple[int, Callable[[int, bool], None]] | None = None,
    ) -> None:
        """irq_sink 为 (中断源编号, 中断投递目标), 未给出时本设备不投递中断."""
        if len(mac) != 6:
            raise ValueError(f"MAC 地址须为 6 字节, 实际 {len(mac)} 字节")

        self.base_addr = 0
        self.size = VIRTIO_MMIO_SIZE

        # 待收帧队列: 帧到达时若无空闲缓冲区则在此暂存, 待驱动挂上缓冲区后补投。
        self._rx_frames: deque[bytes] = deque()
        # 因缓冲区不足或队列已满而丢弃的帧数
        self._rx_dropped = 0

        # MAC 与链路状态在 mmio 构造时使用, 故两个字段都先于它赋值
        self._mac = bytes(mac)
        self._link_up = True

        self._backend = backend if backend is not None else LoopbackBackend()
        self._backend.bind(self)

        # 中断投递: 完成中断经 irq_sink 给出的投递目标上报;
        # 中断源号为 0 或未给出投递目标时不投递. 调用方应传设备中断投递目标
        # DeviceIrqSink, 它除置位中断控制器外还通知加速执行引擎并唤醒
        # 进入 WFI 的 hart, 直接调用控制器会略过这两步.
        irq, on_irq = irq_sink if irq_sink is not None else (0, None)
        self.mmio = VirtioMMIO(
            VirtioMMIOConfig(
                dev_id=VIRTIO_NET_DEVICE_ID,
                dev_feats=VIRTIO_NET_DEVICE_FEATURES,
                queue_num=VIRTIO_NET_NUM_QUEUES,
                max_queue_num=VIRTIO_NET_QUEUE_NUM_MAX,
                read_fn=mem_read,
                write_fn=mem_write,
                irq=irq,
                irq_resp_fn=on_irq,
                cfg_space_data=self._build_config_space(),
                chain_max_desc=VIRTIO_NET_CHAIN_MAX_DESC,
            )
        )

    def read(self, offset: int, size: int) -> bytes:
        return self.mmio.read(offset, size)

    def write(self, offset: int, data: bytes) -> None:
        """写入 MMIO. QueueNotify 交给本设备, 其余交给传输层."""
        if offset == VIRTIO_MMIO_QUEUE_NOTIFY and len(data) in (1, 2, 4):
            self._notify_queue(int.from_bytes(data, "little"))
            return
        self.mmio.write(offset, data)

    def process_queue(self, index: int, max_descriptors: int = 0) -> bool:
        """处理第 *index* 条队列中待处理的请求."""
        return self.mmio.process_queue(
            index, self._handle_request, max_descriptors
        )

    def reset(self) -> None:
        """重置 virtqueue、待收帧与设备状态."""
        self._rx_frames.clear()
        self._rx_dropped = 0
        self.mmio.reset()

    @property
    def irq(self) -> int:
        """本设备的中断源编号, 0 表示不投递中断."""
        return self.mmio.irq

    @property
    def mac(self) -> bytes:
        """本设备的 MAC 地址."""
        return self._mac

    @property
    def rx_dropped(self) -> int:
        """因缺少接收缓冲区或待收队列已满而丢弃的帧数."""
        return self._rx_dropped

    @property
    def rx_pending(self) -> int:
        """已到达但尚未交给驱动的帧数."""
        return len(self._rx_frames)

    def deliver_frame(self, frame: bytes) -> None:
        """把一个到达帧交给接收路径. 由后端调用, 回环后端也经由此处投递."""
        if len(frame) > ETHERNET_FRAME_MAX:
            # 超长帧按丢弃处理: 接收缓冲区按以太帧上界配置, 收下也放不进缓冲区。
            self._rx_dropped += 1
            return
        if len(self._rx_frames) >= VIRTIO_NET_RX_QUEUE_LIMIT:
            self._rx_dropped += 1
            return
        self._rx_frames.append(bytes(frame))
        self._fill_rx_buffers()

    def raise_irq(self) -> None:
        """拉高本设备中断源."""
        self.mmio.raise_irq()

    def lower_irq_if_idle(self) -> None:
        """中断已被确认且无残留状态位时, 拉低中断源."""
        self.mmio.lower_irq_if_idle()

    def _build_config_space(self) -> bytearray:
        """按当前的 MAC 与链路状态构造配置空间的字节映像."""
        cfg = bytearray(VIRTIO_NET_CFG_SIZE)
        cfg[VIRTIO_NET_CFG_MAC : VIRTIO_NET_CFG_MAC + 6] = self._mac
        status = VIRTIO_NET_S_LINK_UP if self._link_up else 0
        cfg[VIRTIO_NET_CFG_STATUS : VIRTIO_NET_CFG_STATUS + 2] = (
            status.to_bytes(2, "little")
        )
        # 未协商 VIRTIO_NET_F_MQ, 队列对数恒为 1
        pairs = (1).to_bytes(2, "little")
        cfg[VIRTIO_NET_CFG_MAX_VQ_PAIRS : VIRTIO_NET_CFG_MAX_VQ_PAIRS + 2] = (
            pairs
        )
        cfg[VIRTIO_NET_CFG_MTU : VIRTIO_NET_CFG_MTU + 2] = (
            ETHERNET_MTU.to_bytes(2, "little")
        )
        return cfg

    def _notify_queue(self, index: int) -> None:
        """队列通知的入口. 队列存在且已就绪时按队列方向分派.

        接收队列不能走传输层的通用遍历: 通用遍历会把驱动挂上的每个缓冲区都当作
        一条待处理的请求消费掉, 而没有到达帧时该缓冲区必须留在可用环里。故接收
        队列的通知只用来触发补投, 由本设备把待收帧写进缓冲区。
        """
        queue = self.mmio.queue_at(index)
        if queue is None or not queue.ready:
            return
        if index == VIRTIO_NET_RX_QUEUE:
            self._fill_rx_buffers()
            return
        self.process_queue(index)

    def _handle_request(
        self,
        queue: VirtQueue,
        chain: list[VirtqDesc],
    ) -> tuple[bool, int]:
        """处理一个描述符链. 只有发送队列经此路径.

        Returns:
            (是否成功, 记入 used ring 的写入字节数)。发送方向设备只读不写,
            故写入字节数恒为 0.
        """
        if queue.index != VIRTIO_NET_TX_QUEUE:
            return False, 0
        return self._handle_tx(chain)

    def _handle_tx(self, chain: list[VirtqDesc]) -> tuple[bool, int]:
        """取出一个待发帧并交给后端. 缓冲区布局为 virtio_net_hdr 后接以太帧.

        首部与帧可同处一个描述符, 也可分处相邻的若干描述符, 故先按链顺序拼出完整
        字节序列再切掉首部。
        """
        buf = b"".join(
            self.mmio.read_phys(desc.addr, desc.length) for desc in chain
        )
        if (
            len(buf) < VIRTIO_NET_HDR_SIZE
            or len(buf[VIRTIO_NET_HDR_SIZE:]) < ETHERNET_HEADER_SIZE
        ):
            return False, 0
        tx_frame = buf[VIRTIO_NET_HDR_SIZE:]
        # 回环的帧由后端经返回值交回, 投递到本设备的接收路径
        rx_frame = self._backend.transmit(tx_frame)
        if rx_frame is not None:
            self.deliver_frame(rx_frame)
        return True, 0

    def _fill_rx_buffers(self) -> None:
        """把待收帧写入驱动的空闲接收缓冲区, 并回写 used ring.

        每个缓冲区容纳一帧, 布局为一个全零的 virtio_net_hdr 后接以太帧。缓冲区
        不足以容纳当前帧时丢弃该帧并保留缓冲区, 使下一个较短的帧仍有机会用它。
        """
        queue = self.mmio.queue_at(VIRTIO_NET_RX_QUEUE)
        if queue is None or not queue.configured():
            return

        avail_idx = queue.avail_idx()
        filled = 0
        while self._rx_frames and queue.last_avail_idx != avail_idx:
            desc_head = queue.avail_head(queue.last_avail_idx)
            chain = queue.descriptor_chain(desc_head, 1)
            if chain is None:
                break

            desc = chain[0]
            if not (desc.flags & VRING_DESC_F_WRITE):
                break

            frame = self._rx_frames[0]
            need = VIRTIO_NET_HDR_SIZE + len(frame)
            if desc.length < need:
                # 缓冲区太小: 丢弃该帧, 保留缓冲区供后续较短的帧使用
                self._rx_frames.popleft()
                self._rx_dropped += 1
                continue

            self.mmio.write_phys(desc.addr, bytes(VIRTIO_NET_HDR_SIZE) + frame)
            queue.push_used(desc_head, need)
            queue.last_avail_idx += 1
            self._rx_frames.popleft()
            filled += 1

        if filled:
            queue.commit_used()
            self.mmio.interrupt_status |= VIRTIO_MMIO_INT_VRING
            self.mmio.raise_irq()
