#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-LICENSE-IDENTIFIER: MIT
# (C) All rights reserved. Author: <kisfg@hotmail.com> in 2026

"""virtio-blk MMIO 块设备 (virtio v1.2 规范).

只承载设备语义: feature 集合、0x100 起的配置空间 (容量)、virtio-blk 请求的处理。
MMIO 寄存器堆与 virtqueue 遍历由 [virtio_mmio](pyremu/peripheral/virtio_mmio.py)
提供。

特性:
- virtio v1.0+ MMIO 传输层 (modern, 非 legacy)
- 单 virtqueue (queue 0)
- 支持 VIRTIO_BLK_T_IN / VIRTIO_BLK_T_OUT (读写)
- 磁盘镜像以 raw 格式存储, 通过 pread/pwrite 访问
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import suppress
import os

from pyremu.basic_types import BoolIntPair
from pyremu.memory.bus import Device
from pyremu.peripheral.consts import (
    IrqSinkRoute,
    VIRTIO_BLK_CFG_CAPACITY,
    VIRTIO_BLK_CHAIN_MAX_DESC,
    VIRTIO_BLK_DEVICE_FEATURES,
    VIRTIO_BLK_IRQ,
    VIRTIO_BLK_OUTHDR_SIZE,
    VIRTIO_BLK_QUEUE_NUM_MAX,
    VIRTIO_BLK_S_IOERR,
    VIRTIO_BLK_S_OK,
    VIRTIO_BLK_S_UNSUPP,
    VIRTIO_BLK_SECTOR_SIZE,
    VIRTIO_BLK_T_DISCARD,
    VIRTIO_BLK_T_FLUSH,
    VIRTIO_BLK_T_IN,
    VIRTIO_BLK_T_OUT,
    VIRTIO_BLK_T_WRITE_ZEROES,
    VIRTIO_F_RING_EVENT_IDX,
    VIRTIO_F_RING_INDIRECT_DESC,
    VIRTIO_F_VERSION_1,
    VIRTIO_MMIO_CONFIG_GENERATION,
    VIRTIO_MMIO_DEVICE_FEATURES,
    VIRTIO_MMIO_DEVICE_FEATURES_SEL,
    VIRTIO_MMIO_DEVICE_ID,
    VIRTIO_MMIO_DRIVER_FEATURES,
    VIRTIO_MMIO_DRIVER_FEATURES_SEL,
    VIRTIO_MMIO_INTERRUPT_ACK,
    VIRTIO_MMIO_INTERRUPT_STATUS,
    VIRTIO_MMIO_MAGIC_VALUE,
    VIRTIO_MMIO_QUEUE_DESC_HIGH,
    VIRTIO_MMIO_QUEUE_DESC_LOW,
    VIRTIO_MMIO_QUEUE_DEVICE_HIGH,
    VIRTIO_MMIO_QUEUE_DEVICE_LOW,
    VIRTIO_MMIO_QUEUE_DRIVER_HIGH,
    VIRTIO_MMIO_QUEUE_DRIVER_LOW,
    VIRTIO_MMIO_QUEUE_NOTIFY,
    VIRTIO_MMIO_QUEUE_NUM,
    VIRTIO_MMIO_QUEUE_NUM_MAX,
    VIRTIO_MMIO_QUEUE_READY,
    VIRTIO_MMIO_QUEUE_SEL,
    VIRTIO_MMIO_SIZE,
    VIRTIO_MMIO_STATUS,
    VIRTIO_MMIO_VENDOR_ID,
    VIRTIO_MMIO_VERSION,
    VIRTIO_STATUS_ACKNOWLEDGE,
    VIRTIO_STATUS_DEVICE_NEEDS_RESET,
    VIRTIO_STATUS_DRIVER,
    VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FAILED,
    VIRTIO_STATUS_FEATURES_OK,
    VRING_DESC_F_INDIRECT,
    VRING_DESC_F_NEXT,
    VRING_DESC_F_WRITE,
)
from pyremu.peripheral.virtio.mmio import (
    VirtioMMIO,
    VirtioMMIOConfig,
    VirtqDesc,
    VirtQueue,
)
from pyremu.utils.mask import mask32

__all__ = [
    "VIRTIO_BLK_SECTOR_SIZE",
    "VIRTIO_BLK_CFG_CAPACITY",
    "VIRTIO_BLK_IRQ",
    "VIRTIO_BLK_S_IOERR",
    "VIRTIO_BLK_S_OK",
    "VIRTIO_BLK_S_UNSUPP",
    "VIRTIO_BLK_T_DISCARD",
    "VIRTIO_BLK_T_FLUSH",
    "VIRTIO_BLK_T_IN",
    "VIRTIO_BLK_T_OUT",
    "VIRTIO_BLK_T_WRITE_ZEROES",
    "VIRTIO_F_RING_EVENT_IDX",
    "VIRTIO_F_RING_INDIRECT_DESC",
    "VIRTIO_F_VERSION_1",
    "VIRTIO_MMIO_CONFIG_GENERATION",
    "VIRTIO_MMIO_DEVICE_FEATURES",
    "VIRTIO_MMIO_DEVICE_FEATURES_SEL",
    "VIRTIO_MMIO_DEVICE_ID",
    "VIRTIO_MMIO_DRIVER_FEATURES",
    "VIRTIO_MMIO_DRIVER_FEATURES_SEL",
    "VIRTIO_MMIO_INTERRUPT_ACK",
    "VIRTIO_MMIO_INTERRUPT_STATUS",
    "VIRTIO_MMIO_MAGIC_VALUE",
    "VIRTIO_MMIO_QUEUE_DESC_HIGH",
    "VIRTIO_MMIO_QUEUE_DESC_LOW",
    "VIRTIO_MMIO_QUEUE_DEVICE_HIGH",
    "VIRTIO_MMIO_QUEUE_DEVICE_LOW",
    "VIRTIO_MMIO_QUEUE_DRIVER_HIGH",
    "VIRTIO_MMIO_QUEUE_DRIVER_LOW",
    "VIRTIO_MMIO_QUEUE_NOTIFY",
    "VIRTIO_MMIO_QUEUE_NUM",
    "VIRTIO_MMIO_QUEUE_NUM_MAX",
    "VIRTIO_MMIO_QUEUE_READY",
    "VIRTIO_MMIO_QUEUE_SEL",
    "VIRTIO_MMIO_SIZE",
    "VIRTIO_MMIO_STATUS",
    "VIRTIO_MMIO_VENDOR_ID",
    "VIRTIO_MMIO_VERSION",
    "VIRTIO_STATUS_ACKNOWLEDGE",
    "VIRTIO_STATUS_DEVICE_NEEDS_RESET",
    "VIRTIO_STATUS_DRIVER",
    "VIRTIO_STATUS_DRIVER_OK",
    "VIRTIO_STATUS_FAILED",
    "VIRTIO_STATUS_FEATURES_OK",
    "VirtIOBlock",
    "VRING_DESC_F_INDIRECT",
    "VRING_DESC_F_NEXT",
    "VRING_DESC_F_WRITE",
]


class VirtIOBlock(Device):
    """virtio-blk MMIO 块设备.

    通过 MMIO 寄存器接口暴露一个 virtio-blk 设备,
    受调试程序可以读写磁盘镜像 (raw 格式).

    Usage::

        vblk = VirtIOBlock(
            image_path="disk.img",
            mem_read=bus.read,
            mem_write=bus.write,
        )
        bus.add_device(0x1000_5000, vblk)
    """

    def __init__(
        self,
        image_path: str,
        mem_read: Callable[[int, int], bytes],
        mem_write: Callable[[int, bytes], None],
        read_only: bool = False,
        irq_sink: IrqSinkRoute | None = None,
    ) -> None:
        """irq_sink 为 (中断源编号, 中断投递目标), 未给出时本设备不投递中断."""
        self.base_addr = 0
        self.size = VIRTIO_MMIO_SIZE

        # 打开磁盘镜像 (不存在则创建)。
        # 只读回退: 显式 read_only 或对无写权限的镜像 (如 root 所有的 ext4),
        # 以 O_RDONLY 打开并置 _read_only; 写请求将被静默忽略 (见 _do_write)。
        if not os.path.exists(image_path):
            with open(image_path, "wb") as f:
                f.truncate(0)
        if read_only:
            self._fd = os.open(image_path, os.O_RDONLY)
        else:
            try:
                self._fd = os.open(image_path, os.O_RDWR)
            except PermissionError:
                self._fd = os.open(image_path, os.O_RDONLY)
                read_only = True
        self._read_only = read_only
        self._image_path = image_path
        self._disk_size = os.lseek(self._fd, 0, os.SEEK_END)
        # 本次队列通知是否已由加速执行引擎在退出处理中清空。为真时
        # 跳过处理。
        self._is_notify_served = False

        # 中断投递: 完成中断经投递目标上报, 编号为 0 或未给出目标时不投递。
        # 调用方应传设备中断投递目标 DeviceIrqSink, 该目标除置位中断控制器外
        # 还通知加速执行引擎并唤醒 WFI 阻塞的 hart; 直接调 plic.set_irq 会略过
        # 这两步, 使设备中断在引擎的单轮加速执行内不可见, 且无法唤醒已进入
        # WFI 的 hart。
        irq, on_irq = irq_sink if irq_sink is not None else (0, None)
        self.mmio = VirtioMMIO(
            VirtioMMIOConfig(
                dev_id=0x2,  # block device
                dev_feats=VIRTIO_BLK_DEVICE_FEATURES,
                queue_num=1,
                max_queue_num=VIRTIO_BLK_QUEUE_NUM_MAX,
                read_fn=mem_read,
                write_fn=mem_write,
                irq=irq,
                irq_resp_fn=on_irq,
                cfg_space_data=self._build_config_space(),
                chain_max_desc=VIRTIO_BLK_CHAIN_MAX_DESC,
            )
        )

    def snapshot_state(self) -> dict:
        """导出块设备的 MMIO、容量与只读标志."""
        return {
            "mmio": self.mmio.snapshot_state(),
            "disk_size": int(self._disk_size),
            "read_only": bool(self._read_only),
        }

    def restore_state(self, state: dict) -> None:
        """恢复块设备状态; 镜像句柄保持当前实例的句柄."""
        self.mmio.restore_state(state["mmio"])
        self._disk_size = int(state["disk_size"])
        self._read_only = bool(state["read_only"])
        self._is_notify_served = False

    def reset(self) -> None:
        """重置 virtqueue 与设备状态; 镜像句柄保持不变."""
        self.mmio.reset()

    @property
    def irq(self) -> int:
        """本设备的中断源编号, 0 表示不投递中断."""
        return self.mmio.irq

    @property
    def read_only(self) -> bool:
        """镜像是否以只读方式打开. 为真时写请求被静默忽略."""
        return self._read_only

    @property
    def image_path(self) -> str:
        """本设备使用的镜像文件路径."""
        return self._image_path

    def close(self) -> None:
        """释放磁盘映像的文件描述符; 重复调用不产生效果.

        可写镜像在关闭前同步一次, 使暂停后退出调试器时已提交的块写入落到
        存储; 只读镜像没有待同步的写入.
        """
        fd = self._fd
        if fd < 0:
            return
        self._fd = -1
        if not self._read_only:
            with suppress(OSError):
                os.fsync(fd)
        with suppress(OSError):
            os.close(fd)

    def stop(self) -> None:
        """释放本设备占用的文件资源; 供 stoppable 能力视图调用."""
        self.close()

    def __del__(self) -> None:
        self.close()

    def read(self, offset: int, size: int) -> bytes:
        return self.mmio.read(offset, size)

    def write(self, offset: int, data: bytes) -> None:
        """写入 MMIO. QueueNotify 交给本设备, 其余交给传输层."""
        if offset == VIRTIO_MMIO_QUEUE_NOTIFY and len(data) in (1, 2, 4):
            # 加速执行引擎已清空本次通知对应的队列, 重放的该次写只清除记录
            if self._is_notify_served:
                self._is_notify_served = False
                return
            self._notify_queue(int.from_bytes(data, "little"))
            return
        self.mmio.write(offset, data)

    def mark_notify_served(self) -> None:
        """记录本次队列通知已清空, 使随后重放的该次写不再处理队列."""
        self._is_notify_served = True

    def clear_notify_served(self) -> None:
        """清除本次队列通知已清空的记录."""
        self._is_notify_served = False

    def _notify_queue(self, index: int) -> None:
        """队列通知: 队列存在且已就绪时处理其中的请求."""
        queue = self.mmio.queue_at(index)
        if queue is not None and queue.ready:
            self.process_queue()

    def process_queue(self, max_descriptors: int = 0) -> bool:
        """处理队列 0 中待处理的请求. 语义见 VirtioMMIO.process_queue."""
        return self.mmio.process_queue(0, self._handle_request, max_descriptors)

    def raise_irq(self) -> None:
        """拉高本设备中断源 (完成通知)."""
        self.mmio.raise_irq()

    def lower_irq_if_idle(self) -> None:
        """中断已被确认且无残留状态位时, 拉低中断源."""
        self.mmio.lower_irq_if_idle()

    @property
    def capacity_sectors(self) -> int:
        """磁盘容量, 以扇区计. 即 virtio-blk 配置空间的首个字段."""
        return self._disk_size // VIRTIO_BLK_SECTOR_SIZE

    def _build_config_space(self) -> bytes:
        """按当前容量构造配置空间的字节映像: 容量以扇区计, 小端 64 位."""
        sectors = self.capacity_sectors
        low = mask32(sectors).to_bytes(4, "little")
        high = mask32(sectors >> 32).to_bytes(4, "little")
        return low + high

    def _handle_request(
        self,
        _queue: VirtQueue,
        chain: list[VirtqDesc],
    ) -> BoolIntPair:
        """处理一个 virtio-blk 请求的描述符链.

        链的布局: 请求头 (virtio_blk_outhdr, 16 字节) 与数据缓冲区与状态字节。

        返回:
            (是否成功, 记入 used ring 的写入字节数)。受调试程序的
            virtio-blk 驱动不读取
            used ring 的写入字节数, 故此处恒返回 0, 与抽取前的行为一致.
        """
        hdr_desc = chain[0]
        if hdr_desc.length < VIRTIO_BLK_OUTHDR_SIZE or len(chain) < 2:
            return False, 0

        # 数据段可以跨多个描述符, 最末一个描述符承载状态字节.
        data_descs = chain[1:-1]
        status_addr = chain[-1].addr

        hdr_data = self._mem_read_chunk(hdr_desc.addr, VIRTIO_BLK_OUTHDR_SIZE)
        req_type = int.from_bytes(hdr_data[0:4], "little")
        sector = int.from_bytes(hdr_data[8:16], "little")

        try:
            if req_type == VIRTIO_BLK_T_IN:
                ok = self._do_read(sector, data_descs)
            elif req_type == VIRTIO_BLK_T_OUT:
                ok = self._do_write(sector, data_descs)
            elif req_type == VIRTIO_BLK_T_FLUSH:
                ok = self._do_flush()
            elif req_type in (VIRTIO_BLK_T_DISCARD, VIRTIO_BLK_T_WRITE_ZEROES):
                # 不支持的请求类型
                self._mem_write(status_addr, bytes([VIRTIO_BLK_S_UNSUPP]))
                return True, 0
            else:
                ok = False
        except OSError:
            # 镜像读取、写入或同步失败: 以 IOERR 交回驱动, 不中止执行循环.
            ok = False

        status = VIRTIO_BLK_S_OK if ok else VIRTIO_BLK_S_IOERR
        self._mem_write(status_addr, bytes([status]))
        return ok, 0

    def _do_read(self, sector: int, descs: list[VirtqDesc]) -> bool:
        """把扇区 *sector* 起的数据按描述符顺序写入各数据段."""
        total = sum(desc.length for desc in descs)
        if total <= 0:
            return True
        offset = sector * VIRTIO_BLK_SECTOR_SIZE
        if offset >= self._disk_size:
            data = b"\x00" * total
        else:
            data = os.pread(self._fd, total, offset)
            if len(data) < total:
                data += b"\x00" * (total - len(data))
        pos = 0
        for desc in descs:
            self.mmio.write_phys(desc.addr, data[pos : pos + desc.length])
            pos += desc.length
        return True

    def _do_write(self, sector: int, descs: list[VirtqDesc]) -> bool:
        """按描述符顺序从受调试程序收集数据并写入扇区 *sector*."""
        # 只读镜像: 静默忽略写并返回成功, 避免内核报 I/O 错。
        # 用户已确认暂不支持写磁盘 (root=/dev/vda ro 不会写数据块)。
        if self._read_only:
            return True
        data = b"".join(
            self._mem_read_chunk(desc.addr, desc.length) for desc in descs
        )
        if not data:
            return True
        offset = sector * VIRTIO_BLK_SECTOR_SIZE
        written = os.pwrite(self._fd, data, offset)
        if written != len(data):
            return False
        end = offset + len(data)
        if end > self._disk_size:
            self._disk_size = end
            # 容量是配置空间的字段, 随磁盘大小一并更新
            self.mmio.cfg_space_data = self._build_config_space()
        return True

    def _do_flush(self) -> bool:
        """将文件内容同步到磁盘."""
        if self._read_only:
            return True
        try:
            os.fsync(self._fd)
        except OSError:
            return False
        return True

    def _mem_read_chunk(self, pa: int, size: int) -> bytes:
        return self.mmio.read_phys(pa, size)

    def _mem_write(self, pa: int, data: bytes) -> None:
        self.mmio.write_phys(pa, data)
