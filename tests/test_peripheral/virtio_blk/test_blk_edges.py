# SPDX-LICENSE-IDENTIFIER: MIT
"""virtio-blk 队列边界、中断与随机读写测试."""

from __future__ import annotations

import os
import random
import struct

import pytest

from pyremu.emulator import Emulator
from pyremu.interrupt.plic import PLIC
from pyremu.peripheral.consts import (
    VIRTIO_BLK_IRQ,
    VIRTIO_BLK_S_OK,
    VIRTIO_BLK_SECTOR_SIZE,
    VIRTIO_BLK_T_IN,
    VIRTIO_BLK_T_OUT,
    VIRTIO_MMIO_INTERRUPT_ACK,
    VIRTIO_MMIO_INTERRUPT_STATUS,
    VIRTIO_MMIO_QUEUE_NOTIFY,
    VRING_DESC_F_NEXT,
    VRING_DESC_F_WRITE,
    VRING_DESC_SIZE,
)
from pyremu.peripheral.virtio.blk import VirtIOBlock
from pyremu.peripheral.virtio.mmio import VirtQueue
from pyremu.platform import PeripheralConfig, PlatformConfig
from tests.test_peripheral.virtio_blk.helpers import (
    configure_queue,
    make_gpa,
    mmio_read,
    mmio_write,
    Q_DATA_OFF,
    Q_DESC_OFF,
    Q_DEVICE_OFF,
    Q_DRIVER_OFF,
    Q_HDR_OFF,
    Q_STATUS_OFF,
    set_avail_idx,
    setup_blk_request,
    setup_virtqueue,
    submit_avail,
    to_offset,
    VBLK_EMU_BASE,
    write_avail_entry,
    write_descriptor,
)


class TestAvailIdxWrap:
    """available ring 的 idx 为 16 位, 设备侧的消费位置必须按同一取模对象比较.

    两者直接比较时, ``avail.idx`` 越过 65535 之后与设备侧不受位宽限制的消费位置
    永远不相等: 设备会继续消费其后并不存在的条目, 重复处理驱动已经回收的描述符,
    并把旧数据写入受调试程序已改作他用的缓冲区.
    """

    @pytest.mark.parametrize(
        "last_avail_idx, avail_idx, expect",
        [
            (10, 13, 3),
            (0, 0, 0),
            (65534, 65535, 1),
            (65534, 0, 2),
            (65536, 0, 0),
            (65536, 2, 2),
        ],
        ids=[
            "no_wrap",
            "equal",
            "before_wrap",
            "first_wrap",
            "wrapped_equal",
            "wrapped_pending",
        ],
    )
    def test_pending_avail_uses_16_bit_modulus(
        self,
        vblk,
        last_avail_idx: int,
        avail_idx: int,
        expect: int,
    ) -> None:
        queue = vblk.mmio.queues[0]
        queue.last_avail_idx = last_avail_idx
        assert queue.pending_avail(avail_idx) == expect

    def test_avail_idx_wrap_consumes_only_submitted_entries(
        self, vblk, guest_ram
    ) -> None:
        """avail.idx 由 65535 回到 0 时只消费两个已提交的条目.

        设备侧消费位置为 65534, 驱动提交第 65534 与第 65535 项后把
        avail.idx 写为 0, 即越过 65535. 设备必须恰好处理两项: 多处理会重放
        驱动已回收的描述符.
        """
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)
        queue = vblk.mmio.queues[0]
        queue.last_avail_idx = 65534

        # 两个条目的环槽位分别对应 65534 与 65535, 均指向描述符 0.
        write_avail_entry(guest_ram, 65534 % 8, 0, driver_pa)
        write_avail_entry(guest_ram, 65535 % 8, 0, driver_pa)
        set_avail_idx(guest_ram, 0, driver_pa)

        handled: list[int] = []

        def handle(
            _queue,
            chain: list,
        ) -> tuple[bool, int]:
            handled.append(chain[0].addr)
            return True, 0

        # 上限取 4, 使修复前的实现只多消费两项而不是不终止.
        still_pending = vblk.mmio.process_queue(0, handle, max_descriptors=4)

        assert len(handled) == 2, "只应处理已提交的两项"
        assert not still_pending, "两项处理完毕, 队列已清空"
        assert queue.last_avail_idx == 65536
        used_idx = struct.unpack_from(
            "<H", guest_ram, to_offset(device_pa) + 2
        )[0]
        assert used_idx == 0, "used.idx 以 2 的 16 次幂为取模对象回写"

        # 再一次处理不得消费任何条目.
        assert not vblk.mmio.process_queue(0, handle, max_descriptors=4)
        assert len(handled) == 2


class TestPlicInterrupt:
    """virtio 完成中断经 PLIC 投递 (set_irq 拉高 / ACK 拉低)."""

    def _submit_read(self, vblk, guest_ram):
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)
        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_IN, 0),
            (make_gpa(0x4000), VIRTIO_BLK_SECTOR_SIZE),
            make_gpa(0x5000),
        )
        submit_avail(vblk, guest_ram)

    def test_completion_raises_plic_irq(
        self, disk_image, mem_read, mem_write, guest_ram
    ):
        plic = PLIC(irqs_num=128, num_contexts=2)
        vblk = VirtIOBlock(
            image_path=disk_image,
            mem_read=mem_read,
            mem_write=mem_write,
            irq_sink=(VIRTIO_BLK_IRQ, plic.set_irq),
        )
        assert plic.pending[VIRTIO_BLK_IRQ] == 0
        self._submit_read(vblk, guest_ram)
        # 处理完成后 PLIC 源 VIRTIO_BLK_IRQ 被拉高
        assert plic.pending[VIRTIO_BLK_IRQ] == 1

    def test_ack_lowers_plic_irq(
        self, disk_image, mem_read, mem_write, guest_ram
    ):
        plic = PLIC(irqs_num=128, num_contexts=2)
        vblk = VirtIOBlock(
            image_path=disk_image,
            mem_read=mem_read,
            mem_write=mem_write,
            irq_sink=(VIRTIO_BLK_IRQ, plic.set_irq),
        )
        self._submit_read(vblk, guest_ram)
        assert plic.pending[VIRTIO_BLK_IRQ] == 1
        # 受调试程序 ACK 清 InterruptStatus 后, PLIC 源不再挂起
        mmio_write(vblk, VIRTIO_MMIO_INTERRUPT_ACK, 1)
        assert plic.pending[VIRTIO_BLK_IRQ] == 0

    def test_no_plic_no_crash(self, vblk, guest_ram):
        # 无中断上报入口 (irq=0) 时完成不应报错, InterruptStatus 仍照常置位
        self._submit_read(vblk, guest_ram)
        assert mmio_read(vblk, VIRTIO_MMIO_INTERRUPT_STATUS) & 1 == 1


@pytest.mark.skipif(
    os.geteuid() == 0,
    reason="root 绕过文件权限位, 无法验证只读回退",
)
class TestReadOnly:
    """只读磁盘打开 (无写权限镜像自动回退 O_RDONLY, 写请求静默忽略)."""

    def test_explicit_read_only_flag(self, disk_image, mem_read, mem_write):
        vblk = VirtIOBlock(
            image_path=disk_image,
            mem_read=mem_read,
            mem_write=mem_write,
            read_only=True,
        )
        assert vblk.read_only is True

    def test_fallback_when_no_write_permission(
        self, disk_image, mem_read, mem_write
    ):
        # 去掉写权限后 O_RDWR 返回 EACCES, 回退 O_RDONLY
        os.chmod(disk_image, 0o444)
        try:
            vblk = VirtIOBlock(
                image_path=disk_image,
                mem_read=mem_read,
                mem_write=mem_write,
            )
            assert vblk.read_only is True
        finally:
            os.chmod(disk_image, 0o644)

    def test_write_request_silently_ignored(
        self,
        disk_image,
        mem_read,
        mem_write,
        guest_ram,
    ):
        vblk = VirtIOBlock(
            image_path=disk_image,
            mem_read=mem_read,
            mem_write=mem_write,
            read_only=True,
        )
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)
        status_pa = make_gpa(0x5000)
        data_pa = make_gpa(0x4000)
        guest_ram[
            to_offset(data_pa) : to_offset(data_pa) + VIRTIO_BLK_SECTOR_SIZE
        ] = b"Y" * VIRTIO_BLK_SECTOR_SIZE
        setup_blk_request(
            guest_ram,
            (VIRTIO_BLK_T_OUT, 10),
            (data_pa, VIRTIO_BLK_SECTOR_SIZE),
            status_pa,
        )
        submit_avail(vblk, guest_ram)
        assert guest_ram[to_offset(status_pa)] == VIRTIO_BLK_S_OK
        assert os.path.getsize(disk_image) == 0


class TestDescriptorChainBounds:
    """描述符链遍历的有界性.

    链的走向由受调试程序写入的 next 索引决定, 属不可信输入:
    越界的索引与首尾相接的环都会让朴素遍历取出假链或自旋.
    本类锁定 VirtQueue.descriptor_chain 对这两类畸形链的拒绝行为。
    """

    @staticmethod
    def _new_queue(mem_read, mem_write, num: int = 8) -> VirtQueue:
        queue = VirtQueue(
            index=0, num_max=num, read_fn=mem_read, write_fn=mem_write
        )
        queue.desc = make_gpa(0x1000)
        return queue

    def test_cycle_rejected(self, mem_read, mem_write, guest_ram):
        """首尾相接的环形链被拒绝, 而不是被长度上界截断成一条假链."""
        queue = self._new_queue(mem_read, mem_write)
        # desc[0] -> desc[1] -> desc[0], 两个描述符都带 NEXT 标志
        write_descriptor(
            guest_ram, 0, (make_gpa(0x4000), 16, VRING_DESC_F_NEXT, 1)
        )
        write_descriptor(
            guest_ram, 1, (make_gpa(0x4000), 16, VRING_DESC_F_NEXT, 0)
        )
        # max_desc 取队列长度: 若只按长度上界截断, 此处会返回含 8 个描述符的假链
        assert queue.descriptor_chain(0, 8) is None

    def test_cycle_traversal_is_bounded(self, mem_read, mem_write, guest_ram):
        """成环链的遍历步数以队列长度为上界, 不自旋."""
        reads: list[int] = []

        def counting_read(pa: int, size: int) -> bytes:
            reads.append(pa)
            return mem_read(pa, size)

        queue = self._new_queue(counting_read, mem_write)
        write_descriptor(
            guest_ram, 0, (make_gpa(0x4000), 16, VRING_DESC_F_NEXT, 1)
        )
        write_descriptor(
            guest_ram, 1, (make_gpa(0x4000), 16, VRING_DESC_F_NEXT, 0)
        )
        assert queue.descriptor_chain(0, 8) is None
        assert len(reads) <= 8

    def test_out_of_range_next_rejected(self, mem_read, mem_write, guest_ram):
        """next 超出描述符表范围时返回失败, 而不是把表外内存当成描述符."""
        queue = self._new_queue(mem_read, mem_write)
        write_descriptor(
            guest_ram, 0, (make_gpa(0x4000), 16, VRING_DESC_F_NEXT, 99)
        )
        assert queue.descriptor_chain(0, 8) is None

    def test_out_of_range_head_rejected(self, mem_read, mem_write):
        """链头索引本身越界时返回失败."""
        queue = self._new_queue(mem_read, mem_write)
        assert queue.descriptor_chain(8, 8) is None

    def test_acyclic_chain_truncated_at_max_desc(
        self, mem_read, mem_write, guest_ram
    ):
        """无环链在 max_desc 处截断, 与 virtio-blk 的三描述符链一致."""
        queue = self._new_queue(mem_read, mem_write)
        for idx in range(3):
            write_descriptor(
                guest_ram,
                idx,
                (make_gpa(0x4000), 16, VRING_DESC_F_NEXT, idx + 1),
            )
        write_descriptor(guest_ram, 3, (make_gpa(0x4000), 16, 0, 0))

        chain = queue.descriptor_chain(0, 3)
        assert chain is not None


class TestIrqReportPath:
    """完成中断必须经 Emulator.irq_sink 上报.

    修复前 VirtIOBlock 直接调 plic.set_irq, 略过 irq_sink 的两项副作用:
    置 _native_ext_irq.pending 使加速执行引擎在单轮内看到新中断,
    以及 set(_wake_event) 唤醒阻塞于 WFI 的 hart。缺前者会在单轮加速执行内
    丢失中断, 缺后者使空闲的 hart 错过唤醒时机。本类锁定该接线:
    修改前此类用例失败。
    """

    @pytest.fixture
    def emu(self, disk_image: str, legacy_plic) -> Emulator:
        # 本类断言 PLIC 的挂起与电平契约; AIA 模式下不创建 PLIC, 故显式取
        # legacy 模式.
        cfg = PlatformConfig(
            harts_num=1,
            periph=PeripheralConfig(virtio_blk_base=VBLK_EMU_BASE),
            disk_image=disk_image,
        )
        return Emulator(cfg, bootargs="")

    @staticmethod
    def _lay_out_read_request(emu: Emulator) -> int:
        """在模拟器 RAM 中布置一条 virtio-blk 读请求, 返回描述符表地址."""
        ram = emu.bus.ram_base
        desc_pa = ram + Q_DESC_OFF
        hdr_pa = ram + Q_HDR_OFF
        data_pa = ram + Q_DATA_OFF
        status_pa = ram + Q_STATUS_OFF

        emu.bus.write(hdr_pa, struct.pack("<IIQ", VIRTIO_BLK_T_IN, 0, 0))

        # 描述符链依次为请求头、数据缓冲区与状态字节, 后两项由设备写入
        chain = [
            (hdr_pa, 16, VRING_DESC_F_NEXT, 1),
            (
                data_pa,
                VIRTIO_BLK_SECTOR_SIZE,
                VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
                2,
            ),
            (status_pa, 1, VRING_DESC_F_WRITE, 0),
        ]
        for idx, (addr, length, flags, nxt) in enumerate(chain):
            emu.bus.write(
                desc_pa + idx * VRING_DESC_SIZE,
                struct.pack("<QIHH", addr, length, flags, nxt),
            )

        # available ring: flags=0, idx=1, ring[0]=0 (链头为描述符 0)
        emu.bus.write(ram + Q_DRIVER_OFF, struct.pack("<HH", 0, 1))
        emu.bus.write(ram + Q_DRIVER_OFF + 4, struct.pack("<H", 0))
        # used ring: flags=0, idx=0
        emu.bus.write(ram + Q_DEVICE_OFF, struct.pack("<HH", 0, 0))
        return desc_pa

    def test_completion_reaches_emulator_irq_entry(self, emu: Emulator) -> None:
        """请求完成时 interrupt_status 与 irq_sink 的两项副作用同时出现."""
        desc_pa = self._lay_out_read_request(emu)
        blk = emu.peripherals.get("virtio_blk")
        plic = emu.interrupts.plic
        emu._native_ext_irq.pending = 0
        emu._wake_event.clear()

        configure_queue(
            blk,
            8,
            desc_pa,
            emu.bus.ram_base + Q_DRIVER_OFF,
            emu.bus.ram_base + Q_DEVICE_OFF,
        )
        mmio_write(blk, VIRTIO_MMIO_QUEUE_NOTIFY, 0)

        assert mmio_read(blk, VIRTIO_MMIO_INTERRUPT_STATUS) == 1
        assert plic is not None
        assert plic.pending[VIRTIO_BLK_IRQ] == 1
        # irq_sink 的两项副作用: 引擎通知位与 WFI 唤醒
        assert emu._native_ext_irq.pending == 1
        assert emu._wake_event.is_set()

    def test_ack_clears_engine_notify_flag(self, emu: Emulator) -> None:
        """受调试程序确认中断后中断源被拉低, 引擎通知位随电平一同清零."""
        desc_pa = self._lay_out_read_request(emu)
        blk = emu.peripherals.get("virtio_blk")
        plic = emu.interrupts.plic
        configure_queue(
            blk,
            8,
            desc_pa,
            emu.bus.ram_base + Q_DRIVER_OFF,
            emu.bus.ram_base + Q_DEVICE_OFF,
        )
        mmio_write(blk, VIRTIO_MMIO_QUEUE_NOTIFY, 0)
        assert plic.pending[VIRTIO_BLK_IRQ] == 1

        emu._native_ext_irq.pending = 0
        mmio_write(blk, VIRTIO_MMIO_INTERRUPT_ACK, 1)

        assert plic.pending[VIRTIO_BLK_IRQ] == 0, "确认后中断源应被拉低"
        assert emu._native_ext_irq.pending == 1, "拉低同样经 irq_sink 通知引擎"


class TestRandomizedReadScatter:
    """随机扇区、长度与描述符切分下, 读回的数据与镜像逐字节一致.

    真实驱动会把一次请求拆成多个数据描述符; 逐个编码的用例覆盖不到随机
    切分与环回绕的组合, 故用固定种子随机化.
    """

    SECTORS = 64

    def test_randomized_reads(self, disk_image, guest_ram, mem_read, mem_write):
        rng = random.Random(0xC0FFEE)
        pattern = bytes(
            (i * 37) & 0xFF
            for i in range(self.SECTORS * VIRTIO_BLK_SECTOR_SIZE)
        )
        with open(disk_image, "wb") as f:
            f.write(pattern)

        vblk = VirtIOBlock(disk_image, mem_read, mem_write)
        desc_pa, driver_pa, device_pa = setup_virtqueue(guest_ram)
        configure_queue(vblk, 8, desc_pa, driver_pa, device_pa)
        hdr_pa = make_gpa(0x6000)
        data_base = make_gpa(0x1_0000)
        status_pa = make_gpa(0x2_0000)
        data_off = to_offset(data_base)

        for it in range(120):
            sector = rng.randrange(0, self.SECTORS - 16)
            total = rng.randint(1, 16) * VIRTIO_BLK_SECTOR_SIZE
            parts = []
            left = total
            while left:
                chunk = min(left, rng.choice((512, 1024, 2048)))
                parts.append(chunk)
                left -= chunk
            struct.pack_into("<IIQ", guest_ram, to_offset(hdr_pa), 0, 0, sector)
            write_descriptor(guest_ram, 0, (hdr_pa, 16, 1, 1), desc_pa)
            pos = 0
            for k, chunk in enumerate(parts, start=1):
                # 每个数据描述符都带 NEXT: 末段之后是状态字节描述符.
                write_descriptor(
                    guest_ram,
                    k,
                    (data_base + pos, chunk, 3, k + 1),
                    desc_pa,
                )
                pos += chunk
            write_descriptor(
                guest_ram,
                len(parts) + 1,
                (status_pa, 1, 2, 0),
                desc_pa,
            )
            write_avail_entry(guest_ram, it % 8, 0, driver_pa)
            set_avail_idx(guest_ram, it + 1, driver_pa)
            vblk.process_queue()

            got = bytes(guest_ram[data_off : data_off + total])
            want = pattern[
                sector * VIRTIO_BLK_SECTOR_SIZE : sector
                * VIRTIO_BLK_SECTOR_SIZE
                + total
            ]
            assert got == want, f"第 {it} 次: 扇区 {sector}, 长度 {total}"
