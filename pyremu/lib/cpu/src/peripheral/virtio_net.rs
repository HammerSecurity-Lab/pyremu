//! virtio-net 虚拟队列的引擎内联处理.
//!
//! 网卡队列就绪且 Python 侧已提供收发环形缓冲区时, 引擎内联处理 QueueNotify:
//! 发送队列把帧写入发送环形缓冲区交给 Python 侧发送线程, 接收方向从接收环形
//! 缓冲区取出帧写入驱动提供的接收缓冲区. 两条路径都在引擎内更新 used ring
//! 与中断状态, 不再逐包退出到 Python 侧.

use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::ffi::{FfiNetRingCtx, FfiVirtIoCtx, VIRTIO_MAX_QUEUES};
use crate::interrupt::plic::publish_source;
use crate::peripheral::uart::notify_fd;
use crate::state::HartState;

/// 每个收发帧槽位占用的字节数; 前两字节为小端帧长.
pub(crate) const NET_FRAME_SLOT_BYTES: usize = 2048;
const NET_FRAME_LEN_BYTES: usize = 2;
const MAX_FRAME_BYTES: usize = NET_FRAME_SLOT_BYTES - NET_FRAME_LEN_BYTES;
const VIRTIO_NET_HDR_SIZE: usize = 12;
const ETHERNET_HEADER_LEN: usize = 14;
const ETHERNET_FRAME_MAX: usize = 1514;
const VIRTIO_NET_CHAIN_MAX_DESC: usize = 16;
const VIRTIO_NET_QUEUE_MAX_DESC: u32 = 256;
const VRING_DESC_F_NEXT: u16 = 1;
const VRING_DESC_F_WRITE: u16 = 2;
const VIRTIO_MMIO_INT_VRING: u32 = 1;
const VIRTIO_NET_RX_QUEUE: u8 = 0;
const VIRTIO_NET_TX_QUEUE: u8 = 1;

/// 一个 virtqueue 描述符.
#[derive(Clone, Copy)]
struct Desc {
	addr: u64,
	len: u32,
	flags: u16,
	next: u16,
}

/// 一条已配置队列的环地址与长度.
struct QueueInfo {
	num: u32,
	desc: u64,
	driver: u64,
	device: u64,
}

#[inline]
fn load_index(ptr: *const u32) -> u32 {
	if ptr.is_null() {
		0
	} else {
		unsafe { (*(ptr as *const AtomicU32)).load(Ordering::Acquire) }
	}
}

#[inline]
fn store_index(ptr: *mut u32, value: u32) {
	if !ptr.is_null() {
		unsafe { (*(ptr as *mut AtomicU32)).store(value, Ordering::Release) };
	}
}

/// 把物理地址换算为主存中的可变指针, 地址区间不落在主存内时返回 None.
fn ram_ptr(ctx: &FfiVirtIoCtx, pa: u64, len: usize) -> Option<*mut u8> {
	if ctx.ram.is_null() {
		return None;
	}
	let end = pa.checked_add(len as u64)?;
	let limit = ctx.ram_base.checked_add(ctx.ram_size)?;
	if pa < ctx.ram_base || end > limit {
		return None;
	}
	Some(unsafe { ctx.ram.add((pa - ctx.ram_base) as usize) })
}

fn read_bytes(ctx: &FfiVirtIoCtx, pa: u64, out: &mut [u8]) -> bool {
	let Some(src) = ram_ptr(ctx, pa, out.len()) else {
		return false;
	};
	unsafe { ptr::copy_nonoverlapping(src, out.as_mut_ptr(), out.len()) };
	true
}

fn read_u16(ctx: &FfiVirtIoCtx, pa: u64) -> Option<u16> {
	let mut raw = [0u8; 2];
	if !read_bytes(ctx, pa, &mut raw) {
		return None;
	}
	Some(u16::from_le_bytes(raw))
}

fn write_bytes(ctx: &FfiVirtIoCtx, pa: u64, data: &[u8]) -> bool {
	let Some(dst) = ram_ptr(ctx, pa, data.len()) else {
		return false;
	};
	unsafe { ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len()) };
	true
}

fn write_u16(ctx: &FfiVirtIoCtx, pa: u64, value: u16) -> bool {
	write_bytes(ctx, pa, &value.to_le_bytes())
}

fn write_u32(ctx: &FfiVirtIoCtx, pa: u64, value: u32) -> bool {
	write_bytes(ctx, pa, &value.to_le_bytes())
}

pub(crate) fn publish_irq(
	ctx: &FfiVirtIoCtx,
	state: &mut HartState,
	is_asserted: bool,
) {
	if !ctx.plic.is_null() && ctx.irq > 0 {
		publish_source(state, ctx.plic, ctx.irq, is_asserted);
		return;
	}
	if is_asserted && !ctx.ext_irq.is_null() {
		unsafe { (*ctx.ext_irq).pending = 1 };
	}
}

fn queue_info(ctx: &FfiVirtIoCtx, index: usize) -> Option<QueueInfo> {
	if index >= ctx.num_queues as usize || index >= VIRTIO_MAX_QUEUES {
		return None;
	}
	if ctx.queue_ready[index] == 0 || ctx.queue_num[index] == 0 {
		return None;
	}
	let desc = ctx.queue_desc[index];
	let driver = ctx.queue_driver[index];
	let device = ctx.queue_device[index];
	if desc == 0 || driver == 0 || device == 0 {
		return None;
	}
	Some(QueueInfo {
		num: ctx.queue_num[index],
		desc,
		driver,
		device,
	})
}

fn read_descriptor(
	ctx: &FfiVirtIoCtx,
	queue: &QueueInfo,
	index: u32,
) -> Option<Desc> {
	if index >= VIRTIO_NET_QUEUE_MAX_DESC || index >= ctx.queue_num_max {
		return None;
	}
	let base = queue.desc.checked_add(index as u64 * 16)?;
	let mut raw = [0u8; 16];
	if !read_bytes(ctx, base, &mut raw) {
		return None;
	}
	let addr = u64::from_le_bytes(raw[0..8].try_into().ok()?);
	let len = u32::from_le_bytes(raw[8..12].try_into().ok()?);
	let flags = u16::from_le_bytes(raw[12..14].try_into().ok()?);
	let next = u16::from_le_bytes(raw[14..16].try_into().ok()?);
	Some(Desc {
		addr,
		len,
		flags,
		next,
	})
}

fn avail_index(ctx: &FfiVirtIoCtx, queue: &QueueInfo) -> Option<u16> {
	read_u16(ctx, queue.driver.checked_add(2)?)
}

fn avail_head(
	ctx: &FfiVirtIoCtx,
	queue: &QueueInfo,
	last_avail_idx: u32,
) -> Option<u16> {
	let slot = (last_avail_idx % queue.num) as u64;
	let pa = queue.driver.checked_add(4 + slot * 2)?;
	read_u16(ctx, pa)
}

fn used_entry(
	ctx: &FfiVirtIoCtx,
	queue: &QueueInfo,
	avail_idx: u32,
	head: u16,
	written: u32,
) -> bool {
	let slot = (avail_idx % queue.num) as u64;
	let Some(base) = queue.device.checked_add(4 + slot * 8) else {
		return false;
	};
	write_u32(ctx, base, head as u32) && write_u32(ctx, base + 4, written)
}

fn commit_used(ctx: &FfiVirtIoCtx, queue: &QueueInfo, last_avail_idx: u32) -> bool {
	let Some(pa) = queue.device.checked_add(2) else {
		return false;
	};
	write_u16(ctx, pa, last_avail_idx as u16)
}

fn collect_tx_chain(
	ctx: &FfiVirtIoCtx,
	queue: &QueueInfo,
	head: u16,
	out: &mut [Desc; VIRTIO_NET_CHAIN_MAX_DESC],
) -> Option<usize> {
	let mut seen = [0u64; 4];
	let mut count = 0usize;
	let mut index = head as u32;
	loop {
		if index >= VIRTIO_NET_QUEUE_MAX_DESC || index >= ctx.queue_num_max {
			return None;
		}
		let word = (index / 64) as usize;
		let bit = 1u64 << (index % 64);
		if seen[word] & bit != 0 {
			return None;
		}
		seen[word] |= bit;
		let desc = read_descriptor(ctx, queue, index)?;
		out[count] = desc;
		count += 1;
		if desc.flags & VRING_DESC_F_NEXT == 0 {
			return Some(count);
		}
		if count >= VIRTIO_NET_CHAIN_MAX_DESC {
			return Some(count);
		}
		index = desc.next as u32;
	}
}

fn reserve_tx_slot(ctx: &mut FfiVirtIoCtx) -> Option<(*mut u8, u32, u32)> {
	let ring = &ctx.tx_frames;
	if ring.buf.is_null()
		|| ring.slots == 0
		|| ring.wr.is_null()
		|| ring.rd.is_null()
	{
		return None;
	}
	let wr = load_index(ring.wr);
	let rd = load_index(ring.rd);
	if wr.wrapping_sub(rd) >= ring.slots {
		return None;
	}
	let slot = (wr % ring.slots) as usize;
	let base = unsafe { ring.buf.add(slot * NET_FRAME_SLOT_BYTES) };
	Some((base, wr, rd))
}

fn handle_tx_chain(ctx: &mut FfiVirtIoCtx, descs: &[Desc]) -> bool {
	let mut total: usize = 0;
	for desc in descs {
		let Some(next) = total.checked_add(desc.len as usize) else {
			return false;
		};
		total = next;
		if total > VIRTIO_NET_HDR_SIZE + MAX_FRAME_BYTES {
			return false;
		}
	}
	if total < VIRTIO_NET_HDR_SIZE + ETHERNET_HEADER_LEN {
		return false;
	}
	let frame_len = total - VIRTIO_NET_HDR_SIZE;
	let Some((slot, wr, rd)) = reserve_tx_slot(ctx) else {
		ctx.tx_dropped += 1;
		return false;
	};
	let mut skip = VIRTIO_NET_HDR_SIZE;
	let mut copied = 0usize;
	for desc in descs {
		let mut addr = desc.addr;
		let mut len = desc.len as usize;
		if skip >= len {
			skip -= len;
			continue;
		}
		if skip > 0 {
			addr = addr.wrapping_add(skip as u64);
			len -= skip;
			skip = 0;
		}
		if len == 0 {
			continue;
		}
		let Some(src) = ram_ptr(ctx, addr, len) else {
			return false;
		};
		unsafe {
			ptr::copy_nonoverlapping(
				src,
				slot.add(NET_FRAME_LEN_BYTES + copied),
				len,
			);
		}
		copied += len;
	}
	if copied != frame_len {
		return false;
	}
	unsafe {
		ptr::copy_nonoverlapping(
			(frame_len as u16).to_le_bytes().as_ptr(),
			slot,
			NET_FRAME_LEN_BYTES,
		);
	}
	store_index(ctx.tx_frames.wr, wr.wrapping_add(1));
	if wr == rd {
		notify_fd(ctx.tx_notify_fd);
	}
	true
}

fn process_tx_queue(ctx: &mut FfiVirtIoCtx, state: &mut HartState) {
	let Some(queue) = queue_info(ctx, VIRTIO_NET_TX_QUEUE as usize) else {
		return;
	};
	let Some(avail_idx) = avail_index(ctx, &queue) else {
		return;
	};
	let mut last = ctx.last_avail_idx[VIRTIO_NET_TX_QUEUE as usize];
	let pending = avail_idx.wrapping_sub(last as u16) as usize;
	let mut processed = 0usize;
	let mut descs = [Desc {
		addr: 0,
		len: 0,
		flags: 0,
		next: 0,
	}; VIRTIO_NET_CHAIN_MAX_DESC];
	for _ in 0..pending {
		let Some(head) = avail_head(ctx, &queue, last) else {
			break;
		};
		let is_ok = match collect_tx_chain(ctx, &queue, head, &mut descs) {
			Some(count) => handle_tx_chain(ctx, &descs[..count]),
			None => false,
		};
		let written = 0u32;
		let _ = is_ok;
		if !used_entry(ctx, &queue, last, head, written) {
			break;
		}
		last = last.wrapping_add(1);
		processed += 1;
	}
	if processed > 0 {
		let _ = commit_used(ctx, &queue, last);
		ctx.last_avail_idx[VIRTIO_NET_TX_QUEUE as usize] = last;
		ctx.interrupt_status |= VIRTIO_MMIO_INT_VRING;
		publish_irq(ctx, state, true);
	}
}

fn peek_rx_slot(ring: &FfiNetRingCtx) -> Option<(u32, usize)> {
	if ring.buf.is_null() || ring.slots == 0 {
		return None;
	}
	let wr = load_index(ring.wr);
	let rd = load_index(ring.rd);
	if wr == rd {
		return None;
	}
	let slot = (rd % ring.slots) as usize;
	let base = unsafe { ring.buf.add(slot * NET_FRAME_SLOT_BYTES) };
	let mut len_raw = [0u8; NET_FRAME_LEN_BYTES];
	unsafe {
		ptr::copy_nonoverlapping(base, len_raw.as_mut_ptr(), NET_FRAME_LEN_BYTES);
	}
	let len = u16::from_le_bytes(len_raw) as usize;
	if len > MAX_FRAME_BYTES {
		return Some((rd, 0));
	}
	Some((rd, len))
}

fn fill_rx_queue(ctx: &mut FfiVirtIoCtx, state: &mut HartState) {
	let Some(queue) = queue_info(ctx, VIRTIO_NET_RX_QUEUE as usize) else {
		return;
	};
	let Some(avail_idx) = avail_index(ctx, &queue) else {
		return;
	};
	let ring = ctx.rx_frames;
	if ring.buf.is_null()
		|| ring.slots == 0
		|| ring.wr.is_null()
		|| ring.rd.is_null()
	{
		return;
	}
	let mut last = ctx.last_avail_idx[VIRTIO_NET_RX_QUEUE as usize];
	let mut filled = 0usize;
	loop {
		let pending = avail_idx.wrapping_sub(last as u16) as usize;
		if pending == 0 {
			break;
		}
		let Some(head) = avail_head(ctx, &queue, last) else {
			break;
		};
		let Some(desc) = read_descriptor(ctx, &queue, head as u32) else {
			break;
		};
		if desc.flags & VRING_DESC_F_WRITE == 0 {
			break;
		}
		let Some((rd, frame_len)) = peek_rx_slot(&ring) else {
			break;
		};
		if frame_len == 0 || frame_len > ETHERNET_FRAME_MAX {
			store_index(ctx.rx_frames.rd, rd.wrapping_add(1));
			ctx.rx_dropped += 1;
			continue;
		}
		let need = VIRTIO_NET_HDR_SIZE + frame_len;
		if desc.len < need as u32 {
			store_index(ctx.rx_frames.rd, rd.wrapping_add(1));
			ctx.rx_dropped += 1;
			continue;
		}
		let Some(dst) = ram_ptr(ctx, desc.addr, need) else {
			break;
		};
		let slot = (rd % ctx.rx_frames.slots) as usize;
		let src = unsafe {
			ctx.rx_frames
				.buf
				.add(slot * NET_FRAME_SLOT_BYTES + NET_FRAME_LEN_BYTES)
		};
		unsafe {
			ptr::write_bytes(dst, 0, VIRTIO_NET_HDR_SIZE);
			ptr::copy_nonoverlapping(src, dst.add(VIRTIO_NET_HDR_SIZE), frame_len);
		}
		if !used_entry(ctx, &queue, last, head, need as u32) {
			break;
		}
		store_index(ctx.rx_frames.rd, rd.wrapping_add(1));
		last = last.wrapping_add(1);
		filled += 1;
	}
	if filled > 0 {
		let _ = commit_used(ctx, &queue, last);
		ctx.last_avail_idx[VIRTIO_NET_RX_QUEUE as usize] = last;
		ctx.interrupt_status |= VIRTIO_MMIO_INT_VRING;
		publish_irq(ctx, state, true);
	}
}

/// 处理一次网卡的 QueueNotify; 队列通知即使未配置也视为已处理.
pub(crate) fn handle_notify(
	ctx: &mut FfiVirtIoCtx,
	queue: u8,
	state: &mut HartState,
) {
	match queue {
		VIRTIO_NET_RX_QUEUE => fill_rx_queue(ctx, state),
		VIRTIO_NET_TX_QUEUE => process_tx_queue(ctx, state),
		_ => {}
	}
}

/// 服务宿主侧接收帧; 仅在引擎检测到设备工作标志时调用.
pub(crate) fn service_rx(raw: *mut FfiVirtIoCtx, state: &mut HartState) {
	if raw.is_null() {
		return;
	}
	let ctx = unsafe { &mut *raw };
	if ctx.net_offload == 0 || ctx.device_id != 1 {
		return;
	}
	fill_rx_queue(ctx, state);
}

/// 输入输出辅助函数, 供单元测试检查描述符与环操作.
#[cfg(test)]
mod tests {
	use super::*;
	use crate::ffi::FfiVirtIoCtx;
	use crate::state::HartState;
	use std::sync::atomic::AtomicU32;

	fn empty_ctx(ram: *mut u8, ram_size: u64) -> FfiVirtIoCtx {
		let mut ctx: FfiVirtIoCtx = unsafe { std::mem::zeroed() };
		ctx.ram = ram;
		ctx.ram_base = 0x8000_0000;
		ctx.ram_size = ram_size;
		ctx.device_id = 1;
		ctx.num_queues = 2;
		ctx.queue_num_max = 256;
		ctx
	}

	#[test]
	fn tx_notify_pushes_frame_to_ring_and_updates_used_ring() {
		let mut ram = vec![0u8; 0x8000];
		let desc_pa = 0x8000_1000;
		let avail_pa = 0x8000_2000;
		let used_pa = 0x8000_3000;
		let buf_pa = 0x8000_4000u64;
		// 描述符: virtio_net_hdr(12) + 以太帧(14)
		let mut buf = vec![0u8; VIRTIO_NET_HDR_SIZE + 14];
		buf[VIRTIO_NET_HDR_SIZE..]
			.copy_from_slice(&[0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0]);
		ram[(buf_pa - 0x8000_0000) as usize..][..buf.len()].copy_from_slice(&buf);
		let desc = (buf_pa, buf.len() as u32, 0u16, 0u16);
		let desc_off = (desc_pa - 0x8000_0000) as usize;
		ram[desc_off..desc_off + 8].copy_from_slice(&desc.0.to_le_bytes());
		ram[desc_off + 8..desc_off + 12].copy_from_slice(&desc.1.to_le_bytes());
		ram[desc_off + 12..desc_off + 14].copy_from_slice(&desc.2.to_le_bytes());
		ram[desc_off + 14..desc_off + 16].copy_from_slice(&desc.3.to_le_bytes());
		let avail_off = (avail_pa - 0x8000_0000) as usize;
		ram[avail_off + 2..avail_off + 4].copy_from_slice(&1u16.to_le_bytes());
		ram[avail_off + 4..avail_off + 6].copy_from_slice(&0u16.to_le_bytes());
		let mut ctx = empty_ctx(ram.as_mut_ptr(), ram.len() as u64);
		ctx.queue_ready[1] = 1;
		ctx.queue_num[1] = 8;
		ctx.queue_desc[1] = desc_pa;
		ctx.queue_driver[1] = avail_pa;
		ctx.queue_device[1] = used_pa;
		let mut tx_buf = vec![0u8; NET_FRAME_SLOT_BYTES * 4];
		let wr = AtomicU32::new(0);
		let rd = AtomicU32::new(0);
		ctx.tx_frames = FfiNetRingCtx {
			buf: tx_buf.as_mut_ptr(),
			slots: 4,
			wr: &wr as *const AtomicU32 as *mut u32,
			rd: &rd as *const AtomicU32 as *mut u32,
		};
		ctx.tx_notify_fd = -1;
		let mut state: HartState = unsafe { std::mem::zeroed() };
		handle_notify(&mut ctx, VIRTIO_NET_TX_QUEUE, &mut state);
		assert_eq!(wr.load(Ordering::Acquire), 1);
		let len = u16::from_le_bytes([tx_buf[0], tx_buf[1]]) as usize;
		assert_eq!(len, 14);
		assert_eq!(
			&tx_buf[2..16],
			&[0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0]
		);
		assert_eq!(ctx.last_avail_idx[1], 1);
		assert_eq!(ctx.interrupt_status & VIRTIO_MMIO_INT_VRING, 1);
		let used_off = (used_pa - 0x8000_0000) as usize;
		assert_eq!(&ram[used_off + 2..used_off + 4], &1u16.to_le_bytes());
	}

	#[test]
	fn rx_service_writes_header_payload_and_used_ring() {
		let mut ram = vec![0u8; 0x8000];
		let desc_pa = 0x8000_1000;
		let avail_pa = 0x8000_2000;
		let used_pa = 0x8000_3000;
		let buf_pa = 0x8000_4000u64;
		let desc_off = (desc_pa - 0x8000_0000) as usize;
		ram[desc_off..desc_off + 8].copy_from_slice(&buf_pa.to_le_bytes());
		ram[desc_off + 8..desc_off + 12].copy_from_slice(&32u32.to_le_bytes());
		ram[desc_off + 12..desc_off + 14]
			.copy_from_slice(&VRING_DESC_F_WRITE.to_le_bytes());
		let avail_off = (avail_pa - 0x8000_0000) as usize;
		ram[avail_off + 2..avail_off + 4].copy_from_slice(&1u16.to_le_bytes());
		ram[avail_off + 4..avail_off + 6].copy_from_slice(&0u16.to_le_bytes());
		let mut ctx = empty_ctx(ram.as_mut_ptr(), ram.len() as u64);
		ctx.queue_ready[0] = 1;
		ctx.queue_num[0] = 8;
		ctx.queue_desc[0] = desc_pa;
		ctx.queue_driver[0] = avail_pa;
		ctx.queue_device[0] = used_pa;
		let mut rx_buf = vec![0u8; NET_FRAME_SLOT_BYTES * 4];
		let frame = b"ethernet-frame";
		rx_buf[0..2].copy_from_slice(&(frame.len() as u16).to_le_bytes());
		rx_buf[2..2 + frame.len()].copy_from_slice(frame);
		let wr = AtomicU32::new(1);
		let rd = AtomicU32::new(0);
		ctx.rx_frames = FfiNetRingCtx {
			buf: rx_buf.as_mut_ptr(),
			slots: 4,
			wr: &wr as *const AtomicU32 as *mut u32,
			rd: &rd as *const AtomicU32 as *mut u32,
		};
		let mut state: HartState = unsafe { std::mem::zeroed() };
		handle_notify(&mut ctx, VIRTIO_NET_RX_QUEUE, &mut state);
		let buf_off = (buf_pa - 0x8000_0000) as usize;
		assert_eq!(&ram[buf_off..buf_off + VIRTIO_NET_HDR_SIZE], &[0u8; 12]);
		assert_eq!(&ram[buf_off + 12..buf_off + 12 + frame.len()], frame);
		assert_eq!(ctx.last_avail_idx[0], 1);
		assert_eq!(rd.load(Ordering::Acquire), 1);
		assert_eq!(ctx.interrupt_status & VIRTIO_MMIO_INT_VRING, 1);
	}
}
