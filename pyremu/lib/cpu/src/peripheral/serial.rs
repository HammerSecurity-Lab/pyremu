//! 串行外设串口的就地处理.
//!
//! 发送方向把 TXDATA 写入发送环形缓冲区, 由 Python 在执行边界成批取出;
//! 接收方向从接收环形缓冲区取出字节, 并在读取 RXDATA、写入 IE 与 RXCTRL 时
//! 同步 PLIC 的电平与挂起状态. 两个方向的缓冲区共用 [FfiRingCtx].

use crate::ffi::{FfiRingCtx, FfiSerialCtx};
use crate::interrupt::plic::set_source_level;
use crate::peripheral::uart::{notify_fd, UART_TX_LOCK};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// 串口读出的空 FIFO 标志.
const SERIAL_RXFIFO_EMPTY: u64 = 1 << 31;

/// 接收读索引的互斥标志. 多个 hart 同时读取 RXDATA 时保证同一字节省略一次.
static SERIAL_RX_LOCK: AtomicBool = AtomicBool::new(false);

#[inline]
fn load_index(index: *mut u32) -> u32 {
	if index.is_null() {
		return 0;
	}
	unsafe { (*(index as *const AtomicU32)).load(Ordering::Acquire) }
}

#[inline]
fn store_index(index: *mut u32, value: u32) {
	if !index.is_null() {
		unsafe { (*(index as *mut AtomicU32)).store(value, Ordering::Release) };
	}
}

/// 环形缓冲区中尚未消费的条目数.
#[inline]
fn ring_pending(ring: &FfiRingCtx) -> u32 {
	load_index(ring.wr).wrapping_sub(load_index(ring.rd))
}

/// 接收环形缓冲区中是否有待读出的字节.
pub(crate) fn serial_has_pending(serial: &FfiSerialCtx) -> bool {
	ring_pending(&serial.rx) != 0
}

/// IP 寄存器取值: TX 与 RX 的比较阈值来自各自的控制寄存器.
fn ip_value(serial: &FfiSerialCtx) -> u32 {
	let txctrl = serial.tx.ctrl.load(Ordering::Acquire);
	let txwm = if (txctrl >> 16) & 0x7 > 0 { 1 } else { 0 };
	let rxctrl = serial.rx.ctrl.load(Ordering::Acquire);
	let rxcnt = (rxctrl >> 16) & 0x7;
	let rxwm = if ring_pending(&serial.rx) > rxcnt {
		1 << 1
	} else {
		0
	};
	txwm | rxwm
}

/// 把 IP 与 IE 的按位与结果写入 PLIC, 并在可投递时唤醒宿主侧事件.
fn publish_irq(serial: &FfiSerialCtx) {
	let is_asserted = (serial.ie.load(Ordering::Acquire) & ip_value(serial)) != 0;
	if serial.irq > 0 {
		set_source_level(serial.plic, serial.irq, is_asserted);
	}
	if is_asserted && !serial.ext_irq.is_null() {
		unsafe { (*serial.ext_irq).pending = 1 };
	}
}

/// 向发送环形缓冲区写入一个字节.
///
/// 缓冲区满时返回 false, 调用方据此退出到 Python 侧, 由 Python 侧消费字节后
/// 重新执行本次写入. ``hid`` 不参与串口语义, 保留在签名中供调用方传入.
fn tx_push(serial: &FfiSerialCtx, _hid: u8, byte: u8) -> bool {
	let ring = &serial.tx;
	if ring.buf.is_null() || ring.wr.is_null() || ring.rd.is_null() || ring.cap == 0
	{
		return false;
	}
	while UART_TX_LOCK
		.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
		.is_err()
	{
		std::hint::spin_loop();
	}
	let wr = load_index(ring.wr);
	let rd = load_index(ring.rd);
	if wr.wrapping_sub(rd) >= ring.cap {
		UART_TX_LOCK.store(false, Ordering::Release);
		return false;
	}
	let is_empty = wr == rd;
	unsafe { *ring.buf.add((wr % ring.cap) as usize) = byte };
	store_index(ring.wr, wr.wrapping_add(1));
	UART_TX_LOCK.store(false, Ordering::Release);
	// 只在环形缓冲区由空变为非空时通知, 后续字节由 Python 的排空线程一次取走.
	if is_empty {
		notify_fd(serial.tx_notify_fd);
	}
	true
}

/// 从接收环形缓冲区取出一个字节; 缓冲区为空时返回空 FIFO 标志.
fn rx_pop(serial: &FfiSerialCtx) -> u64 {
	let ring = &serial.rx;
	if ring.buf.is_null() || ring.wr.is_null() || ring.rd.is_null() || ring.cap == 0
	{
		return SERIAL_RXFIFO_EMPTY;
	}
	while SERIAL_RX_LOCK
		.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
		.is_err()
	{
		std::hint::spin_loop();
	}
	let wr = load_index(ring.wr);
	let rd = load_index(ring.rd);
	let before = wr.wrapping_sub(rd);
	let value = if wr == rd {
		SERIAL_RXFIFO_EMPTY
	} else {
		let byte = unsafe { *ring.buf.add((rd % ring.cap) as usize) };
		store_index(ring.rd, rd.wrapping_add(1));
		byte as u64
	};
	SERIAL_RX_LOCK.store(false, Ordering::Release);
	publish_irq(serial);
	// 接收占用降到半以下时通知 Python 排空线程补充接收环形缓冲区.
	let half = ring.cap / 2;
	if before > half && before - 1 <= half {
		notify_fd(serial.tx_notify_fd);
	}
	value
}

#[inline]
fn write_mask(size: u8) -> u32 {
	match size {
		1 => 0xff,
		2 => 0xffff,
		_ => 0xffff_ffff,
	}
}

/// 处理一次串口的 MMIO 访问; 地址不属于本设备或访问宽度不支持时返回 None.
pub(crate) fn try_handle_serial_concurrent(
	pa: u64,
	is_write: bool,
	write_data: u64,
	size: u8,
	hid: u8,
	serial: &FfiSerialCtx,
) -> Option<u64> {
	if serial.base == 0 {
		return None;
	}
	let offset = pa.wrapping_sub(serial.base);
	if offset >= 0x100 {
		return None;
	}
	if !is_write {
		return match offset {
			0 => Some(0), // TXDATA 只写
			0x04 => Some(rx_pop(serial)),
			0x08 => Some(serial.tx.ctrl.load(Ordering::Acquire) as u64),
			0x0c => Some(serial.rx.ctrl.load(Ordering::Acquire) as u64),
			0x10 => Some(serial.ie.load(Ordering::Acquire) as u64),
			0x14 => Some(ip_value(serial) as u64),
			0x18 => Some(serial.div.load(Ordering::Acquire) as u64),
			_ => None,
		};
	}
	if !matches!(size, 1 | 2 | 4 | 8) {
		return None;
	}
	let mask = write_mask(size);
	if offset == 0 {
		return if tx_push(serial, hid, write_data as u8) {
			Some(0)
		} else {
			None
		};
	}
	match offset {
		0x08 => {
			serial
				.tx
				.ctrl
				.store(write_data as u32 & mask, Ordering::Release);
			publish_irq(serial);
			Some(0)
		}
		0x0c => {
			serial
				.rx
				.ctrl
				.store(write_data as u32 & mask, Ordering::Release);
			publish_irq(serial);
			Some(0)
		}
		0x10 => {
			serial
				.ie
				.store(write_data as u32 & mask & 0x3, Ordering::Release);
			publish_irq(serial);
			Some(0)
		}
		0x14 => Some(0), // IP 只读
		0x18 => {
			serial
				.div
				.store(write_data as u32 & mask & 0xffff, Ordering::Release);
			Some(0)
		}
		_ => None,
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::ffi::{FfiExtIrqCtx, FfiPlicCtx};
	use std::sync::atomic::AtomicU32;

	const BASE: u64 = 0x1000_1000;

	fn make_ring(cap: u32) -> (Box<[u8]>, AtomicU32, AtomicU32) {
		let buf = vec![0u8; cap as usize].into_boxed_slice();
		(buf, AtomicU32::new(0), AtomicU32::new(0))
	}

	struct Harness {
		tx_buf: Box<[u8]>,
		tx_wr: AtomicU32,
		tx_rd: AtomicU32,
		rx_buf: Box<[u8]>,
		rx_wr: AtomicU32,
		rx_rd: AtomicU32,
		priority: Box<[u8]>,
		pending: Box<[u8]>,
		level: Box<[u8]>,
		enable: Box<[u32]>,
		threshold: Box<[u8]>,
		claimed: Box<[u32]>,
		plic: FfiPlicCtx,
		ext_irq: FfiExtIrqCtx,
		serial: FfiSerialCtx,
	}

	impl Harness {
		fn new() -> Box<Self> {
			let (tx_buf, tx_wr, tx_rd) = make_ring(16);
			let (rx_buf, rx_wr, rx_rd) = make_ring(16);
			let priority = vec![0u8; 33].into_boxed_slice();
			let pending = vec![0u8; 33].into_boxed_slice();
			let level = vec![0u8; 33].into_boxed_slice();
			let enable = vec![0u32; 2].into_boxed_slice();
			let threshold = vec![0u8; 1].into_boxed_slice();
			let claimed = vec![0u32; 1].into_boxed_slice();
			let plic = FfiPlicCtx {
				base: 0x0c00_0000,
				irqs_num: 32,
				num_contexts: 1,
				priority: std::ptr::null_mut(),
				pending: std::ptr::null_mut(),
				level: std::ptr::null_mut(),
				enable: std::ptr::null_mut(),
				threshold: std::ptr::null_mut(),
				claimed: std::ptr::null_mut(),
			};
			let ext_irq = FfiExtIrqCtx {
				pending: 0,
				sources: 0,
				max_priority: 0,
				host_work: 0,
				device_work: 0,
			};
			let mut serial = unsafe { std::mem::zeroed::<FfiSerialCtx>() };
			serial.base = BASE;
			serial.tx.cap = 16;
			serial.rx.cap = 16;
			serial.irq = 10;
			serial.tx_notify_fd = -1;
			let mut harness = Box::new(Self {
				tx_buf,
				tx_wr,
				tx_rd,
				rx_buf,
				rx_wr,
				rx_rd,
				priority,
				pending,
				level,
				enable,
				threshold,
				claimed,
				plic,
				ext_irq,
				serial,
			});
			harness.update_pointers();
			harness
		}

		fn update_pointers(&mut self) {
			self.serial.tx.buf = self.tx_buf.as_ptr() as *mut u8;
			self.serial.tx.wr = &self.tx_wr as *const AtomicU32 as *mut u32;
			self.serial.tx.rd = &self.tx_rd as *const AtomicU32 as *mut u32;
			self.serial.rx.buf = self.rx_buf.as_ptr() as *mut u8;
			self.serial.rx.wr = &self.rx_wr as *const AtomicU32 as *mut u32;
			self.serial.rx.rd = &self.rx_rd as *const AtomicU32 as *mut u32;
			self.serial.plic = &mut self.plic as *mut FfiPlicCtx;
			self.serial.ext_irq = &mut self.ext_irq as *mut FfiExtIrqCtx;
			self.plic.priority = self.priority.as_ptr() as *mut u8;
			self.plic.pending = self.pending.as_ptr() as *mut u8;
			self.plic.level = self.level.as_ptr() as *mut u8;
			self.plic.enable = self.enable.as_ptr() as *mut u32;
			self.plic.threshold = self.threshold.as_ptr() as *mut u8;
			self.plic.claimed = self.claimed.as_ptr() as *mut u32;
		}
	}

	fn write_reg(h: &Harness, offset: u64, value: u64) -> Option<u64> {
		try_handle_serial_concurrent(BASE + offset, true, value, 4, 0, &h.serial)
	}

	fn read_reg(h: &Harness, offset: u64) -> Option<u64> {
		try_handle_serial_concurrent(BASE + offset, false, 0, 4, 0, &h.serial)
	}

	#[test]
	fn tx_push_writes_bytes_and_rejects_when_full() {
		let h = Harness::new();
		for byte in b"abcdefghijklmnop" {
			assert!(write_reg(&h, 0, *byte as u64).is_some());
		}
		// 容量为 16 字节, 写满后下一次写入退出到 Python 侧.
		assert!(write_reg(&h, 0, b'q' as u64).is_none());
		assert_eq!(h.tx_wr.load(Ordering::Acquire), 16);
		assert_eq!(&h.tx_buf[..4], b"abcd");
	}

	#[test]
	fn rx_data_pop_and_irq_follow_fifo_and_registers() {
		let mut h = Harness::new();
		h.update_pointers();
		h.rx_buf[0] = b'x';
		h.rx_buf[1] = b'y';
		h.rx_wr.store(2, Ordering::Release);

		// IE 未使能时 IP 反映占用, PLIC 保持低电平.
		assert_eq!(read_reg(&h, 0x14), Some(0x2));
		assert_eq!(h.pending[10], 0);

		// 使能接收中断后立即拉高 PLIC, 并置位宿主事件.
		write_reg(&h, 0x10, 0x2);
		assert_eq!(h.pending[10], 1);
		assert_eq!(h.level[10], 1);
		assert_eq!(h.ext_irq.pending, 1);

		// 读出两个字节, FIFO 为空后中断线拉低.
		assert_eq!(read_reg(&h, 0x04), Some(b'x' as u64));
		assert_eq!(read_reg(&h, 0x04), Some(b'y' as u64));
		assert_eq!(h.rx_rd.load(Ordering::Acquire), 2);
		assert_eq!(h.pending[10], 0);
		assert_eq!(read_reg(&h, 0x04), Some(SERIAL_RXFIFO_EMPTY));
	}

	/// 发送环形缓冲区由空变为非空时通知一次; 已有字节时继续写入不再重复通知.
	#[test]
	fn tx_push_notifies_only_when_ring_was_empty() {
		let mut h = Harness::new();
		let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK) };
		assert!(fd >= 0, "eventfd() 失败");
		h.serial.tx_notify_fd = fd;

		assert!(write_reg(&h, 0, b'a' as u64).is_some());
		let mut value = 0u64;
		let n = unsafe {
			libc::read(
				fd,
				&mut value as *mut u64 as *mut libc::c_void,
				std::mem::size_of::<u64>(),
			)
		};
		assert_eq!(n, 8, "首个字节应通知排空线程");
		assert_eq!(value, 1);

		assert!(write_reg(&h, 0, b'b' as u64).is_some());
		let n = unsafe {
			libc::read(
				fd,
				&mut value as *mut u64 as *mut libc::c_void,
				std::mem::size_of::<u64>(),
			)
		};
		assert_eq!(n, -1, "环形缓冲区非空时不得重复通知");
		unsafe { libc::close(fd) };
	}

	#[test]
	fn rx_threshold_comes_from_rxctrl() {
		let h = Harness::new();
		h.rx_wr.store(1, Ordering::Release);
		write_reg(&h, 0x10, 0x2);
		// rxcnt=1 时一个字节不触发; rxcnt=0 时立即触发.
		write_reg(&h, 0x0c, 1 << 16);
		assert_eq!(h.pending[10], 0);
		write_reg(&h, 0x0c, 0);
		assert_eq!(h.pending[10], 1);
	}
}
