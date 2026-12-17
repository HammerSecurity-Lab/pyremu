//! SPI 主模式控制器与 AT86RF230 收发器的就地处理.
//!
//! 主控制器的全部寄存器访问在引擎内完成, 不再逐字节退出加速执行; 收发器模型
//! 按 SPIA 命令序列在同一个上下文中维护寄存器、状态机与帧缓冲区. 发送帧写入
//! 定长槽位环形缓冲区, 由 Python 侧排空线程取出交给链路; 接收帧由 Python 在
//! 两条加速执行路径之间注入收发器状态.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::ffi::FfiSpiCtx;
use crate::interrupt::plic::set_source_level;
use crate::peripheral::uart::notify_fd;

/// 每个帧槽位占 128 字节: 首字节为帧长, 随后为帧字节.
const FRAME_SLOT_BYTES: usize = 128;
/// 收发器帧缓冲区的容量.
const FRAME_BUF_CAP: usize = 256;
/// SPI 接收 FIFO 的深度.
const SPI_FIFO_DEPTH: usize = 8;
/// 接收 FIFO 为空时的 RXDATA 返回值.
const SPI_RXDATA_EMPTY: u32 = 1 << 31;
/// IP 的发送比较阈值位.
const SPI_IP_TXWM: u32 = 1 << 0;
/// IP 的接收比较阈值位.
const SPI_IP_RXWM: u32 = 1 << 1;
/// 片选模式: 保持选中.
const CSMODE_HOLD: u32 = 2;

// AT86RF230 寄存器地址.
const RG_TRX_STATUS: usize = 0x01;
const RG_TRX_STATE: usize = 0x02;
const RG_TRX_CTRL_1: usize = 0x04;
const RG_IRQ_MASK: usize = 0x0E;
const RG_IRQ_STATUS: usize = 0x0F;
const RADIO_REG_COUNT: usize = 0x40;

// AT86RF230 SPI 命令位.
const CMD_REG: u8 = 0x80;
const CMD_REG_MASK: u8 = 0x3F;
const CMD_WRITE: u8 = 0x40;
const CMD_FB: u8 = 0x20;

// AT86RF230 中断位与状态.
const IRQ_TRX_END: u8 = 1 << 3;
const STATE_BUSY_TX: u8 = 0x02;
const STATE_FORCE_TRX_OFF: u8 = 0x03;
const STATE_RX_ON: u8 = 0x06;
const STATE_TRX_OFF: u8 = 0x08;
const STATE_TX_ON: u8 = 0x09;
const STATE_BUSY_TX_ARET: u8 = 0x12;
const STATE_RX_AACK_ON: u8 = 0x16;
const STATE_TX_ARET_ON: u8 = 0x19;
const TRX_STATE_MASK: u8 = 0x1F;
const TRAC_SHIFT: u8 = 5;

/// SPI 与收发器上下文的多 hart 互斥标志.
static SPI_LOCK: AtomicBool = AtomicBool::new(false);

#[inline]
fn lock_spi() {
	while SPI_LOCK
		.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
		.is_err()
	{
		std::hint::spin_loop();
	}
}

#[inline]
fn unlock_spi() {
	SPI_LOCK.store(false, Ordering::Release);
}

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

#[inline]
fn write_mask(size: u8) -> u32 {
	match size {
		1 => 0xff,
		2 => 0xffff,
		_ => 0xffff_ffff,
	}
}

/// 按电平更新一条中断线; 拉高时同时置位宿主侧唤醒标志.
fn publish_line(
	plic: *mut crate::ffi::FfiPlicCtx,
	ext_irq: *mut crate::ffi::FfiExtIrqCtx,
	irq: u32,
	is_asserted: bool,
) {
	if irq > 0 {
		set_source_level(plic, irq, is_asserted);
	}
	if is_asserted && !ext_irq.is_null() {
		unsafe { (*ext_irq).pending = 1 };
	}
}

/// IP 寄存器取值: 发送与接收的比较位.
fn ip_value(spi: &FfiSpiCtx) -> u32 {
	let mut ip = 0;
	if spi.txmark > 0 {
		ip |= SPI_IP_TXWM;
	}
	if spi.rx_len > spi.rxmark {
		ip |= SPI_IP_RXWM;
	}
	ip
}

/// 按 IP 与 IE 的按位与结果更新主控制器的中断线.
fn publish_spi_irq(spi: &FfiSpiCtx) {
	let is_asserted = (spi.ie & ip_value(spi)) != 0;
	publish_line(spi.plic, spi.ext_irq, spi.spi_irq, is_asserted);
}

/// 按收发器的中断状态、屏蔽位与极性更新中断线.
fn publish_radio_irq(spi: &FfiSpiCtx) {
	let mut is_asserted = (spi.radio_irq_status & spi.radio_regs[RG_IRQ_MASK]) != 0;
	if spi.radio_regs[RG_TRX_CTRL_1] & 0x01 != 0 {
		is_asserted = !is_asserted;
	}
	publish_line(spi.plic, spi.ext_irq, spi.radio_irq, is_asserted);
}

/// 向发送帧环形缓冲区写入一个 PSDU; 原本为空时通知 Python 侧排空线程.
fn push_tx_frame(spi: &mut FfiSpiCtx, frame: &[u8]) -> bool {
	let ring = &spi.tx_frames;
	if ring.buf.is_null()
		|| ring.wr.is_null()
		|| ring.rd.is_null()
		|| ring.slots == 0
	{
		return false;
	}
	if frame.len() + 1 > FRAME_SLOT_BYTES {
		spi.tx_dropped += 1;
		return false;
	}
	let wr = load_index(ring.wr);
	let rd = load_index(ring.rd);
	if wr.wrapping_sub(rd) >= ring.slots {
		spi.tx_dropped += 1;
		return false;
	}
	let is_empty = wr == rd;
	let slot = (wr % ring.slots) as usize;
	let base = unsafe { ring.buf.add(slot * FRAME_SLOT_BYTES) };
	unsafe {
		*base = frame.len() as u8;
		if !frame.is_empty() {
			std::ptr::copy_nonoverlapping(frame.as_ptr(), base.add(1), frame.len());
		}
	}
	store_index(ring.wr, wr.wrapping_add(1));
	if is_empty {
		notify_fd(spi.tx_notify_fd);
	}
	true
}

// ---- AT86RF230 模型 ----

fn radio_transmit_frame(spi: &mut FfiSpiCtx) {
	spi.radio_regs[RG_TRX_STATUS] = STATE_BUSY_TX;
	if spi.radio_frame_len > 0 {
		let psdu_len = (spi.radio_frame[0] as usize).saturating_sub(2);
		let available = (spi.radio_frame_len as usize).saturating_sub(1);
		let take = psdu_len.min(available).min(FRAME_SLOT_BYTES - 1);
		let mut buf = [0u8; FRAME_SLOT_BYTES - 1];
		buf[..take].copy_from_slice(&spi.radio_frame[1..1 + take]);
		push_tx_frame(spi, &buf[..take]);
	}
	spi.radio_frame_len = 0;
	spi.radio_frame_pos = 0;
}

fn radio_set_trx_state(spi: &mut FfiSpiCtx, value: u8) {
	let mut state = value & TRX_STATE_MASK;
	if state == STATE_BUSY_TX {
		spi.radio_state = STATE_BUSY_TX_ARET;
		radio_transmit_frame(spi);
		spi.radio_state = STATE_TX_ON;
		spi.radio_trac = 0;
		spi.radio_irq_status |= IRQ_TRX_END;
		publish_radio_irq(spi);
		return;
	}
	if state == STATE_FORCE_TRX_OFF {
		state = STATE_TRX_OFF;
	}
	if matches!(
		state,
		STATE_TRX_OFF
			| STATE_RX_ON
			| STATE_TX_ON
			| STATE_RX_AACK_ON
			| STATE_TX_ARET_ON
	) {
		spi.radio_state = state;
	}
	spi.radio_regs[RG_TRX_STATUS] = spi.radio_state;
}

fn radio_read_reg(spi: &mut FfiSpiCtx, address: usize) -> u8 {
	if address == RG_TRX_STATUS {
		return spi.radio_state;
	}
	if address == RG_TRX_STATE {
		return (spi.radio_trac << TRAC_SHIFT) | spi.radio_state;
	}
	if address == RG_IRQ_STATUS {
		let value = spi.radio_irq_status;
		spi.radio_irq_status = 0;
		publish_radio_irq(spi);
		return value;
	}
	if address >= RADIO_REG_COUNT {
		return 0;
	}
	spi.radio_regs[address]
}

fn radio_write_reg(spi: &mut FfiSpiCtx, address: usize, value: u8) {
	if address == RG_TRX_STATE {
		radio_set_trx_state(spi, value & TRX_STATE_MASK);
		return;
	}
	if address == RG_IRQ_STATUS {
		return;
	}
	if address >= RADIO_REG_COUNT {
		return;
	}
	spi.radio_regs[address] = value;
	if address == RG_IRQ_MASK || address == RG_TRX_CTRL_1 {
		publish_radio_irq(spi);
	}
}

fn radio_select(spi: &mut FfiSpiCtx) {
	spi.radio_cmd = -1;
	spi.radio_frame_pos = 0;
}

fn radio_deselect(spi: &mut FfiSpiCtx) {
	spi.radio_cmd = -1;
}

fn radio_transfer(spi: &mut FfiSpiCtx, mosi: u8) -> u8 {
	if spi.radio_cmd < 0 {
		spi.radio_cmd = mosi as i32;
		spi.radio_frame_pos = 0;
		return spi.radio_regs[RG_TRX_STATUS];
	}
	let command = spi.radio_cmd as u8;
	if command & CMD_REG != 0 {
		let address = (command & CMD_REG_MASK) as usize;
		if command & CMD_WRITE != 0 {
			radio_write_reg(spi, address, mosi);
			return 0;
		}
		return radio_read_reg(spi, address);
	}
	if command == CMD_FB {
		if spi.radio_frame_pos >= spi.radio_frame_len {
			return 0;
		}
		let value = spi.radio_frame[spi.radio_frame_pos as usize];
		spi.radio_frame_pos += 1;
		return value;
	}
	if command == CMD_FB | CMD_WRITE {
		let len = spi.radio_frame_len as usize;
		if len < FRAME_BUF_CAP {
			spi.radio_frame[len] = mosi;
			spi.radio_frame_len += 1;
		}
		return 0;
	}
	0
}

// ---- SPI 主控制器 ----

fn select_slave(spi: &mut FfiSpiCtx) {
	if spi.active_cs >= 0 {
		return;
	}
	spi.active_cs = spi.csid as i32;
	if spi.radio_attached != 0 && spi.csid == spi.radio_cs {
		radio_select(spi);
	}
}

fn deselect_slave(spi: &mut FfiSpiCtx) {
	if spi.active_cs < 0 {
		return;
	}
	let cs = spi.active_cs;
	spi.active_cs = -1;
	if spi.radio_attached != 0 && cs == spi.radio_cs as i32 {
		radio_deselect(spi);
	}
}

fn spi_push_tx(spi: &mut FfiSpiCtx, mosi: u8) {
	if spi.active_cs < 0 {
		select_slave(spi);
	}
	let miso = if spi.radio_attached != 0 && spi.active_cs == spi.radio_cs as i32 {
		radio_transfer(spi, mosi)
	} else {
		0
	};
	if spi.csmode != CSMODE_HOLD {
		deselect_slave(spi);
	}
	if (spi.rx_len as usize) < SPI_FIFO_DEPTH {
		let slot = ((spi.rx_head + spi.rx_len) % SPI_FIFO_DEPTH as u32) as usize;
		spi.rx_fifo[slot] = miso;
		spi.rx_len += 1;
	}
}

fn spi_rx_pop(spi: &mut FfiSpiCtx) -> u32 {
	if spi.rx_len == 0 {
		return SPI_RXDATA_EMPTY;
	}
	let slot = (spi.rx_head % SPI_FIFO_DEPTH as u32) as usize;
	let value = spi.rx_fifo[slot] as u32;
	spi.rx_head = (spi.rx_head + 1) % SPI_FIFO_DEPTH as u32;
	spi.rx_len -= 1;
	value
}

fn spi_write_reg(spi: &mut FfiSpiCtx, offset: u64, val: u32) {
	match offset {
		0x00 => spi.sckdiv = val & 0xFFF,
		0x04 => spi.sckmode = val & 0x3,
		0x10 => {
			deselect_slave(spi);
			spi.csid = val & 0x1F;
			if spi.csmode == CSMODE_HOLD {
				select_slave(spi);
			}
		}
		0x14 => spi.csdef = val,
		0x18 => {
			spi.csmode = val & 0x3;
			if spi.csmode == CSMODE_HOLD {
				select_slave(spi);
			} else {
				deselect_slave(spi);
			}
		}
		0x28 => spi.delay0 = val,
		0x2C => spi.delay1 = val,
		0x40 => spi.fmt = val,
		0x48 => spi_push_tx(spi, val as u8),
		0x50 => spi.txmark = val & 0xF,
		0x54 => spi.rxmark = val & 0xF,
		0x60 => spi.fctrl = val,
		0x64 => spi.ffmt = val,
		0x70 => spi.ie = val & 0x3,
		_ => {}
	}
	publish_spi_irq(spi);
}

fn spi_read_reg(spi: &mut FfiSpiCtx, offset: u64) -> u32 {
	match offset {
		0x00 => spi.sckdiv,
		0x04 => spi.sckmode,
		0x10 => spi.csid,
		0x14 => spi.csdef,
		0x18 => spi.csmode,
		0x28 => spi.delay0,
		0x2C => spi.delay1,
		0x40 => spi.fmt,
		0x4C => {
			let value = spi_rx_pop(spi);
			publish_spi_irq(spi);
			value
		}
		0x50 => spi.txmark,
		0x54 => spi.rxmark,
		0x60 => spi.fctrl,
		0x64 => spi.ffmt,
		0x70 => spi.ie,
		0x74 => ip_value(spi),
		_ => 0,
	}
}

/// 处理一次 SPI 与收发器的 MMIO 访问; 地址不属于本设备时返回 None.
pub(crate) fn try_handle_spi_concurrent(
	pa: u64,
	is_write: bool,
	write_data: u64,
	size: u8,
	spi: *mut FfiSpiCtx,
) -> Option<u64> {
	if spi.is_null() {
		return None;
	}
	lock_spi();
	// 互斥标志保证同一时刻只有一个访问者取得可变引用.
	let result =
		unsafe { handle_spi_locked(&mut *spi, pa, is_write, write_data, size) };
	unlock_spi();
	result
}

fn handle_spi_locked(
	spi: &mut FfiSpiCtx,
	pa: u64,
	is_write: bool,
	write_data: u64,
	size: u8,
) -> Option<u64> {
	if spi.base == 0 {
		return None;
	}
	let offset = pa.wrapping_sub(spi.base);
	if offset >= 0x100 {
		return None;
	}
	if is_write {
		if matches!(size, 1 | 2 | 4) {
			let val = (write_data as u32) & write_mask(size);
			spi_write_reg(spi, offset, val);
		}
		Some(0)
	} else {
		Some(spi_read_reg(spi, offset) as u64)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::ffi::{FfiExtIrqCtx, FfiPlicCtx};

	const BASE: u64 = 0x1000_2000;
	const SPI_IRQ: u32 = 11;
	const RADIO_IRQ: u32 = 13;
	const RG_PART_NUM: usize = 0x1C;
	const STATE_BUSY_RX_AACK: u8 = 0x11;

	struct Harness {
		tx_buf: Box<[u8]>,
		tx_wr: AtomicU32,
		tx_rd: AtomicU32,
		priority: Box<[u8]>,
		pending: Box<[u8]>,
		level: Box<[u8]>,
		enable: Box<[u32]>,
		threshold: Box<[u8]>,
		claimed: Box<[u32]>,
		plic: FfiPlicCtx,
		ext_irq: FfiExtIrqCtx,
		spi: Box<FfiSpiCtx>,
	}

	impl Harness {
		fn new() -> Box<Self> {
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
			let mut spi = Box::new(unsafe { std::mem::zeroed::<FfiSpiCtx>() });
			spi.base = BASE;
			spi.radio_attached = 1;
			spi.radio_cs = 0;
			spi.spi_irq = SPI_IRQ;
			spi.radio_irq = RADIO_IRQ;
			spi.tx_notify_fd = -1;
			spi.radio_cmd = -1;
			spi.rx_head = 0;
			spi.rx_len = 0;
			spi.active_cs = -1;
			spi.radio_regs[0x01] = STATE_TRX_OFF;
			spi.radio_regs[0x02] = STATE_TRX_OFF;
			spi.radio_regs[0x10] = 0x44;
			spi.radio_regs[RG_PART_NUM] = 11;
			spi.radio_regs[0x1D] = 1;
			spi.radio_regs[0x1E] = 0x1F;
			spi.radio_state = STATE_TRX_OFF;
			let mut harness = Box::new(Self {
				tx_buf: vec![0u8; FRAME_SLOT_BYTES * 8].into_boxed_slice(),
				tx_wr: AtomicU32::new(0),
				tx_rd: AtomicU32::new(0),
				priority,
				pending,
				level,
				enable,
				threshold,
				claimed,
				plic,
				ext_irq,
				spi,
			});
			harness.update_pointers();
			harness
		}

		fn update_pointers(&mut self) {
			self.spi.plic = &mut self.plic as *mut FfiPlicCtx;
			self.spi.ext_irq = &mut self.ext_irq as *mut FfiExtIrqCtx;
			self.spi.tx_frames.buf = self.tx_buf.as_mut_ptr();
			self.spi.tx_frames.slots = 8;
			self.spi.tx_frames.wr = &self.tx_wr as *const AtomicU32 as *mut u32;
			self.spi.tx_frames.rd = &self.tx_rd as *const AtomicU32 as *mut u32;
			self.plic.priority = self.priority.as_mut_ptr();
			self.plic.pending = self.pending.as_mut_ptr();
			self.plic.level = self.level.as_mut_ptr();
			self.plic.enable = self.enable.as_mut_ptr();
			self.plic.threshold = self.threshold.as_mut_ptr();
			self.plic.claimed = self.claimed.as_mut_ptr();
		}

		fn write(&mut self, offset: u64, value: u64) -> Option<u64> {
			try_handle_spi_concurrent(
				BASE + offset,
				true,
				value,
				4,
				self.spi.as_mut() as *mut FfiSpiCtx,
			)
		}

		fn read(&mut self, offset: u64) -> Option<u64> {
			try_handle_spi_concurrent(
				BASE + offset,
				false,
				0,
				4,
				self.spi.as_mut() as *mut FfiSpiCtx,
			)
		}

		/// 在一次片选保持期间交换若干字节, 每字节后立即读出接收字节.
		fn exchange(&mut self, bytes: &[u8]) -> Vec<u8> {
			self.write(0x18, CSMODE_HOLD as u64);
			let mut out = Vec::with_capacity(bytes.len());
			for &byte in bytes {
				self.write(0x48, byte as u64);
				out.push(self.read(0x4C).unwrap() as u8);
			}
			self.write(0x18, 0);
			out
		}
	}

	/// 保持片选时连续字节属于同一次收发器事务: 首字节为命令, 次字节取出寄存器值.
	#[test]
	fn hold_chip_select_reads_radio_registers() {
		let mut h = Harness::new();
		h.update_pointers();
		assert!(h.write(0x18, CSMODE_HOLD as u64).is_some());
		// 写命令字节 0x80 | RG_PART_NUM, 同时读出状态字节 TRX_OFF.
		h.write(0x48, (CMD_REG | RG_PART_NUM as u8) as u64);
		assert_eq!(h.read(0x4C), Some(STATE_TRX_OFF as u64));
		// 第二字节读出型号编号.
		h.write(0x48, 0);
		assert_eq!(h.read(0x4C), Some(11));
		// 切回自动模式后释放片选, 下一次字节重新作为命令字节.
		h.write(0x18, 0);
		assert_eq!(h.spi.active_cs, -1);
	}

	/// 写帧缓冲区后置 BUSY_TX 应把 PSDU 写入槽位环形缓冲区并置位收发完成中断.
	#[test]
	fn transmit_emits_frame_and_raises_irq() {
		let mut h = Harness::new();
		h.update_pointers();
		// 使能 IRQ_TRX_END 屏蔽位.
		h.exchange(&[CMD_REG | CMD_WRITE | RG_IRQ_MASK as u8, IRQ_TRX_END]);
		// 写帧缓冲区: 长度字段为 PSDU 长度加 2.
		h.exchange(&[CMD_FB | CMD_WRITE, 5, b'a', b'b', b'c']);
		// 置 BUSY_TX 触发发送.
		h.exchange(&[CMD_REG | CMD_WRITE | RG_TRX_STATE as u8, STATE_BUSY_TX]);

		assert_eq!(h.spi.radio_state, STATE_TX_ON);
		assert_eq!(h.spi.radio_frame_len, 0);
		assert_eq!(h.tx_wr.load(Ordering::Acquire), 1);
		assert_eq!(h.tx_buf[0], 3);
		assert_eq!(&h.tx_buf[1..4], b"abc");
		assert_eq!(h.pending[RADIO_IRQ as usize], 1);
		assert_ne!(h.spi.radio_irq_status & IRQ_TRX_END, 0);

		// 读 IRQ_STATUS 后清除挂起位并拉低中断线.
		let reply = h.exchange(&[CMD_REG | RG_IRQ_STATUS as u8, 0]);
		assert_eq!(reply[1] & IRQ_TRX_END, IRQ_TRX_END);
		assert_eq!(h.pending[RADIO_IRQ as usize], 0);
	}

	/// 接收帧的帧缓冲区布局: 状态、长度、载荷与 LQI.
	#[test]
	fn frame_buffer_read_returns_length_payload_and_lqi() {
		let mut h = Harness::new();
		h.update_pointers();
		h.spi.radio_frame[0] = 5;
		h.spi.radio_frame[1] = b'a';
		h.spi.radio_frame[2] = b'b';
		h.spi.radio_frame[3] = b'c';
		h.spi.radio_frame[4] = 0xFF;
		h.spi.radio_frame_len = 5;
		h.spi.radio_frame_pos = 0;
		h.spi.radio_state = STATE_BUSY_RX_AACK;
		h.spi.radio_regs[RG_TRX_STATUS] = STATE_BUSY_RX_AACK;

		h.write(0x18, CSMODE_HOLD as u64);
		h.write(0x48, CMD_FB as u64);
		assert_eq!(h.read(0x4C), Some(STATE_BUSY_RX_AACK as u64));
		let mut bytes = Vec::new();
		for _ in 0..5 {
			h.write(0x48, 0);
			bytes.push(h.read(0x4C).unwrap() as u8);
		}
		assert_eq!(bytes, vec![5, b'a', b'b', b'c', 0xFF]);
	}

	/// 接收 FIFO 占用超过比较阈值且 IE 使能时拉高主控制器中断线, 读出后拉低.
	#[test]
	fn rx_watermark_drives_spi_irq_line() {
		let mut h = Harness::new();
		h.update_pointers();
		h.write(0x54, 0); // RXMARK = 0
		h.write(0x48, 0x00); // 自动模式: 选中、移入一个字节并释放
		assert_eq!(h.spi.rx_len, 1);
		assert_eq!(h.read(0x74).unwrap() as u32 & SPI_IP_RXWM, SPI_IP_RXWM);
		h.write(0x70, SPI_IP_RXWM as u64);
		assert_eq!(h.pending[SPI_IRQ as usize], 1);
		assert_eq!(h.level[SPI_IRQ as usize], 1);
		h.read(0x4C);
		assert_eq!(h.pending[SPI_IRQ as usize], 0);
		assert_eq!(h.level[SPI_IRQ as usize], 0);
	}
}
