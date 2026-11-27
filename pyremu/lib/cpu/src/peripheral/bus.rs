//! 指令执行路径的统一设备入口.
//!
//! 每个设备实现 ``MmioDevice``, 由 ``BusCtx`` 按登记顺序依次询问. 新增设备只需
//! 实现该 trait 并在构造处登记, 不必在上下文结构中增加字段, 也不必修改指令
//! 处理函数.

use crate::ffi::{FfiPlicCtx, FfiUartCtx, FfiVirtIoCtx};
use crate::interrupt::aplic::try_handle_aplic_concurrent;
use crate::interrupt::clint::try_handle_clint_concurrent;
use crate::interrupt::imsic::{
	try_handle_imsic_concurrent, try_handle_imsic_read_concurrent,
};
use crate::interrupt::plic::{
	plic_pending_mip, plic_sync_mip_if_legacy, try_handle_plic_concurrent,
};
use crate::peripheral::uart::{try_handle_uart_concurrent, uart_tx_push};
use crate::peripheral::virtio::try_handle_virtio;
use crate::peripheral::DevCtx;
use crate::shared::{IrqCtx, SharedDevCtx};
use crate::state::HartState;

/// 一次设备读取的结果.
#[derive(Clone, Copy)]
pub(crate) enum BusRead {
	/// 设备读出 size 字节.
	Value(u64),
	/// 地址属于设备区间, 但本轮无法处理, 须退出到 Python 侧.
	Device,
	/// 地址不属于任何设备.
	Memory,
}

/// 一次设备写入的结果.
#[derive(Clone, Copy)]
pub(crate) enum BusWrite {
	/// 设备已处理本次写入.
	Handled,
	/// 地址属于设备区间, 但本轮无法处理, 须退出到 Python 侧.
	Device,
	/// 地址不属于任何设备.
	Memory,
}

/// 设备 MMIO 的统一接口.
///
/// 各方法在地址不属于本设备时返回 None, 由 ``BusCtx`` 询问下一个设备.
pub(crate) trait MmioDevice {
	fn read(&self, state: &mut HartState, pa: u64, size: u8) -> Option<u64>;
	fn write(&self, state: &mut HartState, pa: u64, val: u64, size: u8) -> bool;
	/// 设备把工作延迟到 Python 侧处理时为真.
	fn has_pending_python_work(&self) -> bool {
		false
	}
	/// 宿主侧有待处理事件, 处于 WFI 的 hart 须退出等待交回 Python 时为真.
	fn has_pending_event(&self) -> bool {
		false
	}
	/// 尝试在引擎内完成一次 ecall; 不处理时返回 None.
	fn try_ecall(
		&self,
		_state: &mut HartState,
		_ext_id: u64,
		_func_id: u64,
	) -> Option<u64> {
		None
	}
	/// 外部中断线由本设备仲裁时, 返回其给出的 ``mip.SEIP`` 与 ``mip.MEIP`` 位.
	fn legacy_ext_mip(&self, _state: &HartState) -> Option<u64> {
		None
	}
	/// 按设备仲裁结果重算 ``mip.SEIP`` 与 ``mip.MEIP``; 执行了同步时为真.
	fn sync_legacy_ext_mip(&self, _state: &mut HartState) -> bool {
		false
	}
}

/// UART 设备: 寄存器读取、TXDATA 写入与 SBI 控制台输出.
struct UartDevice<'a>(&'a FfiUartCtx);

impl MmioDevice for UartDevice<'_> {
	fn read(&self, state: &mut HartState, pa: u64, _size: u8) -> Option<u64> {
		try_handle_uart_concurrent(pa, false, 0, state.mhartid as u8, self.0)
	}

	fn write(&self, state: &mut HartState, pa: u64, val: u64, _size: u8) -> bool {
		try_handle_uart_concurrent(pa, true, val, state.mhartid as u8, self.0)
			.is_some()
	}

	fn has_pending_event(&self) -> bool {
		// 终端线程把宿主输入写入接收环形缓冲区后置位该标志; 由 Python 侧的
		// 排空路径清零.
		!self.0.rx_notify.is_null() && unsafe { *self.0.rx_notify != 0 }
	}

	fn try_ecall(
		&self,
		state: &mut HartState,
		ext_id: u64,
		func_id: u64,
	) -> Option<u64> {
		// SBI 传统 putchar: ext_id 为 0x01, func_id 为 0, a0 为字符.
		if ext_id != 0x01 || func_id != 0 {
			return None;
		}
		let c = state.gprs[10] as u8;
		if uart_tx_push(self.0, state.mhartid as u8, c) {
			state.gprs[10] = 0; // 按 SBI 约定返回成功
			Some(4)
		} else {
			None
		}
	}
}

/// CLINT 设备: MSIP、mtimecmp 与 mtime 的 MMIO 访问.
struct ClintDevice<'a>(&'a IrqCtx);

impl MmioDevice for ClintDevice<'_> {
	fn read(&self, state: &mut HartState, pa: u64, size: u8) -> Option<u64> {
		try_handle_clint_concurrent(pa, false, 0, size as u64, state, self.0)
	}

	fn write(&self, state: &mut HartState, pa: u64, val: u64, size: u8) -> bool {
		try_handle_clint_concurrent(pa, true, val, size as u64, state, self.0)
			.is_some()
	}
}

/// IMSIC 设备: seteipnum 与 clreipnum 的写入, 以及读取一律返回 0.
struct ImsicDevice<'a>(&'a IrqCtx);

impl MmioDevice for ImsicDevice<'_> {
	fn read(&self, _state: &mut HartState, pa: u64, _size: u8) -> Option<u64> {
		try_handle_imsic_read_concurrent(pa, self.0.harts.harts_num)
	}

	fn write(&self, state: &mut HartState, pa: u64, val: u64, _size: u8) -> bool {
		try_handle_imsic_concurrent(pa, val, state, self.0)
	}
}

/// PLIC 设备.
struct PlicDevice {
	raw: *mut FfiPlicCtx,
}

impl MmioDevice for PlicDevice {
	fn read(&self, state: &mut HartState, pa: u64, size: u8) -> Option<u64> {
		try_handle_plic_concurrent(pa, false, 0, size, state, self.raw)
	}

	fn write(&self, state: &mut HartState, pa: u64, val: u64, size: u8) -> bool {
		try_handle_plic_concurrent(pa, true, val, size, state, self.raw).is_some()
	}

	fn legacy_ext_mip(&self, state: &HartState) -> Option<u64> {
		if self.raw.is_null()
			|| state.imsic_m.present != 0
			|| state.imsic_s.present != 0
		{
			return None;
		}
		let plic = unsafe { &*self.raw };
		if plic.base == 0 {
			return None;
		}
		Some(plic_pending_mip(plic, state.mhartid as u32))
	}

	fn sync_legacy_ext_mip(&self, state: &mut HartState) -> bool {
		plic_sync_mip_if_legacy(state, self.raw)
	}
}

/// virtio-blk 设备.
struct VirtioDevice {
	raw: *mut FfiVirtIoCtx,
}

impl MmioDevice for VirtioDevice {
	fn read(&self, _state: &mut HartState, pa: u64, size: u8) -> Option<u64> {
		try_handle_virtio(pa, false, 0, size, self.raw)
	}

	fn write(&self, _state: &mut HartState, pa: u64, val: u64, size: u8) -> bool {
		try_handle_virtio(pa, true, val, size, self.raw).is_some()
	}

	fn has_pending_python_work(&self) -> bool {
		!self.raw.is_null() && unsafe { (*self.raw).notify_pending != 0 }
	}
}

/// APLIC 设备: 只处理 EOI 重投的写入.
struct AplicDevice<'a> {
	aplic_base: u64,
	aplic_eoi: *const u64,
	aplic_num: u32,
	irq: &'a IrqCtx,
}

impl MmioDevice for AplicDevice<'_> {
	fn read(&self, _state: &mut HartState, _pa: u64, _size: u8) -> Option<u64> {
		None
	}

	fn write(&self, _state: &mut HartState, pa: u64, val: u64, size: u8) -> bool {
		try_handle_aplic_concurrent(
			pa,
			val,
			size,
			self.aplic_base,
			self.aplic_eoi,
			self.aplic_num,
			self.irq.harts.hart_states.get(),
		)
	}
}

/// 设备地址区间与设备表.
///
/// ``range`` 记录设备的物理地址区间与后备字节; ``devices`` 按登记顺序给出
/// 各设备的寄存器语义.
pub(crate) struct BusCtx<'a> {
	range: DevCtx,
	devices: Vec<Box<dyn MmioDevice + 'a>>,
	irq: &'a IrqCtx,
}

impl<'a> BusCtx<'a> {
	/// 按装配阶段给出的设备来源构造设备表.
	pub(crate) fn new(range: DevCtx, irq: &'a IrqCtx, dev: &SharedDevCtx) -> Self {
		let mut devices: Vec<Box<dyn MmioDevice + 'a>> = Vec::with_capacity(6);
		devices.push(Box::new(ClintDevice(irq)));
		if !dev.uart.is_null() {
			devices.push(Box::new(UartDevice(unsafe { &*dev.uart })));
		}
		if !dev.virtio_raw.is_null() {
			devices.push(Box::new(VirtioDevice {
				raw: dev.virtio_raw,
			}));
		}
		devices.push(Box::new(ImsicDevice(irq)));
		if !dev.plic.is_null() {
			devices.push(Box::new(PlicDevice { raw: dev.plic }));
		}
		if dev.aplic_base != 0 {
			devices.push(Box::new(AplicDevice {
				aplic_base: dev.aplic_base,
				aplic_eoi: dev.aplic_eoi,
				aplic_num: dev.aplic_num,
				irq,
			}));
		}
		BusCtx {
			range,
			devices,
			irq,
		}
	}

	/// 处理一次设备读取, 地址未落在任何设备区间时返回 ``BusRead::Memory``.
	pub(crate) fn read(&self, state: &mut HartState, pa: u64, size: u8) -> BusRead {
		for d in &self.devices {
			if let Some(v) = d.read(state, pa, size) {
				return BusRead::Value(v);
			}
		}
		if let Some(v) = self.range.read_backing(pa, size) {
			return BusRead::Value(v);
		}
		if self.range.find(pa).is_some() {
			BusRead::Device
		} else {
			BusRead::Memory
		}
	}

	/// 处理一次设备写入, 地址未落在任何设备区间时返回 ``BusWrite::Memory``.
	pub(crate) fn write(
		&self,
		state: &mut HartState,
		pa: u64,
		val: u64,
		size: u8,
	) -> BusWrite {
		for d in &self.devices {
			if d.write(state, pa, val, size) {
				return BusWrite::Handled;
			}
		}
		if self.range.find(pa).is_some() {
			BusWrite::Device
		} else {
			BusWrite::Memory
		}
	}

	/// 任一设备把工作延迟到 Python 侧处理时为真.
	pub(crate) fn has_pending_python_work(&self) -> bool {
		self.devices.iter().any(|d| d.has_pending_python_work())
	}

	/// 任一设备报告宿主侧有待处理事件时为真, 处于 WFI 的 hart 据此退出等待.
	pub(crate) fn has_pending_event(&self) -> bool {
		self.devices.iter().any(|d| d.has_pending_event())
	}

	/// 依次询问各设备能否在引擎内完成本次 ecall.
	pub(crate) fn try_ecall(
		&self,
		state: &mut HartState,
		ext_id: u64,
		func_id: u64,
	) -> Option<u64> {
		for d in &self.devices {
			if let Some(advance) = d.try_ecall(state, ext_id, func_id) {
				return Some(advance);
			}
		}
		None
	}

	/// 外部中断控制器按仲裁结果给出的 ``mip.SEIP`` 与 ``mip.MEIP`` 位.
	pub(crate) fn legacy_ext_mip(&self, state: &HartState) -> Option<u64> {
		self.devices.iter().find_map(|d| d.legacy_ext_mip(state))
	}

	/// 按各设备的仲裁结果重算 ``mip.SEIP`` 与 ``mip.MEIP``.
	pub(crate) fn sync_legacy_ext_mip(&self, state: &mut HartState) -> bool {
		self.devices
			.iter()
			.fold(false, |done, d| d.sync_legacy_ext_mip(state) || done)
	}

	/// pa 是否落在某个设备区间内.
	pub(crate) fn is_device(&self, pa: u64) -> bool {
		self.range.find(pa).is_some()
	}

	/// 设备地址区间表.
	pub(crate) fn range(&self) -> &DevCtx {
		&self.range
	}

	/// 时钟与 hart 表.
	pub(crate) fn irq(&self) -> &IrqCtx {
		self.irq
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::ffi::DevAddrInfo;
	use std::cell::Cell;
	use std::sync::atomic::{AtomicU64, AtomicU8};

	/// 构造时钟源与 hart 表都已关闭的中断上下文.
	fn empty_irq() -> IrqCtx {
		let mtime: &'static AtomicU64 = Box::leak(Box::new(AtomicU64::new(0)));
		let mtimecmp: &'static AtomicU64 = Box::leak(Box::new(AtomicU64::new(0)));
		let msip: &'static AtomicU8 = Box::leak(Box::new(AtomicU8::new(0)));
		IrqCtx {
			timer: crate::shared::TimerCtx {
				base: 0,
				mtime,
				mtime_frac: std::ptr::null(),
				mtimecmp,
				timebase_hz: 0,
			},
			harts: crate::shared::HartTable {
				msip,
				harts_num: 1,
				msip_pending: Cell::new(std::ptr::null()),
				hart_threads: Cell::new(std::ptr::null()),
				hart_states: Cell::new(std::ptr::null()),
			},
		}
	}

	fn shared_dev(
		addrs: *const DevAddrInfo,
		num: u64,
		uart: *const FfiUartCtx,
		irq: &IrqCtx,
	) -> SharedDevCtx {
		SharedDevCtx {
			virtio_base: 0,
			virtio_raw: std::ptr::null_mut(),
			plic: std::ptr::null_mut(),
			aplic_base: 0,
			aplic_eoi: std::ptr::null(),
			aplic_num: 0,
			addrs,
			num,
			uart,
			clint: irq as *const IrqCtx,
		}
	}

	/// 读取顺序: 设备寄存器优先于后备字节, 未由设备处理的偏移读后备字节,
	/// 区间之外的地址归主存.
	#[test]
	fn bus_read_prefers_device_then_backing_then_memory() {
		let mut backing = [0u8; 0x100];
		backing[0x08] = 0xaa; // TXCTRL 处的后备字节, 不得被读到
		backing[0x0c] = 0x5a; // RXCTRL 处的后备字节
		let addrs: &'static [DevAddrInfo] = Box::leak(
			vec![DevAddrInfo {
				base: 0x1000_0000,
				end: 0x1000_0100,
				attr: 1,
				data_len: 0x100,
				data: backing.as_mut_ptr(),
			}]
			.into_boxed_slice(),
		);
		let irq = empty_irq();
		let mut uart: FfiUartCtx = unsafe { std::mem::zeroed() };
		uart.base = 0x1000_0000;
		uart.txctrl = 1;
		let dev = shared_dev(addrs.as_ptr(), 1, &uart, &irq);
		let bus = BusCtx::new(
			DevCtx {
				addrs: addrs.as_ptr(),
				num: 1,
			},
			&irq,
			&dev,
		);
		let mut state: HartState = unsafe { std::mem::zeroed() };

		// TXCTRL 由 UART 设备给出, 后备字节不参与.
		match bus.read(&mut state, 0x1000_0008, 4) {
			BusRead::Value(v) => assert_eq!(v, 1, "设备寄存器必须优先于后备字节"),
			_ => panic!("TXCTRL 必须由设备处理"),
		}

		// RXCTRL 不由 UART 快速路径处理, 读取落在后备字节.
		match bus.read(&mut state, 0x1000_000c, 1) {
			BusRead::Value(v) => assert_eq!(v, 0x5a),
			_ => panic!("未由设备处理的偏移必须读取后备字节"),
		}

		assert!(matches!(
			bus.read(&mut state, 0x8000_0000, 4),
			BusRead::Memory
		));
	}

	/// 写入落在无人处理的设备区间时必须报告 ``Device``, 由调用方退出到 Python.
	#[test]
	fn bus_write_unhandled_device_region_reports_device() {
		let addrs: &'static [DevAddrInfo] = Box::leak(
			vec![DevAddrInfo {
				base: 0x0c00_0000,
				end: 0x0c00_1000,
				attr: 3,
				data_len: 0,
				data: std::ptr::null(),
			}]
			.into_boxed_slice(),
		);
		let irq = empty_irq();
		let dev = shared_dev(addrs.as_ptr(), 1, std::ptr::null(), &irq);
		let bus = BusCtx::new(
			DevCtx {
				addrs: addrs.as_ptr(),
				num: 1,
			},
			&irq,
			&dev,
		);
		let mut state: HartState = unsafe { std::mem::zeroed() };

		assert!(matches!(
			bus.write(&mut state, 0x0c00_0000, 1, 4),
			BusWrite::Device
		));
		assert!(matches!(
			bus.write(&mut state, 0x8000_0000, 1, 4),
			BusWrite::Memory
		));
	}
}
