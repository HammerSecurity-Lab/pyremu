//! PCIe ECAM 配置空间访问的引擎内联处理.
//!
//! 配置空间前 256 字节保存在 Python 侧提供的共享缓冲区中, 引擎在单个 hart
//! 线程内直接完成枚举读与配置写; 写全 1 的 BAR 尺寸探测由各 BAR 寄存器的
//! 可写地址位掩码就地实现, 不退出到 Python.

use crate::ffi::{FfiPciEcamCtx, FfiPciFunctionCtx};
use std::sync::atomic::{AtomicBool, Ordering};

const PCI_CONFIG_HEADER_SIZE: usize = 0x100;
const PCI_ECAM_BUS_STRIDE: u64 = 1 << 20;
const PCI_ECAM_DEVICE_STRIDE: u64 = 1 << 15;
const PCI_ECAM_FUNCTION_STRIDE: u64 = 1 << 12;
const PCI_COMMAND_OFFSET: usize = 0x04;
const PCI_COMMAND_WRITABLE_MASK: u64 = 0x07CF;
const PCI_CACHE_LINE_SIZE: usize = 0x0C;
const PCI_LATENCY_TIMER: usize = 0x0D;
const PCI_BAR0: usize = 0x10;
const PCI_BAR_REGISTER_COUNT: usize = 6;
const PCI_INTERRUPT_LINE: usize = 0x3C;
const PCI_CAP_FIRST_OFFSET: usize = 0x40;
const MSIX_MESSAGE_CTRL_WRITABLE_MASK: u64 = 0xC000;

static PCI_ECAM_LOCK: AtomicBool = AtomicBool::new(false);

fn with_pci_lock<T>(action: impl FnOnce() -> T) -> T {
	while PCI_ECAM_LOCK
		.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
		.is_err()
	{
		std::hint::spin_loop();
	}
	let result = action();
	PCI_ECAM_LOCK.store(false, Ordering::Release);
	result
}

unsafe fn read_le(ptr: *const u8, width: usize) -> u64 {
	let mut value = 0u64;
	for index in 0..width {
		let byte = unsafe { *ptr.add(index) } as u64;
		value |= byte << (8 * index);
	}
	value
}

unsafe fn write_le(ptr: *mut u8, width: usize, value: u64) {
	for index in 0..width {
		let byte = ((value >> (8 * index)) & 0xFF) as u8;
		unsafe { *ptr.add(index) = byte };
	}
}

fn all_ones(size: u8) -> u64 {
	if size >= 8 {
		u64::MAX
	} else {
		(1u64 << (8 * size as u32)) - 1
	}
}

fn find_function<'a>(
	ctx: &'a FfiPciEcamCtx,
	bdf: u64,
) -> Option<&'a FfiPciFunctionCtx> {
	if ctx.functions.is_null() || ctx.num_functions == 0 {
		return None;
	}
	let functions = unsafe {
		std::slice::from_raw_parts(ctx.functions, ctx.num_functions as usize)
	};
	functions.iter().find(|entry| entry.bdf == bdf)
}

/// 解码 ECAM 物理地址; 返回 (请求号, 配置空间内偏移), None 表示不属于本窗口.
fn decode_ecam(ctx: &FfiPciEcamCtx, pa: u64) -> Option<(u64, usize)> {
	if ctx.base == 0 {
		return None;
	}
	let offset = pa.wrapping_sub(ctx.base);
	if offset >= ctx.size {
		return None;
	}
	if offset >= ctx.window_size {
		return Some((u64::MAX, PCI_CONFIG_HEADER_SIZE));
	}
	let bus = ctx.bus_start as u64 + offset / PCI_ECAM_BUS_STRIDE;
	if bus > ctx.bus_end as u64 {
		return Some((u64::MAX, PCI_CONFIG_HEADER_SIZE));
	}
	let within_bus = offset % PCI_ECAM_BUS_STRIDE;
	let device = within_bus / PCI_ECAM_DEVICE_STRIDE;
	let within_device = within_bus % PCI_ECAM_DEVICE_STRIDE;
	let function = within_device / PCI_ECAM_FUNCTION_STRIDE;
	let register = (within_device % PCI_ECAM_FUNCTION_STRIDE) as usize;
	let bdf = (bus << 8) | (device << 3) | function;
	Some((bdf, register))
}

/// 处理一次 PCIe ECAM 读取; 地址不属于本设备区间时返回 None.
pub(crate) fn try_handle_pci_ecam_read(
	pa: u64,
	size: u8,
	ctx: &FfiPciEcamCtx,
) -> Option<u64> {
	if ctx.base == 0 {
		return None;
	}
	if !(1..=8).contains(&size) {
		return None;
	}
	let (bdf, register) = decode_ecam(ctx, pa)?;
	if bdf == u64::MAX {
		return Some(all_ones(size));
	}
	let function = match find_function(ctx, bdf) {
		Some(function) => function,
		None => return Some(all_ones(size)),
	};
	if function.config.is_null() {
		return None;
	}
	if register >= PCI_CONFIG_HEADER_SIZE {
		return None;
	}
	let config = function.config;
	let value = with_pci_lock(|| {
		let mut value = 0u64;
		for index in 0..size as usize {
			let position = register + index;
			let byte = if position < PCI_CONFIG_HEADER_SIZE {
				unsafe { *config.add(position) }
			} else {
				0
			};
			value |= (byte as u64) << (8 * index);
		}
		value
	});
	Some(value)
}

/// 按字段掩码把一次写入并入配置缓冲区中的字段.
unsafe fn write_field(
	config: *mut u8,
	field_offset: usize,
	width: usize,
	write_offset: usize,
	value: u64,
	size: usize,
	mask: u64,
) {
	let start = field_offset.max(write_offset);
	let end = (field_offset + width).min(write_offset + size);
	if start >= end {
		return;
	}
	let current = unsafe { read_le(config.add(field_offset), width) };
	let mut merged = current;
	for absolute in start..end {
		let source_byte = (absolute - write_offset) * 8;
		let target_byte = (absolute - field_offset) * 8;
		let byte = (value >> source_byte) & 0xFF;
		merged = (merged & !(0xFFu64 << target_byte)) | (byte << target_byte);
	}
	let full_mask = if width >= 8 {
		u64::MAX
	} else {
		(1u64 << (width * 8)) - 1
	};
	let updated = ((current & !mask) | (merged & mask)) & full_mask;
	unsafe { write_le(config.add(field_offset), width, updated) };
}

unsafe fn apply_config_write(
	function: &FfiPciFunctionCtx,
	register: usize,
	value: u64,
	size: usize,
) {
	let config = function.config;
	if config.is_null() {
		return;
	}
	unsafe {
		write_field(
			config,
			PCI_COMMAND_OFFSET,
			2,
			register,
			value,
			size,
			PCI_COMMAND_WRITABLE_MASK,
		);
		write_field(config, PCI_CACHE_LINE_SIZE, 1, register, value, size, 0xFF);
		write_field(config, PCI_LATENCY_TIMER, 1, register, value, size, 0xFF);
		for index in 0..PCI_BAR_REGISTER_COUNT {
			let mask = function.bar_writable[index] as u64;
			if mask != 0 {
				write_field(
					config,
					PCI_BAR0 + index * 4,
					4,
					register,
					value,
					size,
					mask,
				);
			}
		}
		write_field(config, PCI_INTERRUPT_LINE, 1, register, value, size, 0xFF);
		let msix_offset = function.msix_control_offset as usize;
		if msix_offset != 0 {
			write_field(
				config,
				msix_offset,
				2,
				register,
				value,
				size,
				MSIX_MESSAGE_CTRL_WRITABLE_MASK,
			);
		}
	}
}

/// 处理一次 PCIe ECAM 写入; 返回 false 表示不属于本设备或无法处理.
pub(crate) fn try_handle_pci_ecam_write(
	pa: u64,
	val: u64,
	size: u8,
	ctx: &FfiPciEcamCtx,
) -> bool {
	if ctx.base == 0 || !(1..=8).contains(&size) {
		return false;
	}
	let (bdf, register) = match decode_ecam(ctx, pa) {
		Some(decoded) => decoded,
		None => return false,
	};
	if bdf == u64::MAX {
		return true;
	}
	let function = match find_function(ctx, bdf) {
		Some(function) => function,
		None => return true,
	};
	if function.config.is_null() {
		return false;
	}
	// 能力链表之后与扩展配置空间交给 Python 处理, 以便写入触发
	// FLR、MSI-X 掩码同步与 SR-IOV 资源管理等副作用.
	if register + size as usize > PCI_CAP_FIRST_OFFSET {
		return false;
	}
	with_pci_lock(|| unsafe {
		apply_config_write(function, register, val, size as usize)
	});
	true
}

#[cfg(test)]
mod tests {
	use super::*;

	fn make_function(bdf: u64, config: &mut [u8]) -> FfiPciFunctionCtx {
		FfiPciFunctionCtx {
			bdf,
			config: config.as_mut_ptr(),
			bar_writable: [0xFFFF_C000, 0, 0xFFE0_0000, 0xFFFF_FFFF, 0xFFFF_FF00, 0],
			msix_control_offset: 0x42,
		}
	}

	fn make_ctx<'a>(functions: &'a [FfiPciFunctionCtx]) -> FfiPciEcamCtx {
		FfiPciEcamCtx {
			base: 0x3000_0000,
			size: 1 << 20,
			window_size: 1 << 20,
			functions: functions.as_ptr(),
			num_functions: functions.len() as u64,
			bus_start: 1,
			bus_end: 1,
		}
	}

	#[test]
	fn reads_present_function_and_absent_returns_ones() {
		let mut config = vec![0u8; PCI_CONFIG_HEADER_SIZE];
		config[0] = 0xF4;
		config[1] = 0x1A;
		config[2] = 0x41;
		config[3] = 0x10;
		let functions = [make_function(0x100, &mut config)];
		let ctx = make_ctx(&functions);

		assert_eq!(
			try_handle_pci_ecam_read(0x3000_0000, 4, &ctx),
			Some(0x1041_1AF4)
		);
		assert_eq!(
			try_handle_pci_ecam_read(0x3000_1000, 4, &ctx),
			Some(0xFFFF_FFFF)
		);
		assert_eq!(
			try_handle_pci_ecam_read(0x3000_0000, 4, &ctx),
			Some(0x1041_1AF4)
		);
	}

	#[test]
	fn bar_probe_uses_writable_masks_and_type_bits() {
		let mut config = vec![0u8; PCI_CONFIG_HEADER_SIZE];
		config[0x10] = 0x08;
		config[0x18] = 0x0C;
		let functions = [make_function(0x100, &mut config)];
		let ctx = make_ctx(&functions);
		let base = 0x3000_0000u64;

		assert!(try_handle_pci_ecam_write(base + 0x10, 0xFFFF_FFFF, 4, &ctx));
		assert_eq!(
			try_handle_pci_ecam_read(base + 0x10, 4, &ctx),
			Some(0xFFFF_C008)
		);
		assert!(try_handle_pci_ecam_write(base + 0x10, 0x8000_000F, 4, &ctx));
		assert_eq!(
			try_handle_pci_ecam_read(base + 0x10, 4, &ctx),
			Some(0x8000_0008)
		);

		assert!(try_handle_pci_ecam_write(base + 0x18, 0xFFFF_FFFF, 4, &ctx));
		assert!(try_handle_pci_ecam_write(base + 0x1C, 0xFFFF_FFFF, 4, &ctx));
		assert_eq!(
			try_handle_pci_ecam_read(base + 0x18, 4, &ctx),
			Some(0xFFE0_000C)
		);
		assert_eq!(
			try_handle_pci_ecam_read(base + 0x1C, 4, &ctx),
			Some(0xFFFF_FFFF)
		);
	}

	#[test]
	fn command_write_is_masked_and_capability_write_falls_back() {
		let mut config = vec![0u8; PCI_CONFIG_HEADER_SIZE];
		config[0x42] = 64;
		let functions = [make_function(0x100, &mut config)];
		let ctx = make_ctx(&functions);
		let base = 0x3000_0000u64;

		assert!(try_handle_pci_ecam_write(base + 0x04, 0xFFFF, 2, &ctx));
		assert_eq!(try_handle_pci_ecam_read(base + 0x04, 2, &ctx), Some(0x07CF));
		assert!(!try_handle_pci_ecam_write(base + 0x42, 0xFFFF, 2, &ctx));
		assert_eq!(try_handle_pci_ecam_read(base + 0x42, 2, &ctx), Some(0x0040));
		assert_eq!(try_handle_pci_ecam_read(base + 0x100, 4, &ctx), None);
	}

	#[test]
	fn writes_to_absent_function_are_ignored() {
		let mut config = vec![0u8; PCI_CONFIG_HEADER_SIZE];
		let functions = [make_function(0x100, &mut config)];
		let ctx = make_ctx(&functions);
		let absent = 0x3000_1000u64;
		assert!(try_handle_pci_ecam_write(absent, 0, 4, &ctx));
		assert_eq!(try_handle_pci_ecam_read(absent, 4, &ctx), Some(0xFFFF_FFFF));
	}
}
