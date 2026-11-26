//! APLIC 的 EOI 重投内联处理.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::interrupt::imsic::imsic_eip_set;
use crate::state::HartState;

/// AIA §4.9.2 的 setipnum_le 寄存器偏移.
const APLIC_SETIPNUM_LE: u64 = 0x2000;

/// 表项 bit63: 该源由引擎内联处理 EOI. 无此标记时返回 false, 由 Python 处理.
const EOI_INLINE: u64 = 1 << 63;

/// 就地处理受调试程序对 APLIC `setipnum_le` 的写入.
///
/// 电平触发源在中断服务例程的末尾写入该寄存器; 源仍有效时需重新投递 MSI.
/// 目标表由 Python 侧按源号维护, 表项 bit63 标记内联源, 低 63 位编码
/// ``(hart << 32) | (M 文件 << 31) | eiid``, 目标为 0 表示无需重投.
/// 返回 false 表示该源不由引擎处理, 由调用方退出到 Python.
pub(crate) fn try_handle_aplic_concurrent(
	pa: u64,
	val: u64,
	size: u8,
	aplic_base: u64,
	aplic_eoi: *const u64,
	aplic_num: u32,
	hart_states: *const HartState,
) -> bool {
	if aplic_base == 0 || aplic_eoi.is_null() || size != 4 {
		return false;
	}
	if pa.wrapping_sub(aplic_base) != APLIC_SETIPNUM_LE {
		return false;
	}
	let src = val as u32;
	if src == 0 || src > aplic_num {
		return true;
	}
	let entry = unsafe { &*(aplic_eoi.add(src as usize) as *const AtomicU64) }
		.load(Ordering::Acquire);
	if entry & EOI_INLINE == 0 {
		// 非内联源: 交回 Python, 由 APLIC 更新电平与 pending 后再投递.
		return false;
	}
	let target = entry & !EOI_INLINE;
	if target != 0 {
		let hart = ((target >> 32) & 0x3FFF) as usize;
		let file_off = if (target >> 31) & 1 != 0 {
			0x0000
		} else {
			0x1000
		};
		let eiid = (target & 0x7FFF_FFFF) as u32;
		imsic_eip_set(hart_states, hart, file_off, eiid);
	}
	true
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::state::HartState;

	fn state_with_sfile() -> HartState {
		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.imsic_s.present = 1;
		state.imsic_s.eidelivery = 1;
		state.imsic_s.eie[0].store(1 << 12, Ordering::Release);
		state
	}

	/// 表中源有效时, EOI 写入重新置位目标文件的 eip 与 mip.
	#[test]
	fn eoi_redelivers_when_source_active() {
		let states = [state_with_sfile()];
		let eoi = [AtomicU64::new(0), AtomicU64::new(EOI_INLINE | 12)];
		let handled = try_handle_aplic_concurrent(
			0x0C00_2000,
			1,
			4,
			0x0C00_0000,
			eoi.as_ptr() as *const u64,
			1,
			states.as_ptr(),
		);
		assert!(handled, "setipnum_le 必须内联处理");
		assert_ne!(
			states[0].imsic_s.eip[0].load(Ordering::Acquire) & (1 << 12),
			0,
			"源仍有效时必须重新置位 eip"
		);
		assert_ne!(
			states[0].mip.load(Ordering::Acquire) & (1 << 9),
			0,
			"重新置位 eip 的同时必须置位 SEIP"
		);
	}

	/// 内联源无需重投时吸收写入; 非内联源与其他偏移返回 false.
	#[test]
	fn eoi_with_inactive_source_is_ignored() {
		let states = [state_with_sfile()];
		let eoi = [
			AtomicU64::new(0),
			AtomicU64::new(EOI_INLINE),
			AtomicU64::new(0),
		];
		assert!(
			try_handle_aplic_concurrent(
				0x0C00_2000,
				1,
				4,
				0x0C00_0000,
				eoi.as_ptr() as *const u64,
				2,
				states.as_ptr(),
			),
			"内联源即使不重投也由引擎吸收"
		);
		assert_eq!(states[0].imsic_s.eip[0].load(Ordering::Acquire), 0);
		assert!(
			!try_handle_aplic_concurrent(
				0x0C00_2000,
				2,
				4,
				0x0C00_0000,
				eoi.as_ptr() as *const u64,
				2,
				states.as_ptr(),
			),
			"非内联源必须交回 Python"
		);
		assert!(!try_handle_aplic_concurrent(
			0x0C00_0004,
			1,
			4,
			0x0C00_0000,
			eoi.as_ptr() as *const u64,
			1,
			states.as_ptr(),
		));
	}
}
