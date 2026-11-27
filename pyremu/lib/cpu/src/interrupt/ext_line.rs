//! 外部中断线路的归属与 ``mip.SEIP`` / ``mip.MEIP`` 的写入.
//!
//! 归属判定与写入职责:
//!
//! | 条件 | S 线路 | M 线路 |
//! |------|--------|--------|
//! | IMSIC 文件存在且 eidelivery 非 0 | 文件, 由 topei 与摘要决定 | 同左 |
//! | 文件存在而 eidelivery 为 0 | 只承载 IPI, 外部源按无人接管处理 | 同左 |
//! | 无 IMSIC 且 PLIC 已注册 | PLIC 仲裁, 同一边界上的重算覆盖宿主事件的置位 | 同左 |
//! | 其余 | 宿主事件 ``ext_irq.pending`` | 同左 |
//!
//! 本模块是上述写入的唯一入口: 逐指令的宿主事件处理、指令边界上的陈旧位清理、
//! WFI 进入前的完整刷新都调用这里.

use std::sync::atomic::Ordering;

use crate::ffi::FfiExtIrqCtx;
use crate::interrupt::imsic::{
	imsic_topei_peek, sync_imsic, sync_imsic_one, IID_M_IPI, IID_S_IPI,
};
use crate::peripheral::bus::BusCtx;
use crate::state::HartState;

/// ``mip.SEIP`` 的位掩码.
pub(crate) const MIP_SEIP: u64 = 1 << 9;
/// ``mip.MEIP`` 的位掩码.
pub(crate) const MIP_MEIP: u64 = 1 << 11;
const MIP_EXT_MASK: u64 = MIP_SEIP | MIP_MEIP;

/// M 线路是否由 IMSIC 的 M 文件接管.
#[inline]
pub(crate) fn m_file_owns(state: &HartState) -> bool {
	state.imsic_m.present != 0 && state.imsic_m.eidelivery != 0
}

/// S 线路是否由 IMSIC 的 S 文件接管.
#[inline]
pub(crate) fn s_file_owns(state: &HartState) -> bool {
	state.imsic_s.present != 0 && state.imsic_s.eidelivery != 0
}

/// 宿主侧设备事件到达时刷新两位, 返回事件标志是否置位.
///
/// 由 IMSIC 文件接管的线路不在此置位, 改由文件摘要给出; 其余线路直接置位.
/// 传统 PLIC 模式下, 同一边界上的 PLIC 重算随后以仲裁结果覆盖两位, 因此该
/// 置位只是唤醒提示, 最终取值仍由 PLIC 给出.
#[inline]
pub(crate) fn apply_device_pending(
	state: &mut HartState,
	ext_irq: *mut FfiExtIrqCtx,
) -> bool {
	if ext_irq.is_null() || unsafe { (*ext_irq).pending == 0 } {
		return false;
	}
	if s_file_owns(state) {
		if state.imsic_s.eip_ext_any.load(Ordering::Relaxed) != 0 {
			sync_imsic_one(state, false);
		}
	} else {
		state.mip.fetch_or(MIP_SEIP, Ordering::AcqRel);
	}
	if m_file_owns(state) {
		if state.imsic_m.eip_ext_any.load(Ordering::Relaxed) != 0 {
			sync_imsic_one(state, true);
		}
	} else {
		state.mip.fetch_or(MIP_MEIP, Ordering::AcqRel);
	}
	true
}

/// 清除 IMSIC 文件中已无来源的挂起位, 供指令边界调用.
///
/// 文件的 eidelivery 非 0 时以 topei 为空为条件; 为 0 时文件只承载 IPI,
/// 以 eip 第 0 字不含 IPI 位为条件.
#[inline]
pub(crate) fn clear_stale_files(state: &mut HartState) {
	if state.imsic_m.present != 0
		&& (state.mip.load(Ordering::Acquire) & MIP_MEIP) != 0
	{
		if state.imsic_m.eidelivery != 0 {
			let (val, _) = imsic_topei_peek(&state.imsic_m);
			if val == 0 {
				state.mip.fetch_and(!MIP_MEIP, Ordering::AcqRel);
			}
		} else {
			let ipi_mask: u32 = (1 << IID_S_IPI) | (1 << IID_M_IPI);
			let has_ipi =
				(state.imsic_m.eip[0].load(Ordering::Acquire) & ipi_mask) != 0;
			if !has_ipi {
				state.mip.fetch_and(!MIP_MEIP, Ordering::AcqRel);
			}
		}
	}
	if state.imsic_s.present != 0
		&& (state.mip.load(Ordering::Acquire) & MIP_SEIP) != 0
	{
		if state.imsic_s.eidelivery != 0 {
			let (val, _) = imsic_topei_peek(&state.imsic_s);
			if val == 0 {
				state.mip.fetch_and(!MIP_SEIP, Ordering::AcqRel);
			}
		} else {
			let ipi_mask: u32 = (1 << IID_S_IPI) | (1 << IID_M_IPI);
			let has_ipi =
				(state.imsic_s.eip[0].load(Ordering::Acquire) & ipi_mask) != 0;
			if !has_ipi {
				state.mip.fetch_and(!MIP_SEIP, Ordering::AcqRel);
			}
		}
	}
}

/// 外部线路在 WFI 进入前的归属与状态, 供唤醒判定使用.
pub(crate) struct LineState {
	/// PLIC 仲裁接管两位.
	pub plic_owns: bool,
	pub m_file_owns: bool,
	pub s_file_owns: bool,
	/// 宿主侧设备事件标志已置位.
	pub ext_pending: bool,
}

/// WFI 进入前对外部线路做完整刷新.
///
/// 依次按 IMSIC 文件、总线仲裁与宿主事件写入两位; PLIC 接管时以其结果整体
/// 覆盖, 宿主事件只对无人接管的线路置位.
pub(crate) fn refresh_for_wfi(
	state: &mut HartState,
	bus: &BusCtx,
	ext_irq: *mut FfiExtIrqCtx,
) -> LineState {
	sync_imsic(state);
	let mut plic_owns = false;
	if let Some(ext) = bus.legacy_ext_mip(state) {
		let cur = state.mip.load(Ordering::Acquire);
		state
			.mip
			.store((cur & !MIP_EXT_MASK) | ext, Ordering::Release);
		plic_owns = true;
	}
	let m_owns = m_file_owns(state);
	let s_owns = s_file_owns(state);
	let ext_pending = !ext_irq.is_null() && (unsafe { (*ext_irq).pending != 0 });
	if ext_pending && !plic_owns {
		if !s_owns {
			state.mip.fetch_or(MIP_SEIP, Ordering::AcqRel);
		}
		if !m_owns {
			state.mip.fetch_or(MIP_MEIP, Ordering::AcqRel);
		}
	}
	LineState {
		plic_owns,
		m_file_owns: m_owns,
		s_file_owns: s_owns,
		ext_pending,
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::ffi::{FfiExtIrqCtx, FfiPlicCtx};
	use crate::interrupt::imsic::{imsic_update_eip_ext_any, IID_S_IPI};
	use crate::peripheral::DevCtx;
	use crate::shared::{IrqCtx, SharedDevCtx};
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

	fn bus_with_plic<'a>(irq: &'a IrqCtx, plic: *mut FfiPlicCtx) -> BusCtx<'a> {
		let dev = SharedDevCtx {
			virtio_base: 0,
			virtio_raw: std::ptr::null_mut(),
			plic,
			aplic_base: 0,
			aplic_eoi: std::ptr::null(),
			aplic_num: 0,
			addrs: std::ptr::null(),
			num: 0,
			uart: std::ptr::null(),
			clint: irq as *const IrqCtx,
		};
		BusCtx::new(
			DevCtx {
				addrs: std::ptr::null(),
				num: 0,
			},
			irq,
			&dev,
		)
	}

	fn ext_ctx(pending: u8) -> FfiExtIrqCtx {
		let mut ext: FfiExtIrqCtx = unsafe { std::mem::zeroed() };
		ext.pending = pending;
		ext
	}

	/// 宿主事件只置位无人接管的线路: M 线路由文件接管时不置位, S 线路无人接管
	/// 时照常置位.
	#[test]
	fn device_pending_sets_only_unowned_lines() {
		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.imsic_m.present = 1;
		state.imsic_m.eidelivery = 1;
		state.mip.store(0, Ordering::Release);
		let mut ext = ext_ctx(1);

		assert!(apply_device_pending(&mut state, &mut ext));
		assert_eq!(
			state.mip.load(Ordering::Acquire) & MIP_MEIP,
			0,
			"由 IMSIC M 文件接管的线路不得被宿主事件置位"
		);
		assert_ne!(
			state.mip.load(Ordering::Acquire) & MIP_SEIP,
			0,
			"无人接管的 S 线路必须由宿主事件置位"
		);

		// 事件标志为 0 时不做任何写入.
		state.mip.store(0, Ordering::Release);
		let mut idle = ext_ctx(0);
		assert!(!apply_device_pending(&mut state, &mut idle));
		assert_eq!(state.mip.load(Ordering::Acquire), 0);
	}

	/// 指令边界清理: eidelivery 非 0 时按 topei 为空清除; 为 0 时按 eip 第 0 字
	/// 是否含 IPI 决定.
	#[test]
	fn clear_stale_files_drops_bits_without_source() {
		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.imsic_s.present = 1;
		state.imsic_s.eidelivery = 1;
		state.mip.store(MIP_SEIP | MIP_MEIP, Ordering::Release);
		clear_stale_files(&mut state);
		assert_eq!(
			state.mip.load(Ordering::Acquire) & MIP_SEIP,
			0,
			"无挂起来源时 SEIP 必须清除"
		);
		assert_ne!(
			state.mip.load(Ordering::Acquire) & MIP_MEIP,
			0,
			"没有 IMSIC M 文件时 MEIP 不属于本模块的清理范围"
		);

		// eidelivery 为 0: 只有 IPI 位维持 SEIP.
		let mut off: HartState = unsafe { std::mem::zeroed() };
		off.imsic_s.present = 1;
		off.imsic_s.eidelivery = 0;
		off.mip.store(MIP_SEIP, Ordering::Release);
		clear_stale_files(&mut off);
		assert_eq!(
			off.mip.load(Ordering::Acquire) & MIP_SEIP,
			0,
			"eidelivery 为 0 且 eip 无 IPI 时必须清除 SEIP"
		);
		clear_stale_files(&mut off);
		off.imsic_s.eip[0].store(1 << IID_S_IPI, Ordering::Release);
		off.mip.store(MIP_SEIP, Ordering::Release);
		clear_stale_files(&mut off);
		assert_ne!(
			off.mip.load(Ordering::Acquire) & MIP_SEIP,
			0,
			"eip 仍有 IPI 时必须保留 SEIP"
		);

		// 摘要非空时 SEIP 由文件给出, 清理不得撤销.
		let mut live: HartState = unsafe { std::mem::zeroed() };
		live.imsic_s.present = 1;
		live.imsic_s.eidelivery = 1;
		live.imsic_s.eip[0].store(1 << 10, Ordering::Release);
		live.imsic_s.eie[0].store(1 << 10, Ordering::Release);
		imsic_update_eip_ext_any(&mut live.imsic_s);
		live.mip.store(MIP_SEIP, Ordering::Release);
		clear_stale_files(&mut live);
		assert_ne!(
			live.mip.load(Ordering::Acquire) & MIP_SEIP,
			0,
			"文件仍有挂起中断时 SEIP 必须保留"
		);
	}

	/// WFI 进入前的刷新: PLIC 接管时以仲裁结果整体覆盖宿主事件置位.
	#[test]
	fn wfi_refresh_prefers_plic_arbitration() {
		let mut priority = vec![0u8; 33];
		let mut pending = vec![0u8; 33];
		let mut level = vec![0u8; 33];
		let mut enable = vec![0u32; 2];
		let mut threshold = vec![0u8; 2];
		let mut claimed = vec![0u32; 2];
		let plic = FfiPlicCtx {
			base: 0x0c00_0000,
			irqs_num: 32,
			num_contexts: 2,
			priority: priority.as_mut_ptr(),
			pending: pending.as_mut_ptr(),
			level: level.as_mut_ptr(),
			enable: enable.as_mut_ptr(),
			threshold: threshold.as_mut_ptr(),
			claimed: claimed.as_mut_ptr(),
		};
		let plic_ptr = &plic as *const FfiPlicCtx as *mut FfiPlicCtx;
		let irq = empty_irq();
		let bus = bus_with_plic(&irq, plic_ptr);
		let mut state: HartState = unsafe { std::mem::zeroed() };
		let mut ext = ext_ctx(1);

		// PLIC 无挂起来源: 仲裁结果为空, 覆盖宿主事件置位的两位.
		state.mip.store(MIP_SEIP | MIP_MEIP, Ordering::Release);
		let lines = refresh_for_wfi(&mut state, &bus, &mut ext);
		assert!(lines.plic_owns, "注册 PLIC 后两位由仲裁负责");
		assert!(lines.ext_pending);
		assert_eq!(
			state.mip.load(Ordering::Acquire) & (MIP_SEIP | MIP_MEIP),
			0,
			"PLIC 无挂起源时不得保留宿主事件置位的两位"
		);

		// 挂起并使能中断源 3: 只置位对应的 S 线路.
		pending[3] = 1;
		priority[3] = 1;
		enable[1] = 1 << 3;
		let lines = refresh_for_wfi(&mut state, &bus, &mut ext);
		assert!(!lines.m_file_owns && !lines.s_file_owns);
		assert_ne!(
			state.mip.load(Ordering::Acquire) & MIP_SEIP,
			0,
			"PLIC 给出可投递的源时必须置位 SEIP"
		);
		assert_eq!(state.mip.load(Ordering::Acquire) & MIP_MEIP, 0);
	}
}
