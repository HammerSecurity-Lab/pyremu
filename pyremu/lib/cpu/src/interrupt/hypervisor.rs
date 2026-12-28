//! H 扩展的虚拟中断挂起与优先级选择.

use crate::consts::{riscv_mode, CFG_H_EXT};
use crate::instr::isa_ext::IsaExt;
use crate::state::HartState;

const MIP_VSSIP: u64 = 1 << 2;
const MIP_VSTIP: u64 = 1 << 6;
const MIP_VSEIP: u64 = 1 << 10;
const MIP_SGEIP: u64 = 1 << 12;
const HVIP_MASK: u64 = MIP_VSSIP | MIP_VSTIP | MIP_VSEIP;
const HIE_MASK: u64 = HVIP_MASK | MIP_SGEIP;
const VSIE_VALID_MASK: u64 = (1 << 1) | (1 << 5) | (1 << 9);

/// 虚拟定时器是否到期: mtime + htimedelta >= vstimecmp.
#[inline]
fn vstip_pending(state: &HartState, mtime: u64) -> bool {
	if !state.exec.isa_exts.has(IsaExt::Sstc) || state.h.vstimecmp == 0 {
		return false;
	}
	mtime.wrapping_add(state.h.htimedelta) >= state.h.vstimecmp
}

/// 当前 hart 的虚拟中断挂起位 (HVIP 软件位、选定 guest 文件外部线与虚拟定时器).
pub(crate) fn virtual_pending_bits(state: &HartState, mtime: u64) -> u64 {
	if !CFG_H_EXT {
		return 0;
	}
	let mut bits = state.h.hvip & HVIP_MASK;
	let guest_index = (state.h.hstatus >> 12) & 0x3f;
	if guest_index != 0 && (state.h.hgeip & (1u64 << guest_index)) != 0 {
		bits |= MIP_VSEIP;
	}
	if vstip_pending(state, mtime) {
		bits |= MIP_VSTIP;
	}
	bits
}

/// 当前 hart 的全部中断挂起位, 含虚拟中断与客户外部中断.
pub(crate) fn pending_bits(state: &HartState, mtime: u64) -> u64 {
	state.mip_value() | virtual_pending_bits(state, mtime)
}

/// WFI 唤醒使用的中断使能掩码, 含 HS 与 VS 级中断使能.
pub(crate) fn wake_mask_bits(state: &HartState) -> u64 {
	if !CFG_H_EXT {
		return state.mie;
	}
	let mut mask = state.mie | (state.h.hie & HIE_MASK);
	if state.h.is_virtual != 0 {
		mask |= (state.h.vsie & VSIE_VALID_MASK) << 1;
	}
	mask
}

/// 采用 H 扩展掩码后的 mideleg 取值.
pub(crate) fn effective_mideleg(state: &HartState) -> u64 {
	if !CFG_H_EXT {
		return state.mideleg;
	}
	state.mideleg | state.h.hideleg
}

/// 在基础优先级之后按 H/VS 规则选择中断.
pub(crate) fn select_hs_vs_interrupt(
	state: &HartState,
	pending: u64,
) -> Option<(u64, bool)> {
	if !CFG_H_EXT {
		return None;
	}
	let hs_global = state.h.is_virtual != 0
		|| state.exec.mode < riscv_mode::S
		|| (state.exec.mode == riscv_mode::S && state.mstatus & (1 << 1) != 0);
	if !hs_global {
		return None;
	}
	let hie = state.h.hie | state.mie;
	let hideleg = state.h.hideleg;
	let h_pending = pending & hie;
	if h_pending & MIP_SGEIP != 0 {
		return Some((12, false));
	}
	for (bit, cause) in [(1u64 << 10, 10u64), (1u64 << 2, 2u64), (1u64 << 6, 6u64)] {
		if h_pending & bit != 0 && (hideleg & bit) == 0 {
			return Some((cause, false));
		}
	}
	if state.h.is_virtual == 0 {
		return None;
	}
	let vs_global = state.exec.mode == riscv_mode::U
		|| (state.exec.mode == riscv_mode::S && state.h.vsstatus & (1 << 1) != 0);
	if !vs_global {
		return None;
	}
	let vsie = state.h.vsie & VSIE_VALID_MASK;
	for (bit, cause) in [(1u64 << 10, 10u64), (1u64 << 2, 2u64), (1u64 << 6, 6u64)] {
		if pending & bit != 0 && hideleg & bit != 0 && vsie & (bit >> 1) != 0 {
			return Some((cause, false));
		}
	}
	None
}

/// 虚拟定时器以 mtime 计数的到期时刻; 未启动虚拟定时器时返回 None.
pub(crate) fn virtual_timer_target(state: &HartState) -> Option<u64> {
	if !CFG_H_EXT || state.h.vstimecmp == 0 || state.h.vstimecmp == u64::MAX {
		return None;
	}
	Some(state.h.vstimecmp.wrapping_sub(state.h.htimedelta))
}
