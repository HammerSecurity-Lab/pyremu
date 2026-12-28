//! 陷态路由与投递.

use crate::consts::{riscv_mode, CFG_H_EXT};
use crate::state::HartState;

use super::{
	exc_code, mcause_val, mode_to_mpp, sstatus_on_trap, TrapInfo, HSTATUS_GVA,
	HSTATUS_SPV, HSTATUS_SPVP, MSTATUS_GVA, MSTATUS_MIE, MSTATUS_MPIE, MSTATUS_MPP,
	MSTATUS_MPV,
};

fn tvec_target(tvec: u64, exc_code: u64, is_interrupt: bool) -> u64 {
	let mode = tvec & 0x3;
	let base = tvec & !0x3;
	if mode == 0 || !is_interrupt {
		base
	} else {
		base.wrapping_add(4 * exc_code)
	}
}

fn is_gva_trap_cause(exc_code: u64) -> bool {
	matches!(
		exc_code,
		0 | 1 | 4 | 5 | 6 | 7 | 12 | 13 | 15 | 20 | 21 | 23
	)
}

// 含委派判定的入口

/// 派发一次陷态, 依据 ``medeleg``、``mideleg``、``hedeleg`` 与 ``hideleg``
/// 在 M、HS 与 VS 之间路由.
pub fn deliver_trap(state: &mut HartState, code: u64, tval: u64) -> u64 {
	let mut info = TrapInfo {
		is_interrupt: (code >> 63) != 0,
		..TrapInfo::default()
	};
	if CFG_H_EXT {
		info.guest_gpa = state.h.fault_guest_gpa;
		info.tinst = state.h.fault_tinst;
		info.is_gva = state.h.fault_is_gva != 0;
		state.h.fault_guest_gpa = 0;
		state.h.fault_tinst = 0;
		state.h.fault_is_gva = 0;
		state.h.fault_is_guest = 0;
	}
	deliver_trap_info(state, code, tval, info)
}

/// 按照给定的陷阱属性派发一次陷态.
fn deliver_trap_info(
	state: &mut HartState,
	code: u64,
	tval: u64,
	info: TrapInfo,
) -> u64 {
	let is_interrupt = (code >> 63) != 0;
	let exc_code = code & 0x7fff_ffff_ffff_ffff;

	let mut delegate = false;
	if state.exec.mode != riscv_mode::M {
		let choice = if is_interrupt {
			state.mideleg
		} else {
			state.medeleg
		};
		delegate = (choice & (1 << exc_code)) != 0;
		if is_interrupt && matches!(exc_code, 2 | 6 | 10 | 12) {
			delegate = true;
		}
	}

	if !delegate {
		return deliver_trap_mmode_info(state, code, tval, info);
	}

	if CFG_H_EXT {
		let hdeleg = if is_interrupt {
			state.h.hideleg
		} else {
			state.h.hedeleg
		};
		if state.h.is_virtual != 0 && (hdeleg & (1 << exc_code)) != 0 {
			return deliver_trap_vs_mode(state, code, tval, info);
		}
	}
	deliver_trap_smode_info(state, code, tval, info)
}

/// 把陷态投递到 VS 模式: 保存上下文到 VS 模式 CSR 并跳转 vstvec.
fn deliver_trap_vs_mode(
	state: &mut HartState,
	code: u64,
	tval: u64,
	info: TrapInfo,
) -> u64 {
	let mut exc_code = code & 0x7fff_ffff_ffff_ffff;
	let is_interrupt = info.is_interrupt;
	let mut code = code;
	if is_interrupt && matches!(exc_code, 2 | 6 | 10) {
		exc_code -= 1;
		code = (1u64 << 63) | exc_code;
	}
	state.reservation.valid = 0;
	state.reservation.addr = 0;
	state.exec.waiting = 0;
	state.h.vsepc = state.pc;
	state.h.vscause = code;
	state.h.vstval = tval;
	state.h.htval = info.guest_gpa >> 2;
	state.h.htinst = info.tinst;
	state.h.hstatus &= !HSTATUS_GVA;
	state.h.vsstatus = sstatus_on_trap(state.h.vsstatus, state.exec.mode);
	state.exec.mode = riscv_mode::S;
	state.h.is_virtual = 1;
	state.pc = tvec_target(state.h.vstvec, exc_code, is_interrupt);
	0
}

/// 把陷态投递到 S/HS 模式: 保存上下文到 S 模式 CSR 并跳转 stvec.
fn deliver_trap_smode_info(
	state: &mut HartState,
	code: u64,
	tval: u64,
	info: TrapInfo,
) -> u64 {
	let exc_code = code & 0x7fff_ffff_ffff_ffff;
	let is_interrupt = (code >> 63) != 0;
	let prev_mode = state.exec.mode;

	state.reservation.valid = 0;
	state.reservation.addr = 0;
	state.exec.waiting = 0;
	state.sepc = state.pc;
	state.scause = code;
	state.stval = tval;

	if CFG_H_EXT {
		let prev_virt = state.h.is_virtual != 0;
		let mut hstatus = state.h.hstatus;
		if prev_virt {
			if prev_mode == riscv_mode::S || prev_mode == riscv_mode::H {
				hstatus |= HSTATUS_SPVP;
			} else {
				hstatus &= !HSTATUS_SPVP;
			}
			hstatus |= HSTATUS_SPV;
			state.h.is_virtual = 0;
		} else {
			hstatus &= !HSTATUS_SPV;
		}
		let is_gva_field = info.is_gva || (prev_virt && is_gva_trap_cause(exc_code));
		if is_gva_field {
			hstatus |= HSTATUS_GVA;
		} else {
			hstatus &= !HSTATUS_GVA;
		}
		state.h.hstatus = hstatus;
		state.h.htval = info.guest_gpa >> 2;
		state.h.htinst = info.tinst;
	}

	state.mstatus = sstatus_on_trap(state.mstatus, prev_mode);
	state.exec.mode = riscv_mode::S;
	state.pc = tvec_target(state.stvec, exc_code, is_interrupt);
	0
}

/// 把陷态投递到 M 模式: 保存上下文到 M 模式 CSR 并跳转 mtvec.
fn deliver_trap_mmode_info(
	state: &mut HartState,
	code: u64,
	tval: u64,
	info: TrapInfo,
) -> u64 {
	let prev_mode = state.exec.mode;

	state.reservation.valid = 0;
	state.reservation.addr = 0;
	state.exec.waiting = 0;
	state.mepc = state.pc;
	state.mcause = code;
	state.mtval = tval;

	let mut mstatus = state.mstatus;
	if (mstatus & MSTATUS_MIE) != 0 {
		mstatus |= MSTATUS_MPIE;
	} else {
		mstatus &= !MSTATUS_MPIE;
	}
	mstatus &= !MSTATUS_MIE;
	let mpp_bits = mode_to_mpp(prev_mode) << 11;
	mstatus = (mstatus & !MSTATUS_MPP) | mpp_bits;
	if CFG_H_EXT {
		let prev_virt = state.h.is_virtual != 0;
		mstatus &= !(MSTATUS_MPV | MSTATUS_GVA);
		if prev_virt {
			mstatus |= MSTATUS_MPV;
			if tval != 0 || info.is_gva {
				mstatus |= MSTATUS_GVA;
			}
		} else if info.is_gva {
			mstatus |= MSTATUS_GVA;
		}
		state.h.mtval2 = info.guest_gpa >> 2;
		state.h.mtinst = info.tinst;
		state.h.is_virtual = 0;
	}
	state.mstatus = mstatus;
	state.exec.mode = riscv_mode::M;
	state.pc =
		tvec_target(state.mtvec, code & 0x7fff_ffff_ffff_ffff, info.is_interrupt);
	0
}

/// 把陷态分发到 M 模式, 使用默认陷阱属性.
pub fn deliver_trap_mmode(state: &mut HartState, code: u64, tval: u64) -> u64 {
	deliver_trap_mmode_info(state, code, tval, TrapInfo::default())
}

/// 为非法编码产生 IllInstr 陷态, 使用 ``deliver_trap`` 做委派判定。
#[inline]
pub fn deliver_illegal_instruction(state: &mut HartState, tval: u64) -> u64 {
	deliver_trap(state, mcause_val(exc_code::ILL_INSTR, false), tval)
}
