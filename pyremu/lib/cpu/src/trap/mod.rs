//! 含支持中断委派判定的陷态处理逻辑.
//!
//! 依据 ``medeleg`` 与 ``mideleg`` 把陷态委派到 S 模式, 含 H 扩展的
//! HS/VS 路由、特权指令处理与单元测试.

use crate::consts::riscv_mode;

/// RISC-V 异常的原因码, 由 mcause 第 63 位的取值确定是异常还是中断。
#[allow(dead_code)]
pub mod exc_code {
	pub const INSTR_ACCESS_FAULT: u64 = 1;
	pub const ILL_INSTR: u64 = 2;
	pub const BREAKPOINT: u64 = 3;
	pub const LD_MISALIGNED: u64 = 4;
	pub const LD_ACCESS_FAULT: u64 = 5;
	pub const ST_MISALIGNED: u64 = 6;
	pub const ST_ACCESS_FAULT: u64 = 7;
	pub const ECALL_UMODE: u64 = 8;
	pub const ECALL_SMODE: u64 = 9;
	pub const ECALL_MMODE: u64 = 11;
	pub const INSTR_PAGE_FAULT: u64 = 12;
	pub const LD_PAGE_FAULT: u64 = 13;
	pub const ST_PAGE_FAULT: u64 = 15;
	pub const VIRTUAL_INSTRUCTION: u64 = 22;
}

/// 构造与 ``mcause`` 兼容的值: bit 63 为中断标志, 低位为原因码。
#[inline]
pub fn mcause_val(code: u64, is_interrupt: bool) -> u64 {
	if is_interrupt {
		code | (1u64 << 63)
	} else {
		code
	}
}

//  mstatus 位定义的相关常量

pub(crate) const MSTATUS_SIE: u64 = 1 << 1;
pub(crate) const MSTATUS_MIE: u64 = 1 << 3;
pub(crate) const MSTATUS_SPIE: u64 = 1 << 5;
pub(crate) const MSTATUS_MPIE: u64 = 1 << 7;
pub(crate) const MSTATUS_SPP: u64 = 1 << 8;
pub(crate) const MSTATUS_VS: u64 = 0b11 << 9;
pub(crate) const MSTATUS_MPP: u64 = 0b11 << 11;
pub(crate) const MSTATUS_FS: u64 = 0b11 << 13;
pub(crate) const MSTATUS_XS: u64 = 0b11 << 15;
pub(crate) const MSTATUS_TW: u64 = 1 << 21;
pub(crate) const MSTATUS_TSR: u64 = 1 << 22;
pub(crate) const MSTATUS_SD: u64 = 1 << 63;

pub(crate) const MSTATUS_GVA: u64 = 1 << 38;
pub(crate) const MSTATUS_MPV: u64 = 1 << 39;
pub(crate) const HSTATUS_GVA: u64 = 1 << 6;
pub(crate) const HSTATUS_SPV: u64 = 1 << 7;
pub(crate) const HSTATUS_SPVP: u64 = 1 << 8;
pub(crate) const HSTATUS_VTW: u64 = 1 << 21;
pub(crate) const HSTATUS_VTSR: u64 = 1 << 22;

/// 一次陷阱除 cause 与 tval 之外的属性.
#[derive(Clone, Copy)]
pub struct TrapInfo {
	pub is_interrupt: bool,
	pub guest_gpa: u64,
	pub tinst: u64,
	pub is_gva: bool,
}

impl Default for TrapInfo {
	fn default() -> Self {
		TrapInfo {
			is_interrupt: false,
			guest_gpa: 0,
			tinst: 0,
			is_gva: false,
		}
	}
}

fn derive_sd(status: u64) -> u64 {
	let is_dirty = (status & MSTATUS_FS) == MSTATUS_FS
		|| (status & MSTATUS_VS) == MSTATUS_VS
		|| (status & MSTATUS_XS) == MSTATUS_XS;
	if is_dirty {
		MSTATUS_SD
	} else {
		0
	}
}

pub(crate) fn mode_to_mpp(mode: u8) -> u64 {
	match mode {
		riscv_mode::U => 0,
		riscv_mode::S => 1,
		riscv_mode::H => 2,
		riscv_mode::M => 3,
		_ => 0,
	}
}

fn mode_to_spp(mode: u8) -> u64 {
	match mode {
		riscv_mode::U => 0,
		riscv_mode::S | riscv_mode::H => 1,
		_ => 0,
	}
}

fn sstatus_on_trap(status: u64, mode: u8) -> u64 {
	let mut status = status;
	if (status & MSTATUS_SIE) != 0 {
		status |= MSTATUS_SPIE;
	} else {
		status &= !MSTATUS_SPIE;
	}
	status &= !MSTATUS_SIE;
	let spp = mode_to_spp(mode) << 8;
	status = (status & !MSTATUS_SPP) | spp;
	(status & !MSTATUS_SD) | derive_sd(status)
}

mod delivery;
mod privileged;

pub use self::delivery::{
	deliver_illegal_instruction, deliver_trap, deliver_trap_mmode,
};
pub(crate) use self::privileged::{
	priv_ecall_concurrent, priv_mret_concurrent, priv_sret_concurrent,
	priv_wfi_concurrent,
};
