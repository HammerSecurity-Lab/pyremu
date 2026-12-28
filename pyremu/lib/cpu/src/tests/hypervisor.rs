//! H 扩展: 两阶段陷态路由与虚拟中断投递.

use crate::consts::{riscv_mode, CFG_H_EXT};
use crate::interrupt::check_and_deliver_interrupt_concurrent;
use crate::interrupt::IrqCtx;
use crate::state::HartState;
use crate::trap::deliver_trap;
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, AtomicU8};

fn irq() -> IrqCtx {
	let msip = Box::leak(Box::new(AtomicU8::new(0)));
	let mtime = Box::leak(Box::new(AtomicU64::new(0)));
	let mtimecmp = Box::leak(Box::new(AtomicU64::new(u64::MAX)));
	IrqCtx {
		timer: crate::interrupt::TimerCtx {
			base: 0,
			mtime: mtime as *const AtomicU64,
			mtime_frac: std::ptr::null(),
			mtimecmp: mtimecmp as *const AtomicU64,
			timebase_hz: 0,
		},
		harts: crate::interrupt::HartTable {
			msip: msip as *const AtomicU8,
			harts_num: 1,
			msip_pending: Cell::new(std::ptr::null()),
			hart_threads: Cell::new(std::ptr::null()),
			hart_states: Cell::new(std::ptr::null()),
		},
	}
}

#[test]
fn vs_page_fault_routes_to_vstvec() {
	if !CFG_H_EXT {
		return;
	}
	let mut state: HartState = unsafe { std::mem::zeroed() };
	state.exec.mode = riscv_mode::S;
	state.h.is_virtual = 1;
	state.pc = 0x4000;
	state.medeleg = 1 << 12;
	state.h.hedeleg = 1 << 12;
	state.h.vstvec = 0x8000_8000;
	deliver_trap(&mut state, 12, 0x2000);
	assert_eq!(state.h.vsepc, 0x4000);
	assert_eq!(state.h.vscause, 12);
	assert_eq!(state.h.vstval, 0x2000);
	assert_eq!(state.exec.mode, riscv_mode::S);
	assert_eq!(state.h.is_virtual, 1);
	assert_eq!(state.pc, 0x8000_8000);
}

#[test]
fn guest_fault_records_htval_and_htinst() {
	if !CFG_H_EXT {
		return;
	}
	let mut state: HartState = unsafe { std::mem::zeroed() };
	state.exec.mode = riscv_mode::S;
	state.h.is_virtual = 1;
	state.pc = 0x4000;
	state.medeleg = 1 << 21;
	state.h.hedeleg = 1 << 21;
	state.h.vstvec = 0x8000_8000;
	state.h.fault_guest_gpa = 0x8000_2000;
	state.h.fault_tinst = 0x3000;
	state.h.fault_is_gva = 1;
	deliver_trap(&mut state, 21, 0x8000_0000);
	assert_eq!(state.h.htval, 0x8000_2000 >> 2);
	assert_eq!(state.h.htinst, 0x3000);
	assert_eq!(state.h.vstval, 0x8000_0000);
}

#[test]
fn vs_external_interrupt_delivered_with_shifted_cause() {
	if !CFG_H_EXT {
		return;
	}
	let mut state: HartState = unsafe { std::mem::zeroed() };
	state.exec.mode = riscv_mode::S;
	state.h.is_virtual = 1;
	state.pc = 0x1000;
	state.h.vstvec = 0x8000_4000;
	state.h.vsstatus = 1 << 1;
	state.h.hvip = 1 << 10;
	state.h.hideleg = 1 << 10;
	state.h.vsie = 1 << 9;
	let irq = irq();
	assert!(check_and_deliver_interrupt_concurrent(&mut state, &irq));
	assert_eq!(state.exec.mode, riscv_mode::S);
	assert_eq!(state.h.is_virtual, 1);
	assert_eq!(state.h.vscause, (1u64 << 63) | 9);
	assert_eq!(state.h.vsepc, 0x1000);
	assert_eq!(state.pc, 0x8000_4000);
}
