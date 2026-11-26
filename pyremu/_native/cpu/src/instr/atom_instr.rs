use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::instr::handlers::{
	lr_check, lr_clear_all, lr_set, pmp_ok, try_handle_virtio, DevCtx, PmpCtx,
	EXIT_SENTINEL,
};
use crate::mem::access::ram_offset;
use crate::mem::translate::{
	ram_store_conditional, rwx_write, translate_va, TranslateFault, WalkCtx,
};
use crate::peripheral::is_device_addr;
use crate::shared::{ModuleState, StopInfo};
use crate::state::read_gpr;
use crate::state::{exit_reason, HartState};
use crate::trap::{deliver_illegal_instruction, deliver_trap, exc_code, mcause_val};

pub(crate) fn atomic_minmax_u32(atomic: &AtomicU32, funct5: u8, rs2: u32) -> u64 {
	loop {
		let cur = atomic.load(Ordering::Relaxed);
		let next = match funct5 {
			0b10000 => (cur as i32).min(rs2 as i32) as u32, // AMOMIN
			0b10100 => (cur as i32).max(rs2 as i32) as u32, // AMOMAX
			0b11000 => cur.min(rs2),                        // AMOMINU
			0b11100 => cur.max(rs2),                        // AMOMAXU
			_ => {
				return 0;
			}
		};
		match atomic.compare_exchange_weak(
			cur,
			next,
			Ordering::AcqRel,
			Ordering::Relaxed,
		) {
			Ok(v) => {
				return v as u64;
			}
			Err(_) => {
				continue;
			}
		}
	}
}

pub(crate) fn atomic_minmax_u64(atomic: &AtomicU64, funct5: u8, rs2: u64) -> u64 {
	loop {
		let cur = atomic.load(Ordering::Relaxed);
		let next = match funct5 {
			0b10000 => (cur as i64).min(rs2 as i64) as u64, // AMOMIN
			0b10100 => (cur as i64).max(rs2 as i64) as u64, // AMOMAX
			0b11000 => cur.min(rs2),                        // AMOMINU
			0b11100 => cur.max(rs2),                        // AMOMAXU
			_ => {
				return 0;
			}
		};
		match atomic.compare_exchange_weak(
			cur,
			next,
			Ordering::AcqRel,
			Ordering::Relaxed,
		) {
			Ok(v) => {
				return v;
			}
			Err(_) => {
				continue;
			}
		}
	}
}

/// LR.W 与 LR.D: 从 off 读取一个字或双字, 并把读出的值、地址 pa 与有效标志分别写入
/// state.reservation_value、state.reservation_addr 与 state.reservation_valid.
///
/// RISC-V 规范 §8.2: 在 RV64 上 LR.W 把写入 rd 的 32 位值符号扩展到 64 位;
/// state.reservation_value 记录读出的 32 位值本身, 与解释器一致.
#[inline]
fn exec_lr(
	state: &mut HartState,
	width: u8,
	rd: u8,
	pa: u64,
	off: usize,
	ctx: &WalkCtx,
) {
	let (raw, loaded): (u64, u64) = if width == 4 {
		let atomic = unsafe { &*(ctx.ram.add(off) as *const AtomicU32) };
		let v = atomic.load(Ordering::Acquire);
		(v as u64, v as i32 as i64 as u64)
	} else {
		let atomic = unsafe { &*(ctx.ram.add(off) as *const AtomicU64) };
		let v = atomic.load(Ordering::Acquire);
		(v, v)
	};
	state.reservation_valid = 1;
	state.reservation_addr = pa;
	state.reservation_value = raw;
	// 经 lr_set 把 pa 写入各 hart 共享的预留地址数组, 其他 hart 的存储操作经
	// lr_clear_all 将该条目清零.
	lr_set(ctx, state.mhartid as u8, pa);
	state.gprs[rd as usize] = if rd != 0 { loaded } else { 0 };
}

/// SC.W 与 SC.D: 若 state.reservation_valid 为 1 且 state.reservation_addr 等于 pa,
/// 且 lr_check 确认共享预留地址数组中本 hart 的条目仍为 pa, 则以 LR 读出的值为
/// 期望值执行原子比较交换, 成功时把 rs2_val 写入 pa.
///
/// 宽度与 LR 不同的 SC 使用 LR 值的低位作为期望值, 比较失败时返回 1.
#[inline]
fn exec_sc(
	state: &mut HartState,
	width: u8,
	rs2_val: u64,
	rd: u8,
	pa: u64,
	ctx: &WalkCtx,
) {
	let shared_ok =
		ctx.lr_reserved.is_null() || lr_check(ctx, state.mhartid as u8, pa);
	if !shared_ok || state.reservation_valid == 0 || state.reservation_addr != pa {
		state.reservation_valid = 0;
		if rd != 0 {
			state.gprs[rd as usize] = 1;
		}
		return;
	}
	// 以 LR 读出的值作为期望值执行比较交换. 另一个 hart 在 LR 与 SC 之间
	// 写入不同的值时比较失败, SC 返回 1.
	let is_ok =
		ram_store_conditional(ctx, pa, state.reservation_value, rs2_val, width);
	state.reservation_valid = 0;
	if rd != 0 {
		state.gprs[rd as usize] = if is_ok { 0 } else { 1 };
	}
}

/// AMO 指令: AMOSWAP、AMOADD、AMOXOR、AMOAND、AMOOR、AMOMIN、AMOMAX、AMOMINU、AMOMAXU.
/// 从 off 读取一个字或双字, 按 funct5 与 rs2_val 运算,
/// 并把写入前的值写入 rd.
#[inline]
fn exec_amo_rmw(
	state: &mut HartState,
	funct5: u8,
	width: u8,
	rs2_val: u64,
	rd: u8,
	off: usize,
	ctx: &WalkCtx,
) {
	// 在原子写入之前清除全部 hart 的预留地址数组条目, 避免 ABA 问题.
	lr_clear_all(ctx);
	std::sync::atomic::fence(Ordering::SeqCst);
	let old: u64 = if width == 4 {
		let atomic = unsafe { &*(ctx.ram.add(off) as *const AtomicU32) };
		let rv = rs2_val as u32;
		match funct5 {
			0b00001 => atomic.swap(rv, Ordering::AcqRel) as u64,
			0b00000 => atomic.fetch_add(rv, Ordering::AcqRel) as u64,
			0b00100 => atomic.fetch_xor(rv, Ordering::AcqRel) as u64,
			0b01100 => atomic.fetch_and(rv, Ordering::AcqRel) as u64,
			0b01000 => atomic.fetch_or(rv, Ordering::AcqRel) as u64,
			_ => atomic_minmax_u32(atomic, funct5, rv),
		}
	} else {
		let atomic = unsafe { &*(ctx.ram.add(off) as *const AtomicU64) };
		let old_val = match funct5 {
			0b00001 => atomic.swap(rs2_val, Ordering::AcqRel),
			0b00000 => atomic.fetch_add(rs2_val, Ordering::AcqRel),
			0b00100 => atomic.fetch_xor(rs2_val, Ordering::AcqRel),
			0b01100 => atomic.fetch_and(rs2_val, Ordering::AcqRel),
			0b01000 => atomic.fetch_or(rs2_val, Ordering::AcqRel),
			_ => atomic_minmax_u64(atomic, funct5, rs2_val),
		};
		old_val
	};
	if rd != 0 {
		// RISC-V 规范 §8.2: 在 RV64 上 AMO.W 把写入前读出的 32 位值符号扩展到 64 位.
		state.gprs[rd as usize] = if width == 4 {
			(old as i32 as i64) as u64
		} else {
			old
		};
	}
}

/// 按 `funct5` 字段执行一条 LR / SC / AMO 指令.
/// 返回 PC 的推进量 4; 编码非法时返回 0, 由调用方处理陷态.
#[inline]
fn exec_amo_op(
	state: &mut HartState,
	funct5: u8,
	width: u8,
	rs2_val: u64,
	rd: u8,
	pa: u64,
	off: usize,
	ctx: &WalkCtx,
) -> u64 {
	match funct5 {
		0b00010 => {
			exec_lr(state, width, rd, pa, off, ctx);
			4
		}
		0b00011 => {
			exec_sc(state, width, rs2_val, rd, pa, ctx);
			4
		}
		0b00001 | 0b00000 | 0b00100 | 0b01100 | 0b01000 | 0b10000 | 0b10100
		| 0b11000 | 0b11100 => {
			exec_amo_rmw(state, funct5, width, rs2_val, rd, off, ctx);
			4
		}
		_ => 0,
	}
}

pub(crate) fn handle_amo_concurrent(
	state: &mut HartState,
	funct5: u8,
	funct3: u8,
	rs2_val: u64,
	rd: u8,
	pa: u64,
	ctx: &WalkCtx,
	pmp: &PmpCtx,
	dev: &DevCtx,
) -> u64 {
	let width: u8 = match funct3 {
		0b010 => 4,
		0b011 => 8,
		_ => {
			return 0;
		} // 编码非法, 由调用方处理
	};

	// 对齐检查: RISC-V AMO 要求自然对齐
	if (pa & ((width as u64) - 1)) != 0
		|| !pmp_ok(state, pa, width as u32, true, false, pmp)
	{
		return 0; // 由调用方投递不对齐陷态
	}

	if is_device_addr(pa, dev) {
		return EXIT_SENTINEL; // 返回 Python 侧处理 MMIO
	}

	let off = match ram_offset(
		pa,
		width as u32,
		ctx.ram_base,
		ctx.ram_size,
		ctx.shadow_base,
		ctx.shadow_size,
	) {
		Some(o) => o as usize,
		None => {
			return 0;
		}
	};

	exec_amo_op(state, funct5, width, rs2_val, rd, pa, off, ctx)
}

pub(crate) fn handle_amo_concurrent_dispatch(
	state: &mut HartState,
	f: &crate::instr::decode::DecodedFields,
	instr: u32,
	ctx: &WalkCtx,
	pmp: &PmpCtx,
	dev: &DevCtx,
	module: &ModuleState,
) -> u64 {
	let funct5 = f.func7 >> 2;
	let width: u8 = match f.func3 {
		0b010 => 4,
		0b011 => 8,
		_ => {
			deliver_illegal_instruction(state, instr as u64);
			return 0;
		}
	};

	let base = read_gpr(state, f.rs1);
	let va = base;

	if (va & ((width as u64) - 1)) != 0 {
		deliver_trap(state, mcause_val(exc_code::LD_MISALIGNED, false), va);
		return 0;
	}

	let tr = match translate_va(state, ctx, va, rwx_write(), pmp) {
		Ok(t) => t,
		Err(TranslateFault::PageFault(cause)) => {
			deliver_trap(state, mcause_val(cause, false), va);
			return 0;
		}
		Err(_) => {
			deliver_trap(state, mcause_val(exc_code::LD_ACCESS_FAULT, false), va);
			return 0;
		}
	};

	if !pmp_ok(state, tr.pa, width as u32, true, false, pmp) {
		deliver_trap(state, mcause_val(exc_code::LD_ACCESS_FAULT, false), va);
		return 0;
	}

	let rs2_val = read_gpr(state, f.rs2);

	// 在通用 MMIO 退出之前先做 virtio-blk 检查.
	if let Some(_) = try_handle_virtio(tr.pa, true, rs2_val, width, dev) {
		return 4;
	}

	if is_device_addr(tr.pa, dev) {
		let info = StopInfo {
			reason: exit_reason::MMIO,
			hart_id: state.mhartid as u8,
			pc: state.pc,
			instr,
			..StopInfo::empty()
		};
		module.request_stop(info);
		return EXIT_SENTINEL;
	}

	let advance = handle_amo_concurrent(
		state, funct5, f.func3, rs2_val, f.rd, tr.pa, ctx, pmp, dev,
	);

	if advance == EXIT_SENTINEL {
		let info = StopInfo {
			reason: exit_reason::MMIO,
			hart_id: state.mhartid as u8,
			pc: state.pc,
			instr,
			..StopInfo::empty()
		};
		module.request_stop(info);
	}
	advance
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::sync::atomic::AtomicU64;

	const RAM_BASE: u64 = 0x8000_0000;

	fn walk_ctx(ram: &mut [u8], reserved: &mut [AtomicU64]) -> WalkCtx {
		WalkCtx {
			ram: ram.as_mut_ptr(),
			ram_size: ram.len() as u64,
			ram_base: RAM_BASE,
			shadow_base: 0,
			shadow_size: 0,
			tlb_flush_cnt: std::ptr::null(),
			lr_reserved: reserved.as_mut_ptr(),
			harts_num: reserved.len() as u32,
		}
	}

	fn hart_state(pa: u64, value: u64) -> HartState {
		let mut state: HartState = unsafe { std::mem::zeroed() };
		state.mhartid = 0;
		state.reservation_valid = 1;
		state.reservation_addr = pa;
		state.reservation_value = value;
		state
	}

	fn read_u64(ram: &[u8], off: usize) -> u64 {
		u64::from_le_bytes(ram[off..off + 8].try_into().unwrap())
	}

	/// 另一个 hart 在 LR 与 SC 之间写入不同的值之后, SC 必须失败且不改动内存.
	#[test]
	fn sc_fails_when_value_changed_after_lr() {
		let pa = RAM_BASE + 0x100;
		let off = 0x100usize;
		let mut ram = vec![0u8; 0x200];
		ram[off..off + 8].copy_from_slice(&0x42u64.to_le_bytes());
		// 共享预留数组仍记录 pa: 写入方清除条目之后, 写入生效之前被抢占.
		let mut reserved = [AtomicU64::new(pa)];
		let ctx = walk_ctx(&mut ram, &mut reserved);
		let mut state = hart_state(pa, 0);

		exec_sc(&mut state, 8, 0x99, 10, pa, &ctx);

		assert_eq!(state.gprs[10], 1, "内存值已变化时 SC 必须失败");
		assert_eq!(read_u64(&ram, off), 0x42, "SC 失败时不得改动内存");
	}

	/// 内存值仍等于 LR 读出的值时, SC 成功并写入操作数.
	#[test]
	fn sc_succeeds_when_value_unchanged() {
		let pa = RAM_BASE + 0x100;
		let off = 0x100usize;
		let mut ram = vec![0u8; 0x200];
		ram[off..off + 8].copy_from_slice(&0x42u64.to_le_bytes());
		let mut reserved = [AtomicU64::new(pa)];
		let ctx = walk_ctx(&mut ram, &mut reserved);
		let mut state = hart_state(pa, 0x42);

		exec_sc(&mut state, 8, 0x99, 10, pa, &ctx);

		assert_eq!(state.gprs[10], 0, "内存值未变化时 SC 应成功");
		assert_eq!(read_u64(&ram, off), 0x99);
	}
}
