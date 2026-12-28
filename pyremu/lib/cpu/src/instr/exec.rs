//! 并发执行路径的指令执行: 分派、访存类指令、系统类指令与执行后检查.

use crate::utils::arith::sext;
use std::sync::atomic::{self, AtomicU32, AtomicU64, Ordering};

use crate::consts::exit_reason;
use crate::consts::riscv_mode;
use crate::consts::CFG_HAS_SEMIHOSTING;
use crate::debug::check_bp_hit;
use crate::ffi::InstrToBeExec;
use crate::instr::atom_instr::handle_amo_concurrent_dispatch;
use crate::instr::fpu::{handle_fp_load_concurrent, handle_fp_store_concurrent};
use crate::instr::handlers::{
	handle_compressed, pmp_ok, PmpAccess, PmpCtx, EXIT_SENTINEL,
};
use crate::instr::op_dispatcher::{
	handle_alu, handle_auipc, handle_br, handle_fence, handle_fp_fma, handle_fp_op,
	handle_jal, handle_jalr, handle_lui, handle_op32, handle_op_imm,
	handle_op_imm32,
};
use crate::instr::ExecCtx;
use crate::mem::access::ram_offset;
use crate::mem::translate::{
	rwx_read, rwx_write, tlb_flush_all, tlb_flush_mdid, translate_va,
	TranslateFault, WalkCtx,
};
use crate::peripheral::bus::{BusRead, BusWrite};
use crate::smp::{ModuleState, StopInfo};
use crate::state::HartState;
use crate::trap::{
	deliver_illegal_instruction, deliver_trap, exc_code, mcause_val,
	priv_ecall_concurrent, priv_mret_concurrent, priv_sret_concurrent,
	priv_wfi_concurrent,
};

pub(crate) fn dispatch_concurrent(
	state: &mut HartState,
	f: &crate::instr::decode::DecodedFields,
	instr: u32,
	exec: &ExecCtx,
) -> u64 {
	match f.opcode {
		0b01100_11 => {
			// R 型 ALU，纯计算, 不读写共享状态
			handle_alu(state, f, instr)
		}
		0b00100_11 => handle_op_imm(state, f, instr),
		0b00110_11 => handle_op_imm32(state, f, instr),
		0b01110_11 => handle_op32(state, f, instr),
		0b01101_11 => handle_lui(state, f),
		0b00101_11 => handle_auipc(state, f),
		0b11011_11 => handle_jal(state, f),
		0b11001_11 => handle_jalr(state, f),
		0b11000_11 => handle_br(state, f, instr),
		0b00011_11 => handle_fence(state, f, instr),

		// 加载与存储指令
		0b00000_11 => handle_load_concurrent(state, f, instr, exec),
		0b01000_11 => handle_store_concurrent(state, f, instr, exec),

		// 浮点加载与存储指令 FLW/FLD/FSW/FSD
		0b00001_11 => handle_fp_load_concurrent(state, f, instr, exec),
		0b01001_11 => handle_fp_store_concurrent(state, f, instr, exec),

		// 系统指令
		0b11100_11 => handle_system_concurrent(state, f, instr, exec),

		// AMO: 并发原子操作路径
		0b01011_11 => handle_amo_concurrent_dispatch(state, f, instr, exec),

		// F/D 浮点运算指令 OP-FP 与 FMA
		0b10100_11 => handle_fp_op(state, f, instr),
		0b10000_11 | 0b10001_11 | 0b10010_11 | 0b10011_11 => {
			handle_fp_fma(state, f, instr)
		}

		_ => {
			deliver_illegal_instruction(state, instr as u64);
			0
		}
	}
}

/// 本次访问是否跨过 4 KiB 页边界.
#[inline]
pub(crate) fn va_crosses_page(va: u64, size: u8) -> bool {
	(va & 0xfff) + (size as u64) > 0x1000
}

/// 读取同一物理页内的一次对齐访问, 直接展开原子宽度读取.
#[inline(always)]
fn read_ram_aligned(ctx: &WalkCtx, pa: u64, size: u8) -> u64 {
	let off = match ram_offset(
		pa,
		size as u32,
		ctx.ram_base,
		ctx.ram_size,
		ctx.shadow_base,
		ctx.shadow_size,
	) {
		Some(o) => o as usize,
		None => return 0,
	};
	let ptr = ctx.ram as *mut u8;
	match size {
		1 => {
			atomic::fence(Ordering::Acquire);
			unsafe { *ptr.add(off) as u64 }
		}
		2 => {
			atomic::fence(Ordering::Acquire);
			let b0 = unsafe { *ptr.add(off) } as u64;
			let b1 = unsafe { *ptr.add(off + 1) } as u64;
			b0 | (b1 << 8)
		}
		4 if (pa & 3) == 0 => {
			let a = unsafe { &*(ptr.add(off) as *const AtomicU32) };
			a.load(Ordering::Acquire) as u64
		}
		4 => {
			atomic::fence(Ordering::Acquire);
			let b0 = unsafe { *ptr.add(off) } as u64;
			let b1 = unsafe { *ptr.add(off + 1) } as u64;
			let b2 = unsafe { *ptr.add(off + 2) } as u64;
			let b3 = unsafe { *ptr.add(off + 3) } as u64;
			b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
		}
		8 if (pa & 7) == 0 => unsafe {
			let a = &*(ptr.add(off) as *const AtomicU64);
			a.load(Ordering::Acquire)
		},
		8 => {
			atomic::fence(Ordering::Acquire);
			let b0 = unsafe { *ptr.add(off) } as u64;
			let b1 = unsafe { *ptr.add(off + 1) } as u64;
			let b2 = unsafe { *ptr.add(off + 2) } as u64;
			let b3 = unsafe { *ptr.add(off + 3) } as u64;
			let b4 = unsafe { *ptr.add(off + 4) } as u64;
			let b5 = unsafe { *ptr.add(off + 5) } as u64;
			let b6 = unsafe { *ptr.add(off + 6) } as u64;
			let b7 = unsafe { *ptr.add(off + 7) } as u64;
			b0 | (b1 << 8)
				| (b2 << 16) | (b3 << 24)
				| (b4 << 32) | (b5 << 40)
				| (b6 << 48) | (b7 << 56)
		}
		_ => 0,
	}
}

/// 写入同一物理页内的一次对齐访问, 直接展开原子宽度存储.
#[inline(always)]
fn write_ram_aligned(ctx: &WalkCtx, pa: u64, val: u64, size: u8) {
	let off = match ram_offset(
		pa,
		size as u32,
		ctx.ram_base,
		ctx.ram_size,
		ctx.shadow_base,
		ctx.shadow_size,
	) {
		Some(o) => o as usize,
		None => return,
	};
	// RISC-V 规范 §8.2: 所有 LR 预留必须在写入对其他 hart 可见之前作废.
	ctx.lr_clear_all();
	atomic::fence(Ordering::SeqCst);
	let ptr = ctx.ram as *mut u8;
	match size {
		1 => unsafe {
			*ptr.add(off) = val as u8;
			atomic::fence(Ordering::Release);
		},
		2 => unsafe {
			*ptr.add(off) = val as u8;
			*ptr.add(off + 1) = (val >> 8) as u8;
			atomic::fence(Ordering::Release);
		},
		4 if (pa & 3) == 0 => unsafe {
			let a = &*(ptr.add(off) as *const AtomicU32);
			a.store(val as u32, Ordering::Release);
		},
		4 => unsafe {
			*ptr.add(off) = val as u8;
			*ptr.add(off + 1) = (val >> 8) as u8;
			*ptr.add(off + 2) = (val >> 16) as u8;
			*ptr.add(off + 3) = (val >> 24) as u8;
			atomic::fence(Ordering::Release);
		},
		8 if (pa & 7) == 0 => unsafe {
			let a = &*(ptr.add(off) as *const AtomicU64);
			a.store(val, Ordering::Release);
		},
		8 => unsafe {
			*ptr.add(off) = val as u8;
			*ptr.add(off + 1) = (val >> 8) as u8;
			*ptr.add(off + 2) = (val >> 16) as u8;
			*ptr.add(off + 3) = (val >> 24) as u8;
			*ptr.add(off + 4) = (val >> 32) as u8;
			*ptr.add(off + 5) = (val >> 40) as u8;
			*ptr.add(off + 6) = (val >> 48) as u8;
			*ptr.add(off + 7) = (val >> 56) as u8;
			atomic::fence(Ordering::Release);
		},
		_ => {}
	}
}

/// 读取同一物理页内的一次访问: 对齐时直接读, 未对齐时逐字节拼接.
#[inline(always)]
pub(crate) fn read_ram_page(ctx: &WalkCtx, va: u64, pa: u64, size: u8) -> u64 {
	if (va & ((size as u64) - 1)) == 0 {
		return read_ram_aligned(ctx, pa, size);
	}
	read_ram_unaligned(ctx, pa, size)
}

#[cold]
#[inline(never)]
fn read_ram_unaligned(ctx: &WalkCtx, pa: u64, size: u8) -> u64 {
	let mut result: u64 = 0;
	for b in 0..size {
		let byte = ram_read_raw(ctx, pa + (b as u64), 1);
		result |= byte << (b * 8);
	}
	result
}

/// 写入同一物理页内的一次访问: 对齐时直接写, 未对齐时逐字节写入.
#[inline(always)]
pub(crate) fn write_ram_page(ctx: &WalkCtx, va: u64, pa: u64, val: u64, size: u8) {
	if (va & ((size as u64) - 1)) == 0 {
		write_ram_aligned(ctx, pa, val, size);
		return;
	}
	write_ram_unaligned(ctx, pa, val, size)
}

#[cold]
#[inline(never)]
fn write_ram_unaligned(ctx: &WalkCtx, pa: u64, val: u64, size: u8) {
	for b in 0..size {
		let byte = (val >> (b * 8)) as u8;
		ram_write_raw(ctx, pa + (b as u64), byte as u64, 1);
	}
}

pub(crate) fn read_ram_cross_page(
	state: &mut HartState,
	ctx: &WalkCtx,
	va: u64,
	pa_first: u64,
	size: u8,
	pmp: &PmpCtx,
) -> (u64, bool) {
	let page_off = va & 0xfff;
	let bytes_first = (0x1000 - page_off) as u8;

	let mut result: u64 = 0;
	for b in 0..bytes_first {
		let byte = ram_read_raw(ctx, pa_first + (b as u64), 1);
		result |= byte << (b * 8);
	}
	let va2 = va.wrapping_add(bytes_first as u64);
	let tr2 = match translate_va(state, ctx, va2, rwx_read(), pmp) {
		Ok(t) => t,
		Err(TranslateFault::PageFault(cause)) => {
			deliver_trap(state, mcause_val(cause, false), va2);
			return (0, false);
		}
		Err(TranslateFault::AccessFault) => {
			deliver_trap(state, mcause_val(exc_code::LD_ACCESS_FAULT, false), va2);
			return (0, false);
		}
	};
	let second_sz = (size - bytes_first) as u32;
	if !pmp_ok(state, PmpAccess::read(tr2.pa, second_sz), pmp) {
		deliver_trap(state, mcause_val(exc_code::LD_ACCESS_FAULT, false), va);
		return (0, false);
	}

	for b in bytes_first..size {
		let byte =
			ram_read_raw(ctx, tr2.pa.wrapping_add((b - bytes_first) as u64), 1);
		result |= byte << (b * 8);
	}

	(result, true)
}

pub(crate) fn write_ram_cross_page(
	state: &mut HartState,
	ctx: &WalkCtx,
	va: u64,
	pa_first: u64,
	val: u64,
	size: u8,
	pmp: &PmpCtx,
) -> bool {
	let page_off = va & 0xfff;
	let bytes_first = (0x1000 - page_off) as u8;

	// 先翻译并检查第二页, 再写入第一页的字节: 第二页发生陷态时本次存储不得
	// 修改任何内存.
	let va2 = va.wrapping_add(bytes_first as u64);
	let tr2 = match translate_va(state, ctx, va2, rwx_write(), pmp) {
		Ok(t) => t,
		Err(TranslateFault::PageFault(cause)) => {
			deliver_trap(state, mcause_val(cause, false), va2);
			return false;
		}
		Err(TranslateFault::AccessFault) => {
			deliver_trap(state, mcause_val(exc_code::ST_ACCESS_FAULT, false), va2);
			return false;
		}
	};
	let second_sz = (size - bytes_first) as u32;
	if !pmp_ok(state, PmpAccess::write(tr2.pa, second_sz), pmp) {
		deliver_trap(state, mcause_val(exc_code::ST_ACCESS_FAULT, false), va);
		return false;
	}

	for b in 0..bytes_first {
		let byte = (val >> (b * 8)) as u8;
		ram_write_raw(ctx, pa_first + (b as u64), byte as u64, 1);
	}
	for b in bytes_first..size {
		let byte = (val >> (b * 8)) as u8;
		ram_write_raw(
			ctx,
			tr2.pa.wrapping_add((b - bytes_first) as u64),
			byte as u64,
			1,
		);
	}

	true
}

pub(crate) fn handle_load_concurrent(
	state: &mut HartState,
	f: &crate::instr::decode::DecodedFields,
	instr: u32,
	exec: &ExecCtx,
) -> u64 {
	let base = state.read_gpr(f.rs1);
	let va = base.wrapping_add(f.imm12_se);
	let (size, signed) = match f.func3 {
		0b000 => (1u8, true),
		0b001 => (2, true),
		0b010 => (4, true),
		0b011 => (8, false),
		0b100 => (1, false),
		0b101 => (2, false),
		0b110 => (4, false),
		_ => {
			deliver_illegal_instruction(state, instr as u64);
			return 0;
		}
	};

	let tr = match translate_va(state, exec.walk, va, rwx_read(), exec.pmp) {
		Ok(t) => t,
		Err(TranslateFault::PageFault(cause)) => {
			deliver_trap(state, mcause_val(cause, false), va);
			return 0;
		}
		Err(TranslateFault::AccessFault) => {
			deliver_trap(state, mcause_val(exc_code::LD_ACCESS_FAULT, false), va);
			return 0;
		}
	};

	if !pmp_ok(state, PmpAccess::read(tr.pa, size as u32), exec.pmp) {
		deliver_trap(state, mcause_val(exc_code::LD_ACCESS_FAULT, false), va);
		return 0;
	}

	match exec.bus.read(state, tr.pa, size) {
		BusRead::Value(data) => {
			state.write_gpr(f.rd, sign_extend(data, size, signed));
			return 4;
		}
		BusRead::Device => {
			exec.module.request_stop(StopInfo {
				reason: exit_reason::MMIO,
				hart_id: exec.hart_id,
				pc: state.pc,
				instr,
				..StopInfo::empty()
			});
			return EXIT_SENTINEL;
		}
		BusRead::Memory => {}
	}

	// PA 位于主存区间之外时 ram_offset 返回 None.
	if ram_offset(
		tr.pa,
		size as u32,
		exec.walk.ram_base,
		exec.walk.ram_size,
		exec.walk.shadow_base,
		exec.walk.shadow_size,
	)
	.is_none()
	{
		deliver_trap(state, mcause_val(exc_code::LD_ACCESS_FAULT, false), va);
		return 0;
	}

	// 例如，VA 0x1FF8 上的 8 字节访问按 8 字节对齐,
	// 却跨过 4 KiB 页边界. 两个虚拟页可能映射到不相邻的物理页, 故第二页单独翻译
	// 后再拼接字节.
	let val = if va_crosses_page(va, size) {
		let (v, ok) =
			read_ram_cross_page(state, exec.walk, va, tr.pa, size, exec.pmp);
		if !ok {
			return 0;
		}
		v
	} else {
		read_ram_page(exec.walk, va, tr.pa, size)
	};
	state.write_gpr(f.rd, sign_extend(val, size, signed));
	4
}

/// 按访问宽度对读出的值做符号扩展或零扩展.
#[inline]
fn sign_extend(data: u64, size: u8, signed: bool) -> u64 {
	if !signed {
		return data;
	}
	match size {
		1 => sext(data, 8),
		2 => sext(data, 16),
		4 => sext(data, 32),
		_ => data,
	}
}

pub(crate) fn handle_store_concurrent(
	state: &mut HartState,
	f: &crate::instr::decode::DecodedFields,
	instr: u32,
	exec: &ExecCtx,
) -> u64 {
	let base = state.read_gpr(f.rs1);
	let va = base.wrapping_add(f.imm_s);
	let size: u8 = match f.func3 {
		0b000 => 1,
		0b001 => 2,
		0b010 => 4,
		0b011 => 8,
		_ => {
			deliver_illegal_instruction(state, instr as u64);
			return 0;
		}
	};
	let tr = match translate_va(state, exec.walk, va, rwx_write(), exec.pmp) {
		Ok(t) => t,
		Err(TranslateFault::PageFault(cause)) => {
			deliver_trap(state, mcause_val(cause, false), va);
			return 0;
		}
		Err(TranslateFault::AccessFault) => {
			deliver_trap(state, mcause_val(exc_code::ST_ACCESS_FAULT, false), va);
			return 0;
		}
	};

	if !pmp_ok(state, PmpAccess::write(tr.pa, size as u32), exec.pmp) {
		deliver_trap(state, mcause_val(exc_code::ST_ACCESS_FAULT, false), va);
		return 0;
	}

	let val = state.read_gpr(f.rs2);

	match exec.bus.write(state, tr.pa, val, size) {
		BusWrite::Handled => return 4,
		BusWrite::Device => {
			exec.module.request_stop(StopInfo {
				reason: exit_reason::MMIO,
				hart_id: exec.hart_id,
				pc: state.pc,
				instr,
				..StopInfo::empty()
			});
			return EXIT_SENTINEL;
		}
		BusWrite::Memory => {}
	}

	// 越界判定
	if ram_offset(
		tr.pa,
		size as u32,
		exec.walk.ram_base,
		exec.walk.ram_size,
		exec.walk.shadow_base,
		exec.walk.shadow_size,
	)
	.is_none()
	{
		deliver_trap(state, mcause_val(exc_code::ST_ACCESS_FAULT, false), va);
		return 0;
	}

	// 跨页判定必须在地址对齐判定之前.
	if va_crosses_page(va, size) {
		if !write_ram_cross_page(state, exec.walk, va, tr.pa, val, size, exec.pmp) {
			return 0;
		}
	} else {
		write_ram_page(exec.walk, va, tr.pa, val, size);
	}
	4
}

pub(crate) fn ram_read_raw(ctx: &WalkCtx, pa: u64, size: u8) -> u64 {
	let off = match ram_offset(
		pa,
		size as u32,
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
	let ptr = ctx.ram as *mut u8;
	match size {
		1 => {
			// 原始字节读取之前加 Acquire 屏障: 与其余 hart 线程的 Release
			// 配对, 使该字节值对其他 hart 可见.
			atomic::fence(Ordering::Acquire);
			unsafe { *ptr.add(off) as u64 }
		}
		2 => {
			atomic::fence(Ordering::Acquire);
			let b0 = (unsafe { *ptr.add(off) }) as u64;
			let b1 = (unsafe { *ptr.add(off + 1) }) as u64;
			b0 | (b1 << 8)
		}
		4 if (pa & 3) == 0 => {
			let a = unsafe { &*(ptr.add(off) as *const AtomicU32) };
			a.load(Ordering::Acquire) as u64
		}
		4 => {
			atomic::fence(Ordering::Acquire);
			let b0 = (unsafe { *ptr.add(off) }) as u64;
			let b1 = (unsafe { *ptr.add(off + 1) }) as u64;
			let b2 = (unsafe { *ptr.add(off + 2) }) as u64;
			let b3 = (unsafe { *ptr.add(off + 3) }) as u64;
			b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
		}
		8 if (pa & 7) == 0 => {
			let a = unsafe { &*(ptr.add(off) as *const AtomicU64) };
			let val = a.load(Ordering::Acquire);
			val
		}
		8 => {
			atomic::fence(Ordering::Acquire);
			let b0 = (unsafe { *ptr.add(off) }) as u64;
			let b1 = (unsafe { *ptr.add(off + 1) }) as u64;
			let b2 = (unsafe { *ptr.add(off + 2) }) as u64;
			let b3 = (unsafe { *ptr.add(off + 3) }) as u64;
			let b4 = (unsafe { *ptr.add(off + 4) }) as u64;
			let b5 = (unsafe { *ptr.add(off + 5) }) as u64;
			let b6 = (unsafe { *ptr.add(off + 6) }) as u64;
			let b7 = (unsafe { *ptr.add(off + 7) }) as u64;
			let val = b0
				| (b1 << 8) | (b2 << 16)
				| (b3 << 24) | (b4 << 32)
				| (b5 << 40) | (b6 << 48)
				| (b7 << 56);
			val
		}
		_ => 0,
	}
}

pub(crate) fn ram_write_raw(ctx: &WalkCtx, pa: u64, val: u64, size: u8) {
	let off = match ram_offset(
		pa,
		size as u32,
		ctx.ram_base,
		ctx.ram_size,
		ctx.shadow_base,
		ctx.shadow_size,
	) {
		Some(o) => o as usize,
		None => {
			return;
		}
	};
	// RISC-V 规范 §8.2: 所有 LR 预留必须在写入对其他 hart 可见之前作废.
	// SeqCst 保证其余 hart 先看到预留被清除, 再看到新值, 从而消除 ABA:
	// 若 hart B 的预留看到旧值 V, 本次写入 U, 第三个 hart 又写回 V, 则 B 的 SC
	// 会成功, 而按规范应当失败.
	ctx.lr_clear_all();
	atomic::fence(Ordering::SeqCst);

	let ptr = ctx.ram as *mut u8;
	match size {
		1 => {
			unsafe {
				*ptr.add(off) = val as u8;
			}
			atomic::fence(Ordering::Release);
		}
		2 => {
			unsafe {
				*ptr.add(off) = val as u8;
				*ptr.add(off + 1) = (val >> 8) as u8;
			}
			atomic::fence(Ordering::Release);
		}
		4 if (pa & 3) == 0 => {
			let a = unsafe { &*(ptr.add(off) as *const AtomicU32) };
			a.store(val as u32, Ordering::Release);
		}
		4 => {
			unsafe {
				*ptr.add(off) = val as u8;
				*ptr.add(off + 1) = (val >> 8) as u8;
				*ptr.add(off + 2) = (val >> 16) as u8;
				*ptr.add(off + 3) = (val >> 24) as u8;
			}
			atomic::fence(Ordering::Release);
		}
		8 if (pa & 7) == 0 => {
			let a = unsafe { &*(ptr.add(off) as *const AtomicU64) };
			a.store(val, Ordering::Release);
		}
		8 => {
			unsafe {
				*ptr.add(off) = val as u8;
				*ptr.add(off + 1) = (val >> 8) as u8;
				*ptr.add(off + 2) = (val >> 16) as u8;
				*ptr.add(off + 3) = (val >> 24) as u8;
				*ptr.add(off + 4) = (val >> 32) as u8;
				*ptr.add(off + 5) = (val >> 40) as u8;
				*ptr.add(off + 6) = (val >> 48) as u8;
				*ptr.add(off + 7) = (val >> 56) as u8;
			}
			atomic::fence(Ordering::Release);
		}
		_ => {}
	}
}

/// 处理并发执行引擎中的 CSR 指令, 即 func3 不等于 0b000 的系统指令.
///
/// ``csr::handle_csr`` 需要一个 ``InstrToBeExec`` 记录退出信息, 此处传入零值临时
/// 结构; 该结构的内容在本路径中不使用, 返回值 EXIT_SENTINEL 由调用方按退出处理.
fn handle_csr_concurrent(
	state: &mut HartState,
	f: &crate::instr::decode::DecodedFields,
	instr: u32,
	exec: &ExecCtx,
) -> u64 {
	let mut dummy = unsafe { std::mem::zeroed() };
	let mut csr_ctx = crate::instr::csr::CsrContext::new(
		state,
		exec.hart_id as u32,
		exec.pmp,
		exec.bus.irq(),
	);
	return crate::instr::csr::handle_csr(
		&mut csr_ctx,
		f.rd,
		f.rs1,
		f.func12,
		f.func3,
		instr,
		&mut dummy,
	);
}

/// 刷新本 hart 的 TLB 并广播刷新计数.
///
/// `mdid` 为 `None` 时刷新全部条目; 为 `Some(mdid)` 时只刷新该域的条目.
/// 其余 hart 在下一条指令前比较刷新计数, 不相等即把自身条目标为陈旧.
fn flush_tlb_and_broadcast(
	state: &mut HartState,
	exec: &ExecCtx,
	mdid: Option<u64>,
) {
	match mdid {
		Some(mdid) => {
			tlb_flush_mdid(&mut state.tlb.itlb, mdid);
			tlb_flush_mdid(&mut state.tlb.dtlb, mdid);
		}
		None => {
			tlb_flush_all(&mut state.tlb.itlb);
			tlb_flush_all(&mut state.tlb.dtlb);
		}
	}
	let new_cnt = exec
		.module
		.tlb_flush_cnt
		.fetch_add(1, Ordering::Release)
		.wrapping_add(1);
	exec.module.tlb_flush_cnt_per_hart[exec.hart_id as usize]
		.store(new_cnt, Ordering::Relaxed);
}

/// EBREAK: 处理半主机序列; 其余 ebreak 投递断点异常.
fn priv_ebreak_concurrent(state: &mut HartState, exec: &ExecCtx) -> u64 {
	if CFG_HAS_SEMIHOSTING {
		if state.gprs[10] == crate::instr::handlers::SH_SYS_EXIT
			&& crate::instr::handlers::semihosting_match(exec.walk, state.pc)
		{
			exec.module.request_stop(StopInfo {
				reason: exit_reason::EBREAK,
				hart_id: exec.hart_id,
				pc: state.pc,
				..StopInfo::empty()
			});
			return 0;
		}
		if let Some(advance) =
			crate::instr::handlers::try_semihosting(state, exec.walk, state.pc)
		{
			return advance;
		}
	}
	let ebreak_pc = state.pc;
	deliver_trap(state, mcause_val(exc_code::BREAKPOINT, false), ebreak_pc);
	0
}

pub(crate) fn handle_system_concurrent(
	state: &mut HartState,
	f: &crate::instr::decode::DecodedFields,
	instr: u32,
	exec: &ExecCtx,
) -> u64 {
	if state.is_virtual() || state.exec.mode == riscv_mode::H {
		// 虚拟模式或 H 模式下的系统指令统一交回 Python 侧执行.
		return EXIT_SENTINEL;
	}
	if state.exec.isa_exts.has(crate::instr::isa_ext::IsaExt::H)
		&& (f.func3 == 0b100
			|| (f.func3 == 0b000 && (f.func7 == 0x11 || f.func7 == 0x31))
			|| (f.func3 != 0 && ((f.func12 >> 8) & 0x3) == 2))
	{
		// HLV/HSV、HFENCE 与 HS/VS 级 CSR 由 Python 侧处理.
		return EXIT_SENTINEL;
	}
	if f.func3 != 0b000 {
		return handle_csr_concurrent(state, f, instr, exec);
	}

	// func3 等于 0b000: 特权指令
	match f.func12 {
		0 => {
			return priv_ecall_concurrent(state, instr, exec.bus);
		}
		1 => {
			return priv_ebreak_concurrent(state, exec);
		}
		0x302 => {
			return priv_mret_concurrent(state, instr);
		}
		0x102 => {
			return priv_sret_concurrent(state, instr, exec.walk);
		}
		0x105 => {
			return priv_wfi_concurrent(state, instr, exec.bus.irq());
		}
		f_val if (f_val >> 5) == 0x09 => {
			// SFENCE.VMA: S 模式在 mstatus.TVM=1 时触发 IllInstr
			if state.exec.mode == riscv_mode::S && ((state.mstatus >> 20) & 1) != 0 {
				deliver_illegal_instruction(state, instr as u64);
				return 0;
			}
			flush_tlb_and_broadcast(state, exec, None);
			return 4;
		}
		0x5a0 => {
			// MFENCE.DID: 刷新当前域在本 hart 上的条目.
			let mdid = state.exec.mdid;
			flush_tlb_and_broadcast(state, exec, Some(mdid));
			return 4;
		}
		_ => {
			deliver_illegal_instruction(state, instr as u64);
			return 0;
		}
	}
}

pub(crate) fn exec_compressed_concurrent(
	state: &mut HartState,
	instr_word: u32,
	pc_before: u64,
	exec: &ExecCtx,
	breakpoints: &[u64],
) -> bool {
	let half = (instr_word & 0xffff) as u16;
	let mut instr_group: InstrToBeExec = unsafe { std::mem::zeroed() };
	let advance = handle_compressed(state, half, instr_word, &mut instr_group, exec);

	if advance == EXIT_SENTINEL {
		let reason = if instr_group.exit_reason != exit_reason::NORMAL {
			instr_group.exit_reason
		} else {
			exit_reason::ECALL
		};
		exec.module.request_stop(StopInfo {
			reason,
			hart_id: exec.hart_id,
			pc: pc_before,
			instr: instr_word,
			..StopInfo::empty()
		});
		return false;
	}

	advance_pc(state, advance, pc_before);

	post_instr_checks(state, exec.hart_id, exec.module, breakpoints)
}

pub(crate) fn post_instr_checks(
	state: &mut HartState,
	hart_id: u8,
	module: &ModuleState,
	breakpoints: &[u64],
) -> bool {
	state.total_instrs = state.total_instrs.wrapping_add(1);

	if check_bp_hit(state.pc, breakpoints, None) {
		module.request_stop(StopInfo {
			reason: exit_reason::BREAKPOINT,
			hart_id,
			pc: state.pc,
			..StopInfo::empty()
		});
		return false;
	}

	true
}

/// 顺序执行的指令在此推进 PC, 条件为 ``advance != 0`` 且 PC 未变.
///
/// ``advance == 0`` 表示指令已改写 PC, 如跳转、陷阱、ecall 与 WFI, 此处不得再推进.
#[inline]
pub(crate) fn advance_pc(state: &mut HartState, advance: u64, pc_before: u64) {
	if advance != 0 && state.pc == pc_before {
		state.pc = state.pc.wrapping_add(advance);
	}
}
