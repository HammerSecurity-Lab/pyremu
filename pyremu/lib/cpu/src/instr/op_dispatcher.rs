//! 纯计算的指令处理函数。
//!
//! 每个处理函数接收 ``&mut HartState`` 与 ``&DecodedFields``, 执行指令后返回
//! PC 的推进量, 取值为 0 或 4。遇到非法编码时调用 ``deliver_illegal_instruction``
//! 并返回 0, 此时 PC 已被设置为 mtvec 的取值。

use crate::instr::alu::{exec_alu_op, exec_op32, exec_op_imm, exec_op_imm32};
use crate::instr::decode::DecodedFields;
use crate::instr::fpu::{fp_exec_fma, fp_exec_op};
use crate::state::HartState;
use crate::trap::deliver_illegal_instruction;

/// mstatus.FS 字段的掩码, 取自 bits[14:13], 表示浮点单元状态。
const MSTATUS_FS: u64 = 0b11 << 13;
/// mstatus 的 SD 位, 取自 bit 63, 任一扩展状态为 Dirty 时置位。
const MSTATUS_SD: u64 = 1 << 63;

/// 检查 ALU 结果的陷阱标记; 置位时投递 IllInstr 并返回 true。
#[inline]
fn check_alu_trap(state: &mut HartState, trap: u8, tval: u64) -> bool {
	if trap == 0 {
		return false;
	}
	deliver_illegal_instruction(state, tval);
	return true;
}

//  R 型 ALU 指令: ADD、SUB、SLL、SLT、
//  SLTU、XOR、SRL、SRA、OR、AND、MUL、
//  MULH、MULHSU、MULHU、DIV、DIVU、REM、REMU

pub fn handle_alu(state: &mut HartState, f: &DecodedFields, instr: u32) -> u64 {
	let v1 = state.read_gpr(f.rs1);
	let v2 = state.read_gpr(f.rs2);
	let r = exec_alu_op(f.func3, f.func7, v1, v2);
	if check_alu_trap(state, r.trap, instr as u64) {
		return 0;
	}
	state.write_gpr(f.rd, r.value);
	4
}

//  I 型 ALU 指令: ADDI、SLLI、SLTI、SLTIU、XORI、SRLI、SRAI、ORI、ANDI

pub fn handle_op_imm(state: &mut HartState, f: &DecodedFields, instr: u32) -> u64 {
	let v1 = state.read_gpr(f.rs1);
	let r = exec_op_imm(f.func3, f.func7, v1, f.imm12_se);
	if check_alu_trap(state, r.trap, instr as u64) {
		return 0;
	}
	state.write_gpr(f.rd, r.value);
	4
}

//  RV64 的 32 位字 ALU 指令: ADDW、SUBW、SLLW、SRLW、SRAW、MULW、DIVW、DIVUW、REMW、REMUW

pub fn handle_op32(state: &mut HartState, f: &DecodedFields, instr: u32) -> u64 {
	let v1 = state.read_gpr(f.rs1);
	let v2 = state.read_gpr(f.rs2);
	let r = exec_op32(f.func3, f.func7, v1, v2);
	if check_alu_trap(state, r.trap, instr as u64) {
		return 0;
	}
	state.write_gpr(f.rd, r.value);
	4
}

//  RV64 的 32 位立即数 ALU 指令: ADDIW、SLLIW、SRLIW、SRAIW

pub fn handle_op_imm32(state: &mut HartState, f: &DecodedFields, instr: u32) -> u64 {
	let v1 = state.read_gpr(f.rs1);
	let r = exec_op_imm32(f.func3, f.func7, v1, f.imm12_se);
	if check_alu_trap(state, r.trap, instr as u64) {
		return 0;
	}
	state.write_gpr(f.rd, r.value);
	4
}

//  F/D 浮点指令

/// 读取 FPR 的原始位值; 其中 f0 区别于恒为 0 的 x0，是正常的浮点寄存器。
#[inline]
fn read_fpr(state: &HartState, r: u8) -> u64 {
	state.fp.fprs[r as usize]
}

/// 写入 FPR 的原始位值。
#[inline]
fn write_fpr(state: &mut HartState, r: u8, v: u64) {
	state.fp.fprs[r as usize] = v;
}

/// 通过 mstatus.FS 是否为 Off 来判定浮点单元是否被禁用。
#[inline]
fn fp_disabled(state: &HartState) -> bool {
	(state.mstatus & MSTATUS_FS) == 0
}

/// 执行浮点指令后将 FS 置为 Dirty, 即 0b11, 并设置 SD。
#[inline]
fn set_fs_dirty(state: &mut HartState) {
	state.mstatus |= MSTATUS_FS | MSTATUS_SD;
}

/// 当前的动态舍入模式, 取自 fcsr.frm。
#[inline]
fn cur_frm(state: &HartState) -> u8 {
	((state.fp.fcsr >> 5) & 0x7) as u8
}

/// OP-FP, opcode 为 0x53: 算术、转换、比较、符号、分类与移动指令。
pub fn handle_fp_op(state: &mut HartState, f: &DecodedFields, instr: u32) -> u64 {
	if fp_disabled(state) {
		deliver_illegal_instruction(state, instr as u64);
		return 0;
	}
	let op5 = f.func7 >> 2;
	// 0x1A 的整数转浮点与 0x1E 的 FMV.*.X, 其 rs1 源为通用寄存器; 其余指令的 rs1 源为 FPR。
	let rs1_bits = if matches!(op5, 0x1a | 0x1e) {
		state.read_gpr(f.rs1)
	} else {
		read_fpr(state, f.rs1)
	};
	let rs2_bits = read_fpr(state, f.rs2);
	let out =
		fp_exec_op(f.func7, f.func3, f.rs2, rs1_bits, rs2_bits, cur_frm(state));
	if out.trap != 0 {
		deliver_illegal_instruction(state, instr as u64);
		return 0;
	}
	if out.to_gpr != 0 {
		state.write_gpr(f.rd, out.value);
	} else {
		write_fpr(state, f.rd, out.value);
	}
	state.fp.fcsr |= u32::from(out.fflags);
	set_fs_dirty(state);
	4
}

/// FMA, opcode 为 0x43、0x47、0x4B 与 0x4F: 合并乘加的四种变体。
pub fn handle_fp_fma(state: &mut HartState, f: &DecodedFields, instr: u32) -> u64 {
	if fp_disabled(state) {
		deliver_illegal_instruction(state, instr as u64);
		return 0;
	}
	let rs1 = read_fpr(state, f.rs1);
	let rs2 = read_fpr(state, f.rs2);
	let rs3 = read_fpr(state, f.rs3);
	let out = fp_exec_fma(f.opcode, f.func3, f.fmt, rs1, rs2, rs3, cur_frm(state));
	if out.trap != 0 {
		deliver_illegal_instruction(state, instr as u64);
		return 0;
	}
	write_fpr(state, f.rd, out.value);
	state.fp.fcsr |= u32::from(out.fflags);
	set_fs_dirty(state);
	4
}

//  LUI: rd = imm20 << 12, 结果按 32 位符号扩展

pub fn handle_lui(state: &mut HartState, f: &DecodedFields) -> u64 {
	// imm20_raw 是 bits[31:12] 零扩展为 u64 的值。
	// 左移 12 位后按 bit 31 符号扩展。
	let imm = (f.imm20_raw << 12) as i32 as i64 as u64;
	state.write_gpr(f.rd, imm);
	4
}

//  AUIPC: rd = pc + (imm20 << 12), 结果按 32 位符号扩展

pub fn handle_auipc(state: &mut HartState, f: &DecodedFields) -> u64 {
	let imm = (f.imm20_raw << 12) as i32 as i64 as u64;
	state.write_gpr(f.rd, state.pc.wrapping_add(imm));
	4
}

//  JAL: rd = pc + 4, 随后 pc = pc + imm_j

pub fn handle_jal(state: &mut HartState, f: &DecodedFields) -> u64 {
	let next_pc = state.pc.wrapping_add(4);
	state.write_gpr(f.rd, next_pc);
	state.pc = state.pc.wrapping_add(f.imm_j);
	0
}

//  JALR: rd = pc + 4, 随后 pc = (rs1 + imm) & ~1

pub fn handle_jalr(state: &mut HartState, f: &DecodedFields) -> u64 {
	let next_pc = state.pc.wrapping_add(4);
	let target = state.read_gpr(f.rs1).wrapping_add(f.imm12_se) & !1u64;
	state.write_gpr(f.rd, next_pc);
	state.pc = target;
	0
}

//  分支指令: BEQ、BNE、BLT、BGE、BLTU、BGEU

pub fn handle_br(state: &mut HartState, f: &DecodedFields, instr: u32) -> u64 {
	let v1 = state.read_gpr(f.rs1);
	let v2 = state.read_gpr(f.rs2);

	let taken = match f.func3 {
		0b000 => v1 == v2,                   // BEQ
		0b001 => v1 != v2,                   // BNE
		0b100 => (v1 as i64) < (v2 as i64),  // BLT
		0b101 => (v1 as i64) >= (v2 as i64), // BGE
		0b110 => v1 < v2,                    // BLTU
		0b111 => v1 >= v2,                   // BGEU
		_ => {
			deliver_illegal_instruction(state, instr as u64);
			return 0;
		}
	};

	if taken {
		state.pc = state.pc.wrapping_add(f.imm_b);
		0
	} else {
		4
	}
}

//  FENCE 与 FENCE.I: 指令执行顺序与访存屏障
//
// 并发模型中每个 hart 对应一个线程, FENCE 必须发出真实的 CPU 内存屏障。
// OpenSBI 在 hart 之间以无锁方式对 FIFO 入队与出队时依赖 ``fence ow,ow`` 与
// ``fence ir,ir``。缺少真实屏障时编译器与 CPU 可能重排跨屏障的存储与读取, 造成
// FIFO 内容损坏与 TLB shootdown 死锁, 发送方在 opensbi 中的 tlb_update 中反复重试。

pub fn handle_fence(_state: &mut HartState, f: &DecodedFields, instr: u32) -> u64 {
	// func3 == 0b000: FENCE, 由下方分支发出数据内存屏障。
	// func3 == 0b001: FENCE.I, 不执行任何操作; 模拟器没有独立的指令缓存,
	//   取指与数据读取访问同一份 RAM, 无需刷新。
	if f.func3 > 1 {
		deliver_illegal_instruction(_state, instr as u64);
		return 0;
	}
	if f.func3 == 0 {
		// FENCE: 数据内存屏障。fence(AcqRel) 禁止屏障之前的访存与之后的访存相互重排。
		std::sync::atomic::fence(std::sync::atomic::Ordering::AcqRel);
	}
	4
}

//  测试
