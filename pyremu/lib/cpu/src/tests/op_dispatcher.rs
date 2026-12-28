//! ``op_dispatcher`` 的单元测试.

use crate::instr::decode::decode_fields;
use crate::instr::op_dispatcher::*;
use crate::state::HartState;

fn new_state() -> HartState {
	let mut s: HartState = unsafe { std::mem::zeroed() };
	s.exec.mode = crate::consts::riscv_mode::M;
	s.mtvec = 0;
	s.pc = 0x8000_0000;
	s
}

// -- LUI --

#[test]
fn lui_small() {
	let mut s = new_state();
	// lui x5, 0x42
	let instr: u32 = (0x42u32 << 12) | (5u32 << 7) | 0x37;
	let f = decode_fields(instr);
	let adv = handle_lui(&mut s, &f);
	assert_eq!(adv, 4);
	assert_eq!(s.gprs[5], 0x0004_2000);
	assert_eq!(s.gprs[0], 0); // x0 未被写入
}

#[test]
fn lui_negative() {
	let mut s = new_state();
	// lui x10, 0xFFFFF, 结果应为 0xFFFF_FFFF_FFFF_F000
	let instr: u32 = (0xfffffu32 << 12) | (10u32 << 7) | 0x37;
	let f = decode_fields(instr);
	let adv = handle_lui(&mut s, &f);
	assert_eq!(adv, 4);
	assert_eq!(s.gprs[10], 0xffff_ffff_ffff_f000);
}

#[test]
fn lui_x0_discards() {
	let mut s = new_state();
	let instr: u32 = (0x123u32 << 12) | (0u32 << 7) | 0x37; // rd=x0
	let f = decode_fields(instr);
	let adv = handle_lui(&mut s, &f);
	assert_eq!(adv, 4);
	assert_eq!(s.gprs[0], 0);
}

// -- AUIPC --

#[test]
fn auipc_pc_relative() {
	let mut s = new_state();
	s.pc = 0x8000_1000;
	let instr: u32 = (0x10u32 << 12) | (5u32 << 7) | 0x17; // auipc x5, 0x10
	let f = decode_fields(instr);
	let adv = handle_auipc(&mut s, &f);
	assert_eq!(adv, 4);
	assert_eq!(s.gprs[5], 0x8000_1000 + 0x0001_0000);
}

// -- JAL --

#[test]
fn jal_forward() {
	let mut s = new_state();
	s.pc = 0x8000_0000;
	// jal x1, +8
	// imm_j 的位布局交给 decode_fields 计算
	let instr: u32 = 0x0080_00ef; // jal ra, +8
	let f = decode_fields(instr);
	let adv = handle_jal(&mut s, &f);
	assert_eq!(adv, 0);
	assert_eq!(s.gprs[1], 0x8000_0004);
	assert_eq!(s.pc, 0x8000_0008);
}

#[test]
fn jal_backward() {
	let mut s = new_state();
	s.pc = 0x8000_0100;
	// jal x0, -4; x0 不写入, PC 回到低地址
	let instr: u32 = 0xffdf_f06f; // jal x0, -4, imm_j 为 -4 按 21 位有符号数编码
	let f = decode_fields(instr);
	let adv = handle_jal(&mut s, &f);
	assert_eq!(adv, 0);
	assert_eq!(s.gprs[0], 0); // x0 恒为 0
	assert_eq!(s.pc, (0x8000_0100u64).wrapping_add(0xffff_ffff_ffff_fffc));
}

// -- JALR --

#[test]
fn jalr_basic() {
	let mut s = new_state();
	s.pc = 0x8000_0000;
	s.gprs[10] = 0x8000_1000;
	// jalr x1, x10, 0
	let instr: u32 = (10u32 << 15) | (1u32 << 7) | 0x67; // func3=000
	let f = decode_fields(instr);
	let adv = handle_jalr(&mut s, &f);
	assert_eq!(adv, 0);
	assert_eq!(s.gprs[1], 0x8000_0004);
	assert_eq!(s.pc, 0x8000_1000);
}

#[test]
fn jalr_lsb_clear() {
	let mut s = new_state();
	s.pc = 0x8000_0000;
	s.gprs[10] = 0x8000_1003; // 奇数地址
	let instr: u32 = (10u32 << 15) | 0x67;
	let f = decode_fields(instr);
	let _adv = handle_jalr(&mut s, &f);
	assert_eq!(s.pc, 0x8000_1002); // 最低位被清零
}

// -- 分支指令 --

#[test]
fn beq_taken() {
	let mut s = new_state();
	s.gprs[1] = 42;
	s.gprs[2] = 42;
	// beq x1, x2, +16
	let _instr: u32 = (0u32 << 31)
		| (2u32 << 20)
		| (1u32 << 15)
		| (0u32 << 12)
		| (0b000_1000u32 << 7)
		| 0x63; // imm_b=16, bits[8:7]=01
		  // 同时改用预先算好的编码
	let _pre: u32 = ((1u32 << 12) << 19) | // bit12=1, 偏移量的 bit 12 置位
		(1u32 << 8) | // 偏移量的 bit 4
		(0u32 << 7) | // 偏移量的 bit 11
		(2u32 << 20) | // rs2 = x2
		(1u32 << 15) | // rs1 = x1
		(0u32 << 12) | // func3 = 000
		0x63; // opcode = BR
	let instr: u32 = 0x0020_8863; // beq x1, x2, +16
	let f = decode_fields(instr);
	let adv = handle_br(&mut s, &f, instr);
	assert_eq!(adv, 0, "branch should be taken");
	assert_eq!(s.pc, (0x8000_0000u64).wrapping_add(f.imm_b));
}

#[test]
fn beq_not_taken() {
	let mut s = new_state();
	s.gprs[1] = 42;
	s.gprs[2] = 99;
	let instr: u32 = 0x0020_8863; // beq x1, x2, +16
	let f = decode_fields(instr);
	let adv = handle_br(&mut s, &f, instr);
	assert_eq!(adv, 4, "branch should NOT be taken");
	assert_eq!(s.pc, 0x8000_0000); // pc 未改变
}

#[test]
fn blt_signed() {
	let mut s = new_state();
	// -1 < 1 成立
	s.gprs[1] = 0xffff_ffff_ffff_ffffu64; // -1
	s.gprs[2] = 1;
	// blt 的 func3 为 0b100, 下面的编码按位构造
	let instr: u32 = ((1u32 << 12) << 19) | // bit12=1
		(1u32 << 8) |
		(2u32 << 20) |
		(1u32 << 15) |
		(4u32 << 12) | // func3 = 0b100 = BLT
		0x63;
	let f = decode_fields(instr);
	let adv = handle_br(&mut s, &f, instr);
	assert_eq!(adv, 0, "blt -1 < 1 should be taken");
}

#[test]
fn bgeu_unsigned() {
	let mut s = new_state();
	// 无符号比较 5 >= 3
	s.gprs[1] = 5;
	s.gprs[2] = 3;
	let instr: u32 = ((1u32 << 12) << 19) |
		(1u32 << 8) |
		(2u32 << 20) |
		(1u32 << 15) |
		(7u32 << 12) | // func3 = 0b111 = BGEU
		0x63;
	let f = decode_fields(instr);
	let adv = handle_br(&mut s, &f, instr);
	assert_eq!(adv, 0, "bgeu 5 >= 3 should be taken");
}

// -- ALU: 在 Rust 侧直接调用处理函数的集成测试 --

#[test]
fn addi_via_handler() {
	let mut s = new_state();
	s.gprs[10] = 100;
	// addi x5, x10, 42
	let instr: u32 =
		((42u32 & 0xfff) << 20) | (10u32 << 15) | (0u32 << 12) | (5u32 << 7) | 0x13;
	let f = decode_fields(instr);
	let adv = handle_op_imm(&mut s, &f, instr);
	assert_eq!(adv, 4);
	assert_eq!(s.gprs[5], 142);
}

#[test]
fn sub_via_handler() {
	let mut s = new_state();
	s.gprs[10] = 100;
	s.gprs[11] = 30;
	// sub x5, x10, x11
	let instr: u32 = (0x20u32 << 25)
		| (11u32 << 20)
		| (10u32 << 15)
		| (0u32 << 12)
		| (5u32 << 7)
		| 0x33;
	let f = decode_fields(instr);
	let adv = handle_alu(&mut s, &f, instr);
	assert_eq!(adv, 4);
	assert_eq!(s.gprs[5], 70);
}

#[test]
#[allow(dead_code)]
fn x0_source_is_zero() {
	let mut s = new_state();
	// addi x5, x0, 42; x0 恒为 0
	let instr: u32 =
		((42u32 & 0xfff) << 20) | (0u32 << 15) | (0u32 << 12) | (5u32 << 7) | 0x13;
	let f = decode_fields(instr);
	let _adv = handle_op_imm(&mut s, &f, instr);
	assert_eq!(s.gprs[5], 42);
}

#[test]
fn illegal_alu_encoding_traps() {
	let mut s = new_state();
	s.gprs[10] = 1;
	s.gprs[11] = 2;
	// func3=001, func7=0b001_0011, 对 SLL 与 MULH 都是非法组合
	let instr: u32 = (0x13u32 << 25)
		| (11u32 << 20)
		| (10u32 << 15)
		| (1u32 << 12)
		| (5u32 << 7)
		| 0x33;
	let f = decode_fields(instr);
	let adv = handle_alu(&mut s, &f, instr);
	assert_eq!(adv, 0, "trap -> advance should be 0");
	assert_eq!(
		s.mcause,
		crate::trap::mcause_val(crate::trap::exc_code::ILL_INSTR, false)
	);
}

//  rd == rs1 的回归测试

/// rd 与 rs1 相同时, ADDI 必须以旧值作为操作数, 然后写入结果。
#[test]
fn addi_rd_equals_rs1_uses_old_value() {
	let mut s = new_state();
	s.gprs[5] = 10;
	// addi x5, x5, 42, 结果 x5 = 10 + 42 = 52
	let instr: u32 =
		(42u32 << 20) | (5u32 << 15) | (0u32 << 12) | (5u32 << 7) | 0x13;
	let f = decode_fields(instr);
	let adv = handle_op_imm(&mut s, &f, instr);
	assert_eq!(adv, 4);
	assert_eq!(
		s.gprs[5], 52,
		"ADDI rd==rs1: must use old value 10, got {}",
		s.gprs[5]
	);
}

/// rd 与 rs1 相同时的 SLLI。
#[test]
fn slli_rd_equals_rs1_uses_old_value() {
	let mut s = new_state();
	s.gprs[10] = 3;
	// slli x10, x10, 4, 结果 x10 = 3 << 4 = 48
	let instr: u32 = (0u32 << 25)
		| (4u32 << 20)
		| (10u32 << 15)
		| (1u32 << 12)
		| (10u32 << 7)
		| 0x13;
	let f = decode_fields(instr);
	let adv = handle_op_imm(&mut s, &f, instr);
	assert_eq!(adv, 4);
	assert_eq!(
		s.gprs[10], 48,
		"SLLI rd==rs1: 3 << 4 = 48, got {}",
		s.gprs[10]
	);
}

/// rd 与 rs1 相同而 rs2 不同的 ADD。
#[test]
fn add_rd_equals_rs1_uses_old_value() {
	let mut s = new_state();
	s.gprs[5] = 20;
	s.gprs[6] = 7;
	// add x5, x5, x6, 结果 x5 = 20 + 7 = 27
	let instr: u32 = (0u32 << 25)
		| (6u32 << 20)
		| (5u32 << 15)
		| (0u32 << 12)
		| (5u32 << 7)
		| 0x33;
	let f = decode_fields(instr);
	let adv = handle_alu(&mut s, &f, instr);
	assert_eq!(adv, 4);
	assert_eq!(s.gprs[5], 27, "ADD rd==rs1: 20 + 7 = 27, got {}", s.gprs[5]);
}

/// rd 与 rs1 相同时, JALR 必须先保存返回地址再跳转。
#[test]
fn jalr_rd_equals_rs1_preserves_link_and_jumps() {
	let mut s = new_state();
	s.pc = 0x8000_1000;
	s.gprs[1] = 0x8000_2000; // ra 设为目标地址
						  // jalr ra, ra, 0, rd=1, rs1=1
	let instr: u32 = (0u32 << 20) | (1u32 << 15) | (0u32 << 12) | (1u32 << 7) | 0x67;
	let f = decode_fields(instr);
	let adv = handle_jalr(&mut s, &f);
	assert_eq!(adv, 0, "JALR returns 0 (PC modified directly)");
	// PC 跳到 ra 的旧值, 最低位被清零
	assert_eq!(s.pc, 0x8000_2000, "JALR must jump to old ra");
	// ra 写入返回地址, 即旧 PC + 4
	assert_eq!(
		s.gprs[1], 0x8000_1004,
		"JALR rd==rs1: ra must hold return address, got {:#x}",
		s.gprs[1]
	);
}

// -- ld-linux 循环退出回归测试, 崩溃点在偏移 0x3ae8 --

/// 地址 0x3ab6 处的 bltz: s2=-1 时必须跳转以跳过循环。
/// 若不跳转, 循环体将以 s2=-1 执行, 访问的地址为
///   base + (-1)*0xa0 = base - 0xa0
/// 该地址位于 .dynamic 段内, 读取到的 d_tag 为 7。
#[test]
fn ldlinux_bltz_skip_loop_on_counter_zero() {
	let mut s = new_state();
	s.pc = 0x3ab6;
	s.gprs[18] = u64::MAX; // s2 = -1 = 0xFFFF_FFFF_FFFF_FFFF
						// bltz s2, 0x3b0a
	let instr: u32 = 0x04094a63;
	let f = decode_fields(instr);
	let adv = handle_br(&mut s, &f, instr);
	assert_eq!(adv, 0, "bltz with s2=-1 must take branch (skip loop)");
	assert_eq!(
		s.pc,
		(0x3ab6u64).wrapping_add(84),
		"bltz target must be 0x3b0a"
	);
}

/// 地址 0x3b06 处的 bne: s2=s4=-1 时不得跳转, 从而退出循环。
/// 若跳转, 循环将继续越过数组边界。
#[test]
fn ldlinux_bne_exit_on_s2_eq_s4() {
	let mut s = new_state();
	s.pc = 0x3b06;
	s.gprs[18] = u64::MAX; // s2 = -1
	s.gprs[20] = u64::MAX; // s4 = -1
						// bne s2, s4, 0x3ad0
	let instr: u32 = 0xfd4915e3;
	let f = decode_fields(instr);
	let adv = handle_br(&mut s, &f, instr);
	assert_eq!(adv, 4, "bne with s2=s4=-1 must NOT take branch (exit loop)");
}
