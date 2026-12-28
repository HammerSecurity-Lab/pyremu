//! ``fpu`` 的单元测试.

use crate::instr::fpu::*;

// 单精度: 1.0 = 0x3F800000, 2.0 = 0x40000000, 3.0 = 0x40400000
const F1_0: u32 = 0x3f80_0000;
const F2_0: u32 = 0x4000_0000;
const F3_0: u32 = 0x4040_0000;
// 双精度: 1.0 = 0x3FF0..., 2.0 = 0x4000...
const D1_0: u64 = 0x3ff0_0000_0000_0000;
const D2_0: u64 = 0x4000_0000_0000_0000;
const D3_0: u64 = 0x4008_0000_0000_0000;

#[test]
fn fadd_s_1_plus_2_eq_3() {
	// funct7=0x00 (ADD.S), rm=0(RNE)
	let out = fp_exec_op(0x00, 0, 0, box_s(F1_0), box_s(F2_0), 0);
	assert_eq!(out.trap, 0);
	assert_eq!(out.to_gpr, 0);
	assert_eq!(out.value, box_s(F3_0));
}

#[test]
fn fadd_d_1_plus_2_eq_3() {
	let out = fp_exec_op(0x01, 0, 0, D1_0, D2_0, 0);
	assert_eq!(out.trap, 0);
	assert_eq!(out.value, D3_0);
}

#[test]
fn fmul_s_2_times_3_eq_6() {
	let f6_0: u32 = 0x40c0_0000;
	let out = fp_exec_op(0x08, 0, 0, box_s(F2_0), box_s(F3_0), 0);
	assert_eq!(out.value, box_s(f6_0));
}

#[test]
fn fsub_d_3_minus_1_eq_2() {
	let out = fp_exec_op(0x05, 0, 0, D3_0, D1_0, 0);
	assert_eq!(out.value, D2_0);
}

#[test]
fn fdiv_s_6_div_2_eq_3() {
	let f6_0: u32 = 0x40c0_0000;
	let out = fp_exec_op(0x0c, 0, 0, box_s(f6_0), box_s(F2_0), 0);
	assert_eq!(out.value, box_s(F3_0));
}

#[test]
fn fsqrt_s_4_eq_2() {
	let f4_0: u32 = 0x4080_0000;
	// funct7=0x2C (SQRT.S), rs2=0
	let out = fp_exec_op(0x2c, 0, 0, box_s(f4_0), 0, 0);
	assert_eq!(out.value, box_s(F2_0));
}

#[test]
fn feq_s_equal_returns_1() {
	// funct7=0x50 (CMP.S), funct3=2 (EQ)
	let out = fp_exec_op(0x50, 2, 0, box_s(F1_0), box_s(F1_0), 0);
	assert_eq!(out.to_gpr, 1);
	assert_eq!(out.value, 1);
}

#[test]
fn flt_s_1_lt_2_returns_1() {
	let out = fp_exec_op(0x50, 1, 0, box_s(F1_0), box_s(F2_0), 0);
	assert_eq!(out.to_gpr, 1);
	assert_eq!(out.value, 1);
}

#[test]
fn fcvt_w_s_2_5_rtz_eq_2() {
	let f2_5: u32 = 0x4020_0000; // 2.5
							  // funct7=0x60 (F2I.S), rs2=0 (W), rm=1 (RTZ)
	let out = fp_exec_op(0x60, 1, 0, box_s(f2_5), 0, 0);
	assert_eq!(out.to_gpr, 1);
	assert_eq!(out.value, 2);
}

#[test]
fn fcvt_s_w_3_eq_3_0() {
	// funct7=0x68 (I2F.S), rs2=0 (W), rm=0
	let out = fp_exec_op(0x68, 0, 0, 3, 0, 0);
	assert_eq!(out.to_gpr, 0);
	assert_eq!(out.value, box_s(F3_0));
}

#[test]
fn fclass_s_neg_inf() {
	let neg_inf: u32 = 0xff80_0000;
	// funct7=0x70 (FMV.X/CLASS.S), funct3=1 (FCLASS)
	let out = fp_exec_op(0x70, 1, 0, box_s(neg_inf), 0, 0);
	assert_eq!(out.to_gpr, 1);
	assert_eq!(out.value, 1 << 0); // -inf
}

#[test]
fn fsgnj_s_copies_sign() {
	let neg1: u32 = 0xbf80_0000; // -1.0
							  // 取 1.0 的数值与-1.0 的符号, 故结果为 -1.0
	let out = fp_exec_op(0x10, 0, 0, box_s(F1_0), box_s(neg1), 0);
	assert_eq!(out.value, box_s(neg1));
}

#[test]
fn fmin_s_picks_smaller() {
	let out = fp_exec_op(0x14, 0, 0, box_s(F1_0), box_s(F2_0), 0);
	assert_eq!(out.value, box_s(F1_0));
}

#[test]
fn fmax_s_picks_larger() {
	let out = fp_exec_op(0x14, 1, 0, box_s(F1_0), box_s(F2_0), 0);
	assert_eq!(out.value, box_s(F2_0));
}

#[test]
fn fmadd_s_2x3_plus_1_eq_7() {
	let f7_0: u32 = 0x40e0_0000;
	// FMADD opcode 0x43, fmt=0, rm=0
	let out = fp_exec_fma(0x43, 0, 0, box_s(F2_0), box_s(F3_0), box_s(F1_0), 0);
	assert_eq!(out.trap, 0);
	assert_eq!(out.value, box_s(f7_0));
}

#[test]
fn fmsub_s_2x3_minus_1_eq_5() {
	let f5_0: u32 = 0x40a0_0000;
	let out = fp_exec_fma(0x47, 0, 0, box_s(F2_0), box_s(F3_0), box_s(F1_0), 0);
	assert_eq!(out.value, box_s(f5_0));
}

#[test]
fn fmv_x_w_bit_copy() {
	// funct7=0x70, funct3=0 (FMV.X.W)
	let out = fp_exec_op(0x70, 0, 0, box_s(F1_0), 0, 0);
	assert_eq!(out.to_gpr, 1);
	assert_eq!(out.value, F1_0 as u64); // 正数不受符号扩展影响
}

#[test]
fn fmv_x_w_preserves_unboxed_low_bits() {
	// 双精度位模式的低 32 位不是合法 NaN-box, 仍按原样复制
	let out = fp_exec_op(0x70, 0, 0, 0x7FFF_FFFF_1111_1111, 0, 0);
	assert_eq!(out.value, 0x1111_1111);
}

#[test]
fn illegal_rm_traps() {
	// rm=5 为保留值, 此处应判为非法
	let out = fp_exec_op(0x00, 5, 0, box_s(F1_0), box_s(F2_0), 0);
	assert_eq!(out.trap, 1);
}

#[test]
fn dyn_rm_uses_frm() {
	// rm=7 (DYN), frm=1 (RTZ): FCVT.W.S 按舍入到零把 2.9 转为 32 位整数 2。
	let f2_9: u32 = 0x4039_9999; // ~2.9
	let out = fp_exec_op(0x60, 7, 0, box_s(f2_9), 0, 1);
	assert_eq!(out.value, 2);
}
