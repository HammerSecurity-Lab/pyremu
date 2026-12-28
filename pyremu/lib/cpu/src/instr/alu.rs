//! RISC-V ALU 纯计算操作.
//!
//! 所有函数返回 `Alu64` 结构体:
//!     .value: 存放运算结果
//!     .trap: 记录陷态标志, 0 表示编码合法, 1 表示编码非法并提示产生非法指令陷态.

/// 带陷态标志的 ALU 结果. `trap` 为 1 表示编码非法并提示产生非法指令陷态
#[repr(C)]
pub struct Alu64 {
	pub value: u64,
	pub trap: u8,
}

impl Alu64 {
	#[inline(always)]
	fn ok(value: u64) -> Self {
		Alu64 { value, trap: 0 }
	}
	#[inline(always)]
	fn ill() -> Self {
		Alu64 { value: 0, trap: 1 }
	}
}

/// RISC-V R 型 ALU: funct3 选择运算, funct7 选择变体.
///
/// | funct3 | 0    | 1      | 0x05 | 0x10   | 0x14 | 0x20 | 0x24 | 0x30 | 0x34 |
/// |--------|------|--------|------|--------|------|------|------|------|------|
/// | 000    | ADD  | MUL    |      |        |      | SUB  |      |      |      |
/// | 001    | SLL  | MULH   |      |        | BSET |      | BCLR | ROL  | BINV |
/// | 010    | SLT  | MULHSU |      | SH1ADD |      |      |      |      |      |
/// | 011    | SLTU | MULHU  |      |        |      |      |      |      |      |
/// | 100    | XOR  | DIV    | MIN  | SH2ADD |      | XNOR |      |      |      |
/// | 101    | SRL  | DIVU   | MINU |        |      | SRA  | BEXT | ROR  |      |
/// | 110    | OR   | REM    | MAX  | SH3ADD |      | ORN  |      |      |      |
/// | 111    | AND  | REMU   | MAXU |        |      | ANDN |      |      |      |
#[no_mangle]
pub extern "C" fn exec_alu_op(funct3: u8, funct7: u8, v1: u64, v2: u64) -> Alu64 {
	let shamt = (v2 & 0x3F) as u32;

	match funct3 {
		0b000 => match funct7 {
			0 => Alu64::ok(v1.wrapping_add(v2)),
			1 => Alu64::ok(v1.wrapping_mul(v2)),
			0x20 => Alu64::ok(v1.wrapping_sub(v2)),
			_ => Alu64::ill(),
		},
		0b001 => match funct7 {
			0 => Alu64::ok(v1 << shamt),
			1 => {
				let s1 = v1 as i64 as i128;
				let s2 = v2 as i64 as i128;
				Alu64::ok(((s1 * s2) >> 64) as u64)
			}
			0x14 => Alu64::ok(v1 | (1u64 << shamt)),
			0x24 => Alu64::ok(v1 & !(1u64 << shamt)),
			0x30 => Alu64::ok(v1.rotate_left(shamt)),
			0x34 => Alu64::ok(v1 ^ (1u64 << shamt)),
			_ => Alu64::ill(),
		},
		0b010 => match funct7 {
			0 => Alu64::ok(if (v1 as i64) < (v2 as i64) { 1 } else { 0 }),
			1 => {
				let s1 = v1 as i64 as i128;
				let u2 = v2 as i128;
				Alu64::ok(((s1 * u2) >> 64) as u64)
			}
			0x10 => Alu64::ok((v1 << 1).wrapping_add(v2)),
			_ => Alu64::ill(),
		},
		0b011 => match funct7 {
			0 => Alu64::ok(if v1 < v2 { 1 } else { 0 }),
			1 => {
				let u1 = v1 as u128;
				let u2 = v2 as u128;
				Alu64::ok(((u1 * u2) >> 64) as u64)
			}
			_ => Alu64::ill(),
		},
		0b100 => match funct7 {
			0 => Alu64::ok(v1 ^ v2),
			1 => {
				let s1 = v1 as i64;
				let s2 = v2 as i64;
				let val = if s2 == 0 {
					u64::MAX
				} else if s1 == i64::MIN && s2 == -1 {
					i64::MIN as u64
				} else {
					(s1 / s2) as u64
				};
				Alu64::ok(val)
			}
			0x05 => Alu64::ok(if (v1 as i64) < (v2 as i64) { v1 } else { v2 }),
			0x10 => Alu64::ok((v1 << 2).wrapping_add(v2)),
			0x20 => Alu64::ok(!(v1 ^ v2)),
			_ => Alu64::ill(),
		},
		0b101 => match funct7 {
			0 => Alu64::ok(v1 >> shamt),
			1 => Alu64::ok(if v2 == 0 { u64::MAX } else { v1 / v2 }),
			0x05 => Alu64::ok(if v1 < v2 { v1 } else { v2 }),
			0x20 => Alu64::ok(((v1 as i64) >> shamt) as u64),
			0x24 => Alu64::ok((v1 >> shamt) & 1),
			0x30 => Alu64::ok(v1.rotate_right(shamt)),
			_ => Alu64::ill(),
		},
		0b110 => match funct7 {
			0 => Alu64::ok(v1 | v2),
			1 => {
				let s1 = v1 as i64;
				let s2 = v2 as i64;
				let val = if s2 == 0 {
					v1
				} else if s1 == i64::MIN && s2 == -1 {
					0
				} else {
					(s1 % s2) as u64
				};
				Alu64::ok(val)
			}
			0x05 => Alu64::ok(if (v1 as i64) > (v2 as i64) { v1 } else { v2 }),
			0x10 => Alu64::ok((v1 << 3).wrapping_add(v2)),
			0x20 => Alu64::ok(v1 | !v2),
			_ => Alu64::ill(),
		},
		0b111 => match funct7 {
			0 => Alu64::ok(v1 & v2),
			1 => Alu64::ok(if v2 == 0 { v1 } else { v1 % v2 }),
			0x05 => Alu64::ok(if v1 > v2 { v1 } else { v2 }),
			0x20 => Alu64::ok(v1 & !v2),
			_ => Alu64::ill(),
		},
		_ => Alu64::ill(),
	}
}

/// RISC-V I 型立即数 ALU: funct3 选择运算.
///
/// `imm` 为已经符号扩展的 12 位立即数.
/// `funct7` 的高 6 位即 funct6 字段, 对应 bits[31:26], 用于区分 SRLI 与 SRAI,
/// 以及 Zbb 与 Zbs 中由该字段选择的各子指令.
#[no_mangle]
pub extern "C" fn exec_op_imm(funct3: u8, funct7: u8, v1: u64, imm: u64) -> Alu64 {
	let shamt = (imm & 0x3F) as u32;
	let funct6 = funct7 >> 1;

	match funct3 {
		0b000 => Alu64::ok(v1.wrapping_add(imm)),
		0b001 => match funct6 {
			0 => Alu64::ok(v1 << shamt),
			0x0A => Alu64::ok(v1 | (1u64 << shamt)),
			0x12 => Alu64::ok(v1 & !(1u64 << shamt)),
			0x18 => zbb_unary_imm(v1, shamt),
			0x1A => Alu64::ok(v1 ^ (1u64 << shamt)),
			_ => Alu64::ill(),
		},
		0b010 => Alu64::ok(if (v1 as i64) < (imm as i64) { 1 } else { 0 }),
		0b011 => Alu64::ok(if v1 < imm { 1 } else { 0 }),
		0b100 => Alu64::ok(v1 ^ imm),
		0b101 => match funct6 {
			0 => Alu64::ok(v1 >> shamt),
			0x0A if imm == 0x287 => Alu64::ok(orc_b(v1)),
			0x10 => Alu64::ok(((v1 as i64) >> shamt) as u64),
			0x12 => Alu64::ok((v1 >> shamt) & 1),
			0x18 => Alu64::ok(v1.rotate_right(shamt)),
			0x1A if imm == 0x6B8 => Alu64::ok(v1.swap_bytes()),
			_ => Alu64::ill(),
		},
		0b110 => Alu64::ok(v1 | imm),
		0b111 => Alu64::ok(v1 & imm),
		_ => Alu64::ill(),
	}
}

/// Zbb 中由立即数低 5 位选择的一元运算: clz、ctz、cpop、sext.b、sext.h.
///
/// 其余取值不是有效编码, 返回非法编码的结果.
fn zbb_unary_imm(v: u64, shamt: u32) -> Alu64 {
	match shamt {
		0 => Alu64::ok(v.leading_zeros() as u64),
		1 => Alu64::ok(v.trailing_zeros() as u64),
		2 => Alu64::ok(v.count_ones() as u64),
		4 => Alu64::ok(((v as i8) as i64) as u64),
		5 => Alu64::ok(((v as i16) as i64) as u64),
		_ => Alu64::ill(),
	}
}

/// orc.b: 每个字节只要有一位为 1, 该字节的 8 位全部置为 1, 否则全部置为 0.
fn orc_b(v: u64) -> u64 {
	let mut out = 0u64;
	for i in 0..8u32 {
		if (v >> (i * 8)) & 0xFF != 0 {
			out |= 0xFFu64 << (i * 8);
		}
	}
	out
}

/// RISC-V RV64 32 位字 ALU: 只对低 32 位运算, 结果符号扩展到 64 位.
/// Zba 的 uw 形式例外, 结果取值 64 位, 不作符号扩展.
///
/// | funct3 | 0     | 1      | 0x04   | 0x10      | 0x20  | 0x30 |
/// |--------|-------|--------|--------|-----------|-------|------|
/// | 000    | ADDW  | MULW   | ADD.UW |           | SUBW  |      |
/// | 001    | SLLW  |        |        |           |       | ROLW |
/// | 010    |       |        |        | SH1ADD.UW |       |      |
/// | 100    |       | DIVW   |        | SH2ADD.UW |       |      |
/// | 101    | SRLW  | DIVUW  |        |           | SRAW  | RORW |
/// | 110    |       | REMW   |        | SH3ADD.UW |       |      |
/// | 111    |       | REMUW  |        |           |       |      |
#[no_mangle]
pub extern "C" fn exec_op32(funct3: u8, funct7: u8, v1: u64, v2: u64) -> Alu64 {
	let uw1 = v1 & 0xFFFF_FFFF;

	// Zba 的 uw 形式: 只有 rs1 取低 32 位, rs2 取完整的 64 位参与加法
	match (funct3, funct7) {
		(0b000, 0x04) => return Alu64::ok(uw1.wrapping_add(v2)),
		(0b010, 0x10) => return Alu64::ok((uw1 << 1).wrapping_add(v2)),
		(0b100, 0x10) => return Alu64::ok((uw1 << 2).wrapping_add(v2)),
		(0b110, 0x10) => return Alu64::ok((uw1 << 3).wrapping_add(v2)),
		_ => {}
	}

	// packw: 低 16 位取自 rs1, 高 16 位取自 rs2; rs2 为 x0 即 zext.h
	if (funct3, funct7) == (0b100, 0x04) {
		let packed = ((v1 & 0xFFFF) | ((v2 & 0xFFFF) << 16)) as u32;
		return Alu64::ok((packed as i32 as i64) as u64);
	}

	let w1 = (v1 & 0xFFFF_FFFF) as i32;
	let w2 = (v2 & 0xFFFF_FFFF) as i32;

	let result_i32: i32 = match funct3 {
		0b000 => match funct7 {
			0 => w1.wrapping_add(w2),
			1 => w1.wrapping_mul(w2),
			0x20 => w1.wrapping_sub(w2),
			_ => return Alu64::ill(),
		},
		0b001 => match funct7 {
			0 => w1 << (w2 & 0x1F),
			0x30 => w1.rotate_left((w2 as u32) & 0x1F),
			_ => return Alu64::ill(),
		},
		0b010 | 0b011 => return Alu64::ill(),
		0b100 => {
			if funct7 != 1 {
				return Alu64::ill();
			}
			if w2 == 0 {
				-1i32
			} else if w1 == i32::MIN && w2 == -1 {
				i32::MIN
			} else {
				w1 / w2
			}
		}
		0b101 => match funct7 {
			0 => ((w1 as u32) >> (w2 as u32 & 0x1F)) as i32,
			1 => {
				let u1 = w1 as u32;
				let u2 = w2 as u32;
				if u2 == 0 {
					u32::MAX as i32
				} else {
					(u1 / u2) as i32
				}
			}
			0x20 => w1 >> (w2 & 0x1F),
			0x30 => w1.rotate_right((w2 as u32) & 0x1F),
			_ => return Alu64::ill(),
		},
		0b110 => {
			if funct7 != 1 {
				return Alu64::ill();
			}
			if w2 == 0 {
				w1
			} else if w1 == i32::MIN && w2 == -1 {
				0
			} else {
				w1 % w2
			}
		}
		0b111 => {
			if funct7 != 1 {
				return Alu64::ill();
			}
			let u1 = w1 as u32;
			let u2 = w2 as u32;
			if u2 == 0 {
				u1 as i32
			} else {
				(u1 % u2) as i32
			}
		}
		_ => return Alu64::ill(),
	};

	Alu64::ok((result_i32 as i64) as u64)
}

/// RISC-V RV64 32 位字立即数 ALU: 对低 32 位运算, 结果符号扩展到 64 位.
/// slli.uw 例外, 结果为 64 位, 不作符号扩展.
///
/// | funct3 | 0     | 0x04 / 0x05 | 0x20  | 0x30                |
/// |--------|-------|-------------|-------|---------------------|
/// | 000    | ADDIW |             |       |                     |
/// | 001    | SLLIW | SLLI.UW     |       | CLZW / CTZW / CPOPW |
/// | 101    | SRLIW |             | SRAIW | RORIW               |
#[no_mangle]
pub extern "C" fn exec_op_imm32(funct3: u8, funct7: u8, v1: u64, imm: u64) -> Alu64 {
	let w1 = (v1 & 0xFFFF_FFFF) as i32;
	let shamt = imm as u32 & 0x1F;

	// slli.uw 的移位量为 6 位, 第 6 位落在 funct7 的最低位, 故 funct7 取 0x04 或 0x05
	if funct3 == 0b001 && (funct7 >> 1) == 0x02 {
		return Alu64::ok((v1 & 0xFFFF_FFFF) << (imm as u32 & 0x3F));
	}

	let result_i32: i32 = match funct3 {
		0b000 => w1.wrapping_add(imm as i32),
		0b001 => match funct7 {
			0 => w1 << shamt,
			0x30 => match shamt {
				0 => w1.leading_zeros() as i32,
				1 => w1.trailing_zeros() as i32,
				2 => w1.count_ones() as i32,
				_ => return Alu64::ill(),
			},
			_ => return Alu64::ill(),
		},
		0b101 => match funct7 {
			0 => ((w1 as u32) >> shamt) as i32,
			0x20 => w1 >> shamt,
			0x30 => w1.rotate_right(shamt),
			_ => return Alu64::ill(),
		},
		_ => return Alu64::ill(),
	};

	Alu64::ok((result_i32 as i64) as u64)
}
