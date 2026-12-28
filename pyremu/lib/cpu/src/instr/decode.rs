//! 单次 FFI 调用完成对 RISC-V 指令字段的解码。
//!
//! 每条 32 位指令与每条 16 位压缩指令都只经一次 FFI 调用完成解码。

use crate::utils::arith::{sext12, sext13, sext21};

//  32 位指令解码

/// 一次提取全部标准 RISC-V 指令字段。
///
/// 字段顺序与 ctypes 的 `_fields_` 列表一致, 按对齐宽度从大到小排列,
/// 使结构体布局在 FFI 边界两侧逐字节一致。
#[repr(C)]
pub struct DecodedFields {
	// ---- 8 字节对齐 ----
	pub imm12_se: u64,
	pub imm_s: u64,
	pub imm_b: u64,
	pub imm_j: u64,
	pub imm20_raw: u64,

	// ---- 2 字节对齐 ----
	pub func12: u16,

	// ---- 1 字节对齐 ----
	pub opcode: u8,
	pub rd: u8,
	pub func3: u8,
	pub rs1: u8,
	pub rs2: u8,
	pub func7: u8,
	pub is_compressed: u8,
	// ---- F 与 D 扩展的浮点字段: FMA 的 rs3 与 fmt ----
	/// rs3 寄存器号, 取自 FMA 指令的 bits[31:27]。
	pub rs3: u8,
	/// 浮点格式, 取自 bits[26:25]: 取值 0、1、2、3 依次对应 S、D、H、Q。
	pub fmt: u8,
}

/// 从 32 位指令中提取全部标准 RISC-V 字段。每条指令经 ctypes 调用一次。
#[no_mangle]
pub extern "C" fn decode_fields(instr: u32) -> DecodedFields {
	let instr = instr as u64;

	DecodedFields {
		// 立即数, 8 字节对齐
		imm12_se: sext12((instr >> 20) & 0xfff),
		imm_s: sext12((((instr >> 25) & 0x7f) << 5) | ((instr >> 7) & 0x1f)),
		imm_b: sext13(
			(((instr >> 31) & 1) << 12) | // imm[12]
				(((instr >> 25) & 0x3f) << 5) | // imm[10:5]
				(((instr >> 8) & 0xf) << 1) | // imm[4:1]
				(((instr >> 7) & 1) << 11), // imm[11]
		),
		imm_j: sext21(
			(((instr >> 31) & 1) << 20) | // imm[20]
				(((instr >> 21) & 0x3ff) << 1) | // imm[10:1]
				(((instr >> 20) & 1) << 11) | // imm[11]
				(((instr >> 12) & 0xff) << 12), // imm[19:12]
		),
		imm20_raw: (instr >> 12) & 0xf_ffff,

		// func12, 2 字节对齐
		func12: ((instr >> 20) & 0xfff) as u16,

		// 标量字段, 1 字节对齐
		opcode: (instr & 0x7f) as u8,
		rd: ((instr >> 7) & 0x1f) as u8,
		func3: ((instr >> 12) & 0x7) as u8,
		rs1: ((instr >> 15) & 0x1f) as u8,
		rs2: ((instr >> 20) & 0x1f) as u8,
		func7: ((instr >> 25) & 0x7f) as u8,
		is_compressed: u8::from((instr & 0x3) != 3),
		// F/D: rs3 取自 bits[31:27], fmt 取自 bits[26:25]
		rs3: ((instr >> 27) & 0x1f) as u8,
		fmt: ((instr >> 25) & 0x3) as u8,
	}
}

//  16 位压缩指令解码

/// 一次提取全部压缩指令的寄存器字段与立即数字段。
///
/// Python 侧处理函数按 `quadrant` 与 `funct3` 的取值选取所需字段。
#[repr(C)]
pub struct CompressedFields {
	// ---- 8 字节对齐 ----
	/// `imm` 字段, 有效含义由 `quadrant` 与 `funct3` 的取值决定。
	///
	/// | quadrant |   funct3   | 含义 |
	/// |----------|------------|------|
	/// |    0     |    000     | C.ADDI4SPN 的 nzuimm |
	/// |    0     |   {10}01   | C.FLD 与 C.FSD 的 uimm |
	/// |    0     |   {10}10   | C.LW 与 C.SW 的 uimm |
	/// |    0     |   {10}11   | C.LD 与 C.SD 的 uimm |
	/// |    1     | 000 ~ 010  | C.ADDI、C.ADDIW 与 C.LI 的 6 位有符号立即数 |
	/// |    1     | 011, rd!=2 | C.LUI 的 6 位 nzimm, 由调用方左移 12 位 |
	/// |    1     | 011, rd==2 | C.ADDI16SP 的 10 位 nzimm |
	/// |    1     |    101     | C.J 的 11 位偏移量 |
	/// |    1     |   11{10}   | C.BEQZ 与 C.BNEZ 的 8 位偏移量 |
	/// |    2     |    000     | C.SLLI 的 shamt[5:0] |
	/// |    2     |   0{10}1   | C.FLDSP 与 C.LDSP 的 uimm |
	/// |    2     |    010     | C.LWSP 的 uimm |
	pub imm: u64,

	/// `imm2` 字段, 仅用于 `quadrant` 取值为 2 的存储指令。
	///
	/// | quadrant | funct3 | 含义 |
	/// |----------|--------|------|
	/// | 2        | 1{10}1 | C.FSDSP 与 C.SDSP 的 uimm |
	/// | 2        | 110    | C.SWSP 的 uimm |
	pub imm2: u64,

	// ---- 1 字节对齐 ----
	/// quadrant, 取自 bits[1:0]: 取值 0、1、2 依次对应 C0、C1、C2。
	pub quadrant: u8,
	/// funct3, 取自 bits[15:13]。
	pub funct3: u8,
	/// 目标寄存器, bits[11:7] 的 5 位原始值, 用于 C1 与 C2。
	pub rd: u8,
	/// 源寄存器 1, bits[11:7] 的 5 位原始值, 与 rd 取值相同, 用于 C1 与 C2。
	pub rs1: u8,
	/// 源寄存器 2, bits[6:2] 的 5 位原始值, 用于 C1 与 C2。
	pub rs2: u8,
	/// rd' 经 creg 映射后的值, 即 x8 + bits[4:2]; C0 中作为 rd 与 rs2, C1-ALU 中作为 rs2。
	pub rdp: u8,
	/// rs1' 经 creg 映射后的值, 即 x8 + bits[9:7]; C0 中作为 rs1, C1-ALU 中作为 rd。
	pub rs1p: u8,
	/// C1-ALU 的子功能, 取自 bits[11:10]: 00 为 SRLI, 01 为 SRAI, 10 为 ANDI, 11 为寄存器运算。
	pub sf: u8,
	/// bit[12], 用于 C1-ALU 的分发以及 C.JR 与 C.JALR。
	pub bit12: u8,
	/// bits[6:5], 用于 C1-ALU 的运算选择以及 C.SWSP 与 C.SDSP。
	pub bit65: u8,
}

/// RISC-V 压缩指令的 ``creg`` 映射: 3 位编码加 8 得到实际寄存器号。
/// 映射结果对应 s0、s1 与 a0 至 a5 这 8 个寄存器。
#[inline(always)]
fn creg(raw: u8) -> u8 {
	8 + (raw & 0x7)
}

/// 解码 bits[1:0] 为 0 的压缩指令的立即数。
///
/// 该组的立即数全部为无符号的 uimm 或 nzuimm, 不做符号扩展。
#[inline]
fn imm_c0(h: u64, funct3: u8) -> u64 {
	match funct3 {
		0 => {
			// C.ADDI4SPN: nzuimm[5:4|9:6|2|3]
			(((h >> 6) & 0x1) << 2)
				| (((h >> 5) & 0x1) << 3)
				| (((h >> 11) & 0x1) << 4)
				| (((h >> 12) & 0x1) << 5)
				| (((h >> 7) & 0xf) << 6)
		}
		2 | 6 => {
			// C.LW 与 C.SW: uimm[5:3|2|6]
			(((h >> 6) & 0x1) << 2)
				| (((h >> 10) & 0x7) << 3)
				| (((h >> 5) & 0x1) << 6)
		}
		1 | 3 | 5 | 7 => {
			// C.FLD、C.LD、C.FSD 与 C.SD: uimm[5:3|6|7]
			(((h >> 5) & 0x3) << 6) | (((h >> 10) & 0x7) << 3)
		}
		_ => 0u64,
	}
}

/// 解码 bits[1:0] 为 1 的压缩指令的立即数。
#[inline]
fn imm_c1(h: u64, funct3: u8, bit12: u8, bits_6_2: u64, bits_11_7: u64) -> u64 {
	match funct3 {
		0..=2 => {
			// C.ADDI、C.ADDIW 与 C.LI
			// 6 位有符号立即数, 由 bit12 与 bits[6:2] 拼接
			let raw = ((bit12 as u64) << 5) | bits_6_2;
			(raw & 0x1f).wrapping_sub(raw & 0x20) & 0xffff_ffff_ffff_ffff
		}
		3 => {
			if bits_11_7 == 2 {
				// C.ADDI16SP: nzimm[9|4|6|8:7|5], 按 10 位符号扩展
				let nz = (((h >> 6) & 0x1) << 4)
					| (((h >> 2) & 0x1) << 5)
					| (((h >> 5) & 0x1) << 6)
					| (((h >> 3) & 0x3) << 7)
					| (((h >> 12) & 0x1) << 9);
				(nz & 0x1ff).wrapping_sub(nz & 0x200) & 0xffff_ffff_ffff_ffff
			} else {
				// C.LUI: 6 位 nzimm, 由 bit12 与 bits[6:2] 拼接
				let nz = ((bit12 as u64) << 5) | bits_6_2;
				(nz & 0x1f).wrapping_sub(nz & 0x20) & 0xffff_ffff_ffff_ffff
			}
		}
		5 => {
			// C.J: offset[11|4|9:8|10|6|7|3:1|5], 按 11 位符号扩展
			let off = (((h >> 12) & 0x1) << 11)
				| (((h >> 8) & 0x1) << 10)
				| (((h >> 9) & 0x3) << 8)
				| (((h >> 6) & 0x1) << 7)
				| (((h >> 7) & 0x1) << 6)
				| (((h >> 2) & 0x1) << 5)
				| (((h >> 11) & 0x1) << 4)
				| (((h >> 3) & 0x7) << 1);
			(off & 0x7ff).wrapping_sub(off & 0x800) & 0xffff_ffff_ffff_ffff
		}
		6 | 7 => {
			// C.BEQZ 与 C.BNEZ: offset[8|4:3|7:6|2:1|5], 按 9 位符号扩展
			let off = (((h >> 12) & 0x1) << 8)
				| (((h >> 10) & 0x3) << 3)
				| (((h >> 5) & 0x3) << 6)
				| (((h >> 2) & 0x1) << 5)
				| (((h >> 3) & 0x3) << 1);
			(off & 0xff).wrapping_sub(off & 0x100) & 0xffff_ffff_ffff_ffff
		}
		_ => 0u64,
	}
}

/// 解码 bits[1:0] 为 2 的压缩指令的立即数。
/// 返回 ``(imm, imm2)``, 其中 imm2 只用于该组中的存储指令。
#[inline]
fn imm_c2(h: u64, funct3: u8, bit12: u8, bits_6_2: u64) -> (u64, u64) {
	let imm = match funct3 {
		0 => {
			// C.SLLI: shamt[5:0], 由 bit12 与 bits[6:2] 拼接
			((bit12 as u64) << 5) | bits_6_2
		}
		1 | 3 => {
			// C.FLDSP 与 C.LDSP: uimm[5|4:3|8:6]
			(((h >> 2) & 0x7) << 6)
				| (((h >> 12) & 0x1) << 5)
				| (((h >> 5) & 0x3) << 3)
		}
		2 => {
			// C.LWSP: uimm[7:6|5|4:2]
			(((h >> 2) & 0x3) << 6)
				| (((h >> 12) & 0x1) << 5)
				| (((h >> 4) & 0x7) << 2)
		}
		_ => 0,
	};
	let imm2 = match funct3 {
		6 => {
			// C.SWSP: uimm[5:2|7:6]
			(((h >> 9) & 0xf) << 2) | (((h >> 7) & 0x3) << 6)
		}
		5 | 7 => {
			// C.FSDSP 与 C.SDSP: uimm[5:3|8:6]
			(((h >> 7) & 0x7) << 6) | (((h >> 10) & 0x7) << 3)
		}
		_ => 0,
	};
	(imm, imm2)
}

/// 解码压缩指令的立即数。
///
/// 返回 ``(imm, imm2)``, 其中 ``imm2`` 只用于 ``quadrant`` 取值为 2 的存储指令。
#[inline]
fn decode_comp_imm(
	h: u64,
	quadrant: u8,
	funct3: u8,
	bit12: u8,
	bits_6_2: u64,
	bits_11_7: u64,
) -> (u64, u64) {
	match quadrant {
		0 => (imm_c0(h, funct3), 0u64),

		1 => (imm_c1(h, funct3, bit12, bits_6_2, bits_11_7), 0u64),

		2 => imm_c2(h, funct3, bit12, bits_6_2),

		_ => (0, 0),
	}
}

/// 提取 16 位压缩指令的全部字段。
#[no_mangle]
pub extern "C" fn decode_compressed(half: u16) -> CompressedFields {
	let h = half as u64;
	let quadrant = (h & 0x3) as u8;
	let funct3 = ((h >> 13) & 0x7) as u8;

	let bit12 = ((h >> 12) & 0x1) as u8;
	let bits_6_2 = (h >> 2) & 0x1f;
	let bits_11_7 = (h >> 7) & 0x1f;

	// C0 的 rd 与 rs2, C1-ALU 的 rs2
	let rdp = creg(((h >> 2) & 0x7) as u8);
	// C0 的 rs1, C1-ALU 的 rd
	let rs1p = creg(((h >> 7) & 0x7) as u8);
	let (rd, rs1, rs2) = if quadrant == 0 {
		(rdp, rs1p, rdp)
	} else {
		(bits_11_7 as u8, bits_11_7 as u8, bits_6_2 as u8)
	};

	let sf = ((h >> 10) & 0x3) as u8;
	let bit65 = ((h >> 5) & 0x3) as u8;

	let (imm, imm2) =
		decode_comp_imm(h, quadrant, funct3, bit12, bits_6_2, bits_11_7);

	CompressedFields {
		imm,
		imm2,
		quadrant,
		funct3,
		rd,
		rs1,
		rs2,
		rdp,
		rs1p,
		sf,
		bit12,
		bit65,
	}
}

/// 解码 32 位指令并写入调用方提供的结构体.
///
/// # Safety
///
/// `out` 必须为空或指向可写的 `DecodedFields`.
#[no_mangle]
pub unsafe extern "C" fn decode_fields_into(instr: u32, out: *mut DecodedFields) {
	if out.is_null() {
		return;
	}
	unsafe {
		out.write(decode_fields(instr));
	}
}

/// 解码 16 位压缩指令并写入调用方提供的结构体.
///
/// # Safety
///
/// `out` 必须为空或指向可写的 `CompressedFields`.
#[no_mangle]
pub unsafe extern "C" fn decode_compressed_into(
	half: u16,
	out: *mut CompressedFields,
) {
	if out.is_null() {
		return;
	}
	unsafe {
		out.write(decode_compressed(half));
	}
}

//  单元测试
