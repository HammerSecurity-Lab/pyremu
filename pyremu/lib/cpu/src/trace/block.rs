//! 基本块结束判定: 按指令编码识别控制转移与陷入类指令.

/// 32 位指令是否终结当前基本块.
#[inline]
pub fn is_block_end_32(instr: u32) -> bool {
	let opcode = instr & 0x7f;
	match opcode {
		// branch, jalr, jal
		0b11000_11 | 0b11001_11 | 0b11011_11 => true,
		// 特权指令中的 ecall、ebreak、sret 与 mret.
		0b11100_11 if (instr >> 12) & 0x7 == 0 => {
			matches!(instr >> 20, 0x000 | 0x001 | 0x102 | 0x302)
		}
		_ => false,
	}
}

/// 16 位压缩指令是否终结当前基本块.
#[inline]
pub fn is_block_end_16(half: u16) -> bool {
	let instr = half as u32;
	let quadrant = instr & 0x3;
	let funct3 = (instr >> 13) & 0x7;
	match quadrant {
		// C.J, C.BEQZ 与 C.BNEZ.
		1 => matches!(funct3, 0b101 | 0b110 | 0b111),
		// C.JR、C.JALR 与 C.EBREAK; C.MV 与 C.ADD 的 rs2 非零.
		2 if funct3 == 0b100 => ((instr >> 2) & 0x1f) == 0,
		_ => false,
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn recognized_control_flow_32() {
		// jal x0, 0; jalr x0, 0(x0); beq x0, x0, 0
		assert!(is_block_end_32(0x0000_006f));
		assert!(is_block_end_32(0x0000_8067));
		assert!(is_block_end_32(0x0000_0063));
		// addi x0, x0, 0 不是终结指令
		assert!(!is_block_end_32(0x0000_0013));
		// ecall 与 mret
		assert!(is_block_end_32(0x0000_0073));
		assert!(is_block_end_32(0x3020_0073));
		// csrrw 不是基本块终结
		assert!(!is_block_end_32(0x3000_1073));
	}

	#[test]
	fn recognized_control_flow_16() {
		// C.J 编码在象限 1, funct3=101
		assert!(is_block_end_16(0xa001));
		// C.BEQZ 与 C.BNEZ
		assert!(is_block_end_16(0xc001));
		assert!(is_block_end_16(0xe001));
		// C.NOP
		assert!(!is_block_end_16(0x0001));
		// C.MV x1, x2: 象限 2, funct3=100, rs2 非零
		assert!(!is_block_end_16(0x800e));
		// C.JR x1: 象限 2, funct3=100, rs2=0
		assert!(is_block_end_16(0x8082));
	}
}
