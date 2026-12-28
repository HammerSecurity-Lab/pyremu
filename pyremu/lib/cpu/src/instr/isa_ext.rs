//! 指令扩展标识与每 hart 的扩展能力位图.

/// 本 hart 声明的扩展标识.
///
/// 取值同时是扩展在登记表中的下标. 新增扩展只追加到表尾, 已发布的取值不再复用;
/// 删除扩展时保留其位置与位号.
pub enum IsaExt {
	I = 0,
	M = 1,
	A = 2,
	F = 3,
	D = 4,
	C = 5,
	B = 6,
	H = 7,
	V = 8,
	Zicsr = 9,
	Zifencei = 10,
	Zbb = 11,
	Zba = 12,
	Zbs = 13,
	Zfh = 14,
	Zihpm = 15,
	Zicntr = 16,
	Sstc = 17,
	Smaia = 18,
	Ssaia = 19,
	Smepmp = 20,
	Svadu = 21,
}

/// 登记的全部扩展数.
pub const ISA_EXT_COUNT: usize = IsaExt::Svadu as usize + 1;

/// 扩展能力的载荷组数上限, 每组 64 位.
pub const ISA_EXT_MAX_WORDS: usize = 4;

/// 扩展标识到 (组号, 位号) 的登记表, 下标为 `IsaExt` 的取值.
///
/// 组号与位号一经发布不再复用; 删除扩展时保留其位置.
pub const ISA_EXT_PLACEMENT: [(u8, u8); ISA_EXT_COUNT] = [
	(0, 0),  // I
	(0, 1),  // M
	(0, 2),  // A
	(0, 3),  // F
	(0, 4),  // D
	(0, 5),  // C
	(0, 6),  // B
	(0, 7),  // H
	(0, 8),  // V
	(0, 9),  // Zicsr
	(0, 10), // Zifencei
	(0, 11), // Zbb
	(0, 12), // Zba
	(0, 13), // Zbs
	(0, 14), // Zfh
	(0, 15), // Zihpm
	(0, 16), // Zicntr
	(0, 17), // Sstc
	(0, 18), // Smaia
	(0, 19), // Ssaia
	(0, 20), // Smepmp
	(0, 21), // Svadu
];

/// 本 hart 的扩展能力: 按 64 位分组的载荷与使用的组数.
///
/// `len` 为载荷中有效的组数; 组号不小于 `len` 的扩展一律视为未声明.
#[repr(C)]
pub struct IsaExtBits {
	pub words: [u64; ISA_EXT_MAX_WORDS],
	pub len: u32,
}

impl IsaExtBits {
	/// 按登记序号查询一位. 序号越界或组号超出 `len` 时返回假.
	#[inline]
	fn has_index(&self, index: usize) -> bool {
		let Some(&(word, bit)) = ISA_EXT_PLACEMENT.get(index) else {
			return false;
		};
		let word = word as usize;
		word < self.len as usize && (self.words[word] >> bit) & 1 != 0
	}

	/// 该扩展是否已声明.
	#[inline]
	pub fn has(&self, ext: IsaExt) -> bool {
		self.has_index(ext as usize)
	}

	#[cfg(test)]
	pub fn none() -> Self {
		IsaExtBits {
			words: [0; ISA_EXT_MAX_WORDS],
			len: 0,
		}
	}

	#[cfg(test)]
	pub fn all_enabled() -> Self {
		IsaExtBits {
			words: [u64::MAX; ISA_EXT_MAX_WORDS],
			len: ISA_EXT_MAX_WORDS as u32,
		}
	}

	#[cfg(test)]
	pub fn enable(&mut self, ext: IsaExt) {
		let (word, bit) = ISA_EXT_PLACEMENT[ext as usize];
		self.words[word as usize] |= 1 << bit;
		if self.len <= word as u32 {
			self.len = word as u32 + 1;
		}
	}
}

/// 查询扩展能力载荷中的一位, 供 Python 侧核对编组结果.
///
/// `index` 为扩展的登记序号; 越界时返回 0.
#[no_mangle]
pub extern "C" fn isa_ext_bits_has(bits: *const IsaExtBits, index: u32) -> u32 {
	if bits.is_null() {
		return 0;
	}
	u32::from(unsafe { &*bits }.has_index(index as usize))
}

/// misa 的取值: MXL 取 RV64, 单字母扩展按该字母在字母表中的序号占一个位.
///
/// S 与 U 两个特权级位恒为 1, 因为模拟器无条件实现这两个特权级, 其取值不来自
/// 扩展开关. 多字母扩展不在 misa 中表达. 取值与 Python 侧
/// ``utils.isa.encode_misa`` 一致.
pub fn misa_value(exts: &IsaExtBits) -> u64 {
	let mut value: u64 = (2 << 62) | (1 << 18) | (1 << 20);
	for (letter, ext) in [
		(b'i', IsaExt::I),
		(b'm', IsaExt::M),
		(b'a', IsaExt::A),
		(b'f', IsaExt::F),
		(b'd', IsaExt::D),
		(b'c', IsaExt::C),
		(b'b', IsaExt::B),
		(b'h', IsaExt::H),
		(b'v', IsaExt::V),
	] {
		if exts.has(ext) {
			value |= 1 << (letter - b'a');
		}
	}
	value
}

#[cfg(test)]
mod tests {
	use super::*;
	use core::mem::offset_of;
	use std::mem::{align_of, size_of};

	/// 扩展能力的载荷与组数必须与 Python 侧 ctypes 定义逐一对应; 两侧的
	/// 组数、载荷宽度与位序任一不符, 引擎读到的开关就会落到其他扩展上.
	#[test]
	fn isa_ext_bits_layout() {
		assert_eq!(size_of::<IsaExtBits>(), 40);
		assert_eq!(align_of::<IsaExtBits>(), 8);
		assert_eq!(offset_of!(IsaExtBits, words), 0);
		assert_eq!(offset_of!(IsaExtBits, len), 32);
	}

	/// 登记表的组号与位号不得重复, 且必须落在载荷容量之内.
	#[test]
	fn isa_ext_placement_is_valid() {
		let mut seen = [false; ISA_EXT_MAX_WORDS * 64];
		for (word, bit) in ISA_EXT_PLACEMENT {
			let index = word as usize * 64 + bit as usize;
			assert!(index < seen.len(), "placement {word}:{bit} out of capacity");
			assert!(!seen[index], "placement {word}:{bit} duplicated");
			seen[index] = true;
		}
	}
}
