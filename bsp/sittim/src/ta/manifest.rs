//! 签名清单的只读视图与结构定义.
//!
//! 布局: `magic (u32) | count (u32) | count × { len (u64), digest (32) } |
//! 64 字节 ECDSA 签名`. 全部整数按小端存放, 签名对象是签名之前的全部字节.
//! 本模块只做有界的结构解析, 不校验签名; 调用方取得视图后交给 attest 模块.

use crate::constants::{SHA256_DIGEST, SIG_LEN};

/// 清单的魔数, 即按小端读出的 ASCII "TABM".
pub const MAGIC: u32 = 0x4D42_4154;

/// 清单头的字节数: 魔数与项数.
pub const HEADER_LEN: usize = 8;

/// 清单中一项的字节数: 长度与摘要.
pub const ENTRY_LEN: usize = 8 + SHA256_DIGEST;

/// 清单中的一项: 载荷字节数与 SHA-256 摘要.
#[derive(Clone, Copy)]
pub struct Entry<'a> {
	pub len: u64,
	pub digest: &'a [u8],
}

impl Entry<'_> {
	/// 摘要是否与本项记录的值一致.
	pub fn matches(&self, digest: &[u8; SHA256_DIGEST]) -> bool {
		self.digest == digest
	}
}

/// 通过结构检查的清单视图; 所有字段都从原始字节按小端读出.
pub struct Manifest<'a> {
	raw: &'a [u8],
	count: usize,
}

fn read_u32(raw: &[u8], offset: usize) -> u32 {
	u32::from_le_bytes([
		raw[offset],
		raw[offset + 1],
		raw[offset + 2],
		raw[offset + 3],
	])
}

fn read_u64(raw: &[u8], offset: usize) -> u64 {
	u64::from_le_bytes([
		raw[offset],
		raw[offset + 1],
		raw[offset + 2],
		raw[offset + 3],
		raw[offset + 4],
		raw[offset + 5],
		raw[offset + 6],
		raw[offset + 7],
	])
}

impl<'a> Manifest<'a> {
	/// 按结构解析清单; 长度、魔数或项数不成立时返回 `None`.
	///
	/// 本函数不验证签名, 只保证后续按项读取的偏移都在 `raw` 之内.
	pub fn parse(raw: &'a [u8]) -> Option<Self> {
		if raw.len() < HEADER_LEN + ENTRY_LEN + SIG_LEN {
			return None;
		}
		if read_u32(raw, 0) != MAGIC {
			return None;
		}
		let count = read_u32(raw, 4) as usize;
		if count == 0 {
			return None;
		}
		let entries_len = count.checked_mul(ENTRY_LEN)?;
		let total = HEADER_LEN.checked_add(entries_len)?.checked_add(SIG_LEN)?;
		if raw.len() < total {
			return None;
		}
		Some(Self { raw, count })
	}

	/// 清单记录的项数.
	pub fn count(&self) -> usize {
		self.count
	}

	/// 取第 `index` 项; 索引越界时返回 `None`.
	pub fn entry(&self, index: usize) -> Option<Entry<'a>> {
		if index >= self.count {
			return None;
		}
		let offset = HEADER_LEN + index * ENTRY_LEN;
		Some(Entry {
			len: read_u64(self.raw, offset),
			digest: &self.raw[offset + 8..offset + ENTRY_LEN],
		})
	}
}
