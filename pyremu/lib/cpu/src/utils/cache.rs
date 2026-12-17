//! 按变更序号失效的缓存槽位.

/// 一个缓存槽位.
///
/// 写入时记录变更序号、标识与取值. 查询时变更序号与标识都一致才算命中, 取值
/// 可以复用. 变更序号由各调用方的计数器给出; 标识区分同一序号下的不同对象,
/// 例如对象地址与 hart 编号.
#[derive(Clone, Copy)]
pub(crate) struct CacheEntry<K: Copy, V: Copy> {
	entry: Option<(u64, K, V)>,
}

impl<K: Copy + PartialEq, V: Copy> CacheEntry<K, V> {
	/// 空槽位.
	pub(crate) const fn new() -> Self {
		Self { entry: None }
	}

	/// 变更序号与标识都一致时返回缓存的取值.
	#[inline]
	pub(crate) fn lookup(&self, stamp: u64, id: K) -> Option<V> {
		match self.entry {
			Some((cached_stamp, cached_id, value))
				if cached_stamp == stamp && cached_id == id =>
			{
				Some(value)
			}
			_ => None,
		}
	}

	/// 写入取值, 同时记录变更序号与标识.
	#[inline]
	pub(crate) fn store(&mut self, stamp: u64, id: K, value: V) {
		self.entry = Some((stamp, id, value));
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn cache_entry_requires_same_stamp_and_id() {
		let mut entry: CacheEntry<(usize, u32), u64> = CacheEntry::new();
		assert_eq!(entry.lookup(7, (0x1000, 2)), None);

		entry.store(7, (0x1000, 2), 0x20);
		assert_eq!(entry.lookup(7, (0x1000, 2)), Some(0x20));
		assert_eq!(entry.lookup(8, (0x1000, 2)), None);
		assert_eq!(entry.lookup(7, (0x2000, 2)), None);
		assert_eq!(entry.lookup(7, (0x1000, 3)), None);
	}
}
