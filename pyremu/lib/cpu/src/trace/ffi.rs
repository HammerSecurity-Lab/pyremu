//! 轨迹记录与跨 FFI 边界的追踪上下文.

#[cfg(feature = "trace")]
use std::sync::atomic::{AtomicU64, Ordering};

/// 一条基本块执行记录, 占 16 字节.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TraceRecord {
	/// 基本块起始物理地址.
	pub pc: u64,
	/// 基本块包含的字节数; 基本块结束时写回.
	pub length: u32,
	/// 执行该基本块的 hart 编号.
	pub hart_id: u8,
	/// 记录类别; 当前仅使用 0 表示普通基本块.
	pub kind: u8,
	pub _pad: u16,
}

/// Python 提供的追踪缓冲区与统计计数.
///
/// 指针为空或容量为 0 时追踪关闭. 基本块起始物理地址落在
/// ``[range_base, range_end)`` 内才记录; ``range_end <= range_base`` 表示不限制.
#[repr(C)]
pub struct FfiTraceCtx {
	pub records: *mut TraceRecord,
	pub capacity: u64,
	pub count: *mut u64,
	pub dropped: *mut u64,
	pub range_base: u64,
	pub range_end: u64,
}

/// 跨 hart 线程共享的追踪上下文.
#[cfg(feature = "trace")]
#[derive(Clone, Copy)]
pub(crate) struct SharedTraceCtx {
	records: *mut TraceRecord,
	capacity: u64,
	count: *mut AtomicU64,
	dropped: *mut AtomicU64,
	range_base: u64,
	range_end: u64,
}

// 安全前提: Python 侧在整轮加速执行期间保持缓冲区与计数单元有效,
// 各 hart 只通过原子操作或独占槽位访问它们.
#[cfg(feature = "trace")]
unsafe impl Send for SharedTraceCtx {}
#[cfg(feature = "trace")]
unsafe impl Sync for SharedTraceCtx {}

#[cfg(feature = "trace")]
impl SharedTraceCtx {
	/// 由 FFI 上下文构造共享追踪上下文; 未启用时返回 None.
	pub(crate) unsafe fn from_ffi(ctx: *const FfiTraceCtx) -> Option<Self> {
		if ctx.is_null() {
			return None;
		}
		let ctx = unsafe { &*ctx };
		if ctx.records.is_null() || ctx.count.is_null() || ctx.capacity == 0 {
			return None;
		}
		Some(Self {
			records: ctx.records,
			capacity: ctx.capacity,
			count: ctx.count as *mut AtomicU64,
			dropped: ctx.dropped as *mut AtomicU64,
			range_base: ctx.range_base,
			range_end: ctx.range_end,
		})
	}

	#[inline]
	pub(crate) fn is_in_range(&self, pa: u64) -> bool {
		self.range_end <= self.range_base
			|| (pa >= self.range_base && pa < self.range_end)
	}

	/// 为指定基本块申请一个记录槽位; 缓冲区满时累计丢弃计数.
	pub(crate) fn reserve(&self, pc: u64, hart_id: u8) -> Option<u64> {
		let index = unsafe { (*self.count).fetch_add(1, Ordering::Relaxed) };
		if index >= self.capacity {
			if !self.dropped.is_null() {
				unsafe { (*self.dropped).fetch_add(1, Ordering::Relaxed) };
			}
			return None;
		}
		let slot = unsafe { &mut *self.records.add(index as usize) };
		*slot = TraceRecord {
			pc,
			length: 0,
			hart_id,
			kind: 0,
			_pad: 0,
		};
		Some(index)
	}

	/// 在基本块结束时写回块长度.
	pub(crate) unsafe fn set_length(&self, index: u64, length: u32) {
		let slot = unsafe { &mut *self.records.add(index as usize) };
		slot.length = length;
	}
}
