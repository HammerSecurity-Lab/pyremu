//! 单个 hart 的基本块追踪器.

use crate::trace::ffi::SharedTraceCtx;

struct ActiveBlock {
	index: Option<u64>,
	length: u32,
}

/// 按执行顺序把基本块边界写入共享缓冲区.
pub struct BlockRecorder {
	ctx: SharedTraceCtx,
	hart_id: u8,
	current: Option<ActiveBlock>,
	expected_next_pa: u64,
}

impl BlockRecorder {
	/// 为指定 hart 创建追踪器.
	pub(crate) fn new(ctx: SharedTraceCtx, hart_id: u8) -> Self {
		Self {
			ctx,
			hart_id,
			current: None,
			expected_next_pa: 0,
		}
	}

	/// 在处理一条指令前记录取指位置与指令长度.
	///
	/// 取指物理地址与上一指令顺序后继不相等时关闭上一块并开启新块;
	/// 指令为基本块终结时立即关闭当前块.
	pub fn step(&mut self, fetch_pa: u64, instr_len: u32, is_block_end: bool) {
		if self.current.is_some() && fetch_pa != self.expected_next_pa {
			self.close_block();
		}
		if self.current.is_none() {
			let index = if self.ctx.is_in_range(fetch_pa) {
				self.ctx.reserve(fetch_pa, self.hart_id)
			} else {
				None
			};
			self.current = Some(ActiveBlock { index, length: 0 });
		}
		if let Some(block) = self.current.as_mut() {
			block.length = block.length.saturating_add(instr_len);
		}
		self.expected_next_pa = fetch_pa.wrapping_add(instr_len as u64);
		if is_block_end {
			self.close_block();
		}
	}

	/// 一轮执行结束时关闭当前块.
	pub fn finish(&mut self) {
		self.close_block();
	}

	fn close_block(&mut self) {
		if let Some(block) = self.current.take() {
			if let Some(index) = block.index {
				unsafe { self.ctx.set_length(index, block.length) };
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::trace::ffi::{FfiTraceCtx, TraceRecord};
	use std::sync::atomic::{AtomicU64, Ordering};

	fn make_ctx(
		records: &mut [TraceRecord],
		capacity: u64,
		count: &AtomicU64,
		dropped: &AtomicU64,
		range_base: u64,
		range_end: u64,
	) -> SharedTraceCtx {
		let ffi = FfiTraceCtx {
			records: records.as_mut_ptr(),
			capacity,
			count: count as *const AtomicU64 as *mut u64,
			dropped: dropped as *const AtomicU64 as *mut u64,
			range_base,
			range_end,
		};
		unsafe { SharedTraceCtx::from_ffi(&ffi) }.unwrap()
	}

	#[test]
	fn records_blocks_and_lengths() {
		let mut records = [TraceRecord::default(); 4];
		let count = AtomicU64::new(0);
		let dropped = AtomicU64::new(0);
		let ctx = make_ctx(&mut records, 4, &count, &dropped, 0, 0);
		let mut recorder = BlockRecorder::new(ctx, 3);
		recorder.step(0x1000, 4, false);
		recorder.step(0x1004, 4, true);
		recorder.step(0x2000, 2, false);
		recorder.finish();
		assert_eq!(count.load(Ordering::Acquire), 2);
		assert_eq!(dropped.load(Ordering::Acquire), 0);
		assert_eq!(
			records[0],
			TraceRecord {
				pc: 0x1000,
				length: 8,
				hart_id: 3,
				kind: 0,
				_pad: 0,
			}
		);
		assert_eq!(records[1].pc, 0x2000);
		assert_eq!(records[1].length, 2);
		assert_eq!(records[1].hart_id, 3);
	}

	#[test]
	fn filters_range_and_counts_dropped() {
		let mut records = [TraceRecord::default(); 1];
		let count = AtomicU64::new(0);
		let dropped = AtomicU64::new(0);
		let ctx = make_ctx(&mut records, 1, &count, &dropped, 0x1000, 0x2000);
		let mut recorder = BlockRecorder::new(ctx, 1);
		recorder.step(0x1000, 4, true);
		recorder.step(0x2004, 4, true);
		recorder.step(0x1004, 4, true);
		recorder.finish();
		assert_eq!(count.load(Ordering::Acquire), 2);
		assert_eq!(dropped.load(Ordering::Acquire), 1);
		assert_eq!(records[0].pc, 0x1000);
	}

	#[test]
	fn closes_block_on_discontinuous_fetch() {
		let mut records = [TraceRecord::default(); 4];
		let count = AtomicU64::new(0);
		let dropped = AtomicU64::new(0);
		let ctx = make_ctx(&mut records, 4, &count, &dropped, 0, 0);
		let mut recorder = BlockRecorder::new(ctx, 0);
		recorder.step(0x1000, 4, false);
		// 非连续取指开启新块并关闭原块.
		recorder.step(0x3000, 4, false);
		recorder.finish();
		assert_eq!(count.load(Ordering::Acquire), 2);
		assert_eq!(records[0].length, 4);
		assert_eq!(records[1].pc, 0x3000);
	}
}
