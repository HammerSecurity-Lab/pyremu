//! 回调执行函数: 按种类解释的上下文指针与取指回调执行函数入口.

use std::ffi::c_void;

#[cfg(feature = "trace")]
use std::cell::RefCell;

#[cfg(feature = "trace")]
use crate::trace::ffi::{FfiTraceCtx, SharedTraceCtx};
#[cfg(feature = "trace")]
use crate::trace::recorder::BlockRecorder;
#[cfg(feature = "trace")]
use crate::trace::{is_block_end_16, is_block_end_32};

/// 追踪钩子的类别编号, 与 Python 侧一致.
#[cfg(feature = "trace")]
pub const FFI_HOOK_KIND_TRACE: u64 = 1;

/// 跨 FFI 边界的通用钩子上下文.
#[repr(C)]
pub struct FfiHookCtx {
	pub kind: u64,
	pub ctx: *mut c_void,
}

/// 一轮加速执行使用的钩子上下文.
#[cfg(feature = "trace")]
#[derive(Clone, Copy)]
pub(crate) enum HookCtx {
	#[cfg(feature = "trace")]
	Trace(SharedTraceCtx),
}

#[cfg(feature = "trace")]
impl HookCtx {
	/// 由 FFI 钩子上下文构造钩子; 空指针或未知类别返回 None.
	pub(crate) unsafe fn from_ffi(hook: *const FfiHookCtx) -> Option<Self> {
		if hook.is_null() {
			return None;
		}
		let hook = unsafe { &*hook };
		match hook.kind {
			FFI_HOOK_KIND_TRACE if !hook.ctx.is_null() => {
				let trace = unsafe {
					SharedTraceCtx::from_ffi(hook.ctx as *const FfiTraceCtx)
				}?;
				Some(Self::Trace(trace))
			}
			_ => None,
		}
	}
}

/// 单个 hart 执行循环持有的回调运行期状态.
#[cfg(feature = "trace")]
pub(crate) struct ExecHooks {
	trace: RefCell<BlockRecorder>,
}

#[cfg(feature = "trace")]
impl ExecHooks {
	pub(crate) fn new(hook: HookCtx, hart_id: u8) -> Self {
		let HookCtx::Trace(ctx) = hook;
		Self {
			trace: RefCell::new(BlockRecorder::new(ctx, hart_id)),
		}
	}

	/// 在一次成功取指之后通知已登记的钩子.
	#[inline]
	pub(crate) fn on_fetch(&self, fetch_pa: u64, instr_word: u32) {
		let is_compressed = (instr_word & 0x3) != 0x3;
		let instr_len = if is_compressed { 2 } else { 4 };
		let is_block_end = if is_compressed {
			is_block_end_16(instr_word as u16)
		} else {
			is_block_end_32(instr_word)
		};
		self.trace
			.borrow_mut()
			.step(fetch_pa, instr_len, is_block_end);
	}
}

#[cfg(feature = "trace")]
impl Drop for ExecHooks {
	fn drop(&mut self) {
		self.trace.get_mut().finish();
	}
}
