//! ``CsrContext``: CSR 读取与写入的合并参数.

use std::sync::atomic::Ordering;

use crate::instr::handlers::PmpCtx;
use crate::shared::IrqCtx;
use crate::state::HartState;

//  CsrContext: csr_read 与 csr_write 的合并参数

/// 执行期间读取或写入一个 CSR 所需的全部状态.
///
/// ``clint`` 提供实时的 ``mtime`` 而非固定快照, 并给出 ``mtimecmp`` 供
/// MTIP 得到响应后推进.
/// ``extern_hart_id`` 是调用方给出的索引, 从 0 开始, 与 ``state`` 中 CSR
/// ``mhartid`` 的值可以不同.
pub struct CsrContext<'a> {
	pub state: &'a mut HartState,
	pub extern_hart_id: u32,
	pub pmp: &'a PmpCtx,
	pub clint: &'a IrqCtx,
}

impl<'a> CsrContext<'a> {
	#[inline]
	pub fn new(
		state: &'a mut HartState,
		extern_hart_id: u32,
		pmp: &'a PmpCtx,
		clint: &'a IrqCtx,
	) -> Self {
		CsrContext {
			state,
			extern_hart_id,
			pmp,
			clint,
		}
	}

	/// 从共享 CLINT 计数器读取实时 ``mtime``, 按原子加载.
	#[inline]
	pub fn mtime(&self) -> u64 {
		unsafe { &*self.clint.timer.mtime }.load(Ordering::Relaxed)
	}

	/// 把 ``mtimecmp[extern_hart_id]`` 推进到 ``mtime + delta``,
	/// 使定时器中断在得到响应后不会立即再次触发.
	#[inline]
	pub fn bump_mtimecmp(&self, delta: u64) {
		let t = self.mtime();
		let target = t.wrapping_add(delta);
		unsafe {
			(&*self.clint.timer.mtimecmp.add(self.extern_hart_id as usize))
				.store(target, Ordering::Release);
		}
	}
}
