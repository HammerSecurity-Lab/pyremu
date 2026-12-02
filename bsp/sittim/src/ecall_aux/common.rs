//! 各分组共用的 ecall 调用形式.

use core::arch::asm;

/// 以 a0 至 a2 为入参发起 ecall, 取回 a0 与 a1.
#[inline(always)]
pub(crate) unsafe fn ecall_3(
	ext_id: u64,
	func_id: u64,
	a0: u64,
	a1: u64,
	a2: u64,
) -> (u64, u64) {
	let ret0: u64;
	let ret1: u64;
	unsafe {
		asm!(
			"ecall",
			in("a7") ext_id,
			in("a6") func_id,
			in("a0") a0,
			in("a1") a1,
			in("a2") a2,
			lateout("a0") ret0,
			lateout("a1") ret1,
		);
	}
	(ret0, ret1)
}
