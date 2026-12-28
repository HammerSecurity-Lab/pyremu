//! 批量装载相关的 ecall.

use core::arch::asm;

use crate::consts::*;

/// 取回批量装载的清单: 返回 (物理地址, 字节数, 项数).
#[inline]
pub fn get_as_one_manifest() -> (u64, u64, u64) {
	let a0: u64;
	let a1: u64;
	let a2: u64;
	unsafe {
		asm!(
			"ecall",
			in("a7") ENCLAVE_EXT_ID,
			in("a6") ENCLAVE_CALL_AS_ONE_MANIFEST,
			lateout("a0") a0,
			lateout("a1") a1,
			lateout("a2") a2,
		);
	}
	(a0, a1, a2)
}

/// 取回批量装载的一项: 返回 (载荷基址, 字节数, argv 基址, argc);
/// 该项不存在时返回 None.
#[inline]
pub fn get_as_one_item(index: u64) -> Option<(u64, u64, u64, u64)> {
	let a0: u64;
	let a1: u64;
	let a2: u64;
	let a3: u64;
	let a4: u64;
	unsafe {
		asm!(
			"ecall",
			in("a7") ENCLAVE_EXT_ID,
			in("a6") ENCLAVE_CALL_AS_ONE_ITEM,
			in("a0") index,
			lateout("a0") a0,
			lateout("a1") a1,
			lateout("a2") a2,
			lateout("a3") a3,
			lateout("a4") a4,
		);
	}
	if a0 == 0 {
		Some((a1, a2, a3, a4))
	} else {
		None
	}
}

/// 交回批量装载的校验结论: result 为 0 表示全部通过, 非 0 表示取消;
/// failed 为失败项索引. 返回 0 表示固件已受理.
#[inline]
pub fn notify_as_one_verdict(result: u64, failed: u64) -> u64 {
	let ret: u64;
	unsafe {
		asm!(
			"ecall",
			in("a7") ENCLAVE_EXT_ID,
			in("a6") ENCLAVE_CALL_AS_ONE_VERDICT,
			in("a0") result,
			in("a1") failed,
			lateout("a0") ret,
		);
	}
	ret
}
